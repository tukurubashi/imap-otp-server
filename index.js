const express = require('express');
const Imap = require('imap');
const { simpleParser } = require('mailparser');

const app = express();
app.use(express.json());

// Zoho等は同時IMAP接続数に上限あり → 同一メールボックスの処理を直列化＋クールダウン
const mailboxChains = new Map();
const mailboxLastDone = new Map();
const MAILBOX_COOLDOWN_MS = 6000;

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

function mailboxKey(config) {
    return `${config.host}:${config.port}:${String(config.user || '').toLowerCase()}`;
}

function runWithMailboxLock(config, task) {
    const key = mailboxKey(config);
    const prev = mailboxChains.get(key) || Promise.resolve();
    let release;
    const slot = new Promise((resolve) => { release = resolve; });
    const chained = prev
        .catch(() => undefined)
        .then(async () => {
            const last = mailboxLastDone.get(key) || 0;
            const waitMs = MAILBOX_COOLDOWN_MS - (Date.now() - last);
            if (waitMs > 0) await sleep(waitMs);
            try {
                return await task();
            } finally {
                mailboxLastDone.set(key, Date.now());
            }
        })
        .finally(() => release());
    mailboxChains.set(key, slot);
    return chained.finally(() => {
        if (mailboxChains.get(key) === slot) {
            mailboxChains.delete(key);
        }
    });
}

// CORS対応
app.use((req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    if (req.method === 'OPTIONS') {
        return res.status(200).end();
    }
    next();
});

// ヘルスチェック
app.get('/', (req, res) => {
    res.json({ status: 'ok', message: 'IMAP OTP Server is running' });
});

// OTP取得エンドポイント
app.all('/api/otp', async (req, res) => {
    const params = req.method === 'POST' ? req.body : req.query;
    const { host, port, user, pass, security, targetEmail, notBefore } = params;
    const notBeforeMs = notBefore ? parseInt(notBefore, 10) : 0;

    if (!host || !port || !user || !pass) {
        return res.json({
            status: 'error',
            message: 'host, port, user, pass は必須です'
        });
    }
    if (!targetEmail || !String(targetEmail).trim()) {
        return res.json({
            status: 'error',
            message: 'targetEmail（ログイン中のアドレス）は必須です'
        });
    }

    const imapConfig = {
        user: user,
        password: pass,
        host: host,
        port: parseInt(port, 10),
        tls: security === 'SSL/TLS' || security === 'ssl' || security === 'tls' || port === '993',
        tlsOptions: { rejectUnauthorized: false },
        authTimeout: 20000,
        connTimeout: 20000
    };

    try {
        const result = await runWithMailboxLock(imapConfig, () =>
            fetchOTP(imapConfig, String(targetEmail).trim(), notBeforeMs)
        );
        return res.json(result);
    } catch (err) {
        return res.json({
            status: 'error',
            message: err.message
        });
    }
});

// 登録URL取得エンドポイント
app.all('/api/regurl', async (req, res) => {
    const params = req.method === 'POST' ? req.body : req.query;
    const { host, port, user, pass, security, targetEmail } = params;

    if (!host || !port || !user || !pass) {
        return res.json({
            status: 'error',
            message: 'host, port, user, pass は必須です'
        });
    }

    const imapConfig = {
        user: user,
        password: pass,
        host: host,
        port: parseInt(port, 10),
        tls: security === 'SSL/TLS' || security === 'ssl' || security === 'tls' || port === '993',
        tlsOptions: { rejectUnauthorized: false },
        authTimeout: 15000,
        connTimeout: 15000
    };

    try {
        const result = await runWithMailboxLock(imapConfig, () =>
            fetchRegUrl(imapConfig, targetEmail)
        );
        return res.json(result);
    } catch (err) {
        return res.json({
            status: 'error',
            message: err.message
        });
    }
});

const OTP_SUBJECT_KEY = 'パスコード';
// OTP送信〜取得の許容窓（メール記載の5分に合わせる）
const MAX_AGE_MINUTES = 5;
const MAX_AGE_GRACE_SECONDS = 30;
const MAX_UIDS_TO_SCAN = 50;
const MAX_UIDS_TO_SCAN_BUSY = 100;
const REQUEST_TIMEOUT_MS = 55000;
const IMAP_SEARCH_TIMEOUT_MS = 12000;
const FETCH_BODY_TIMEOUT_MS = 3000;

const POKEMON_FROM_HINTS = ['pokemoncenter', 'pokemon', 'ポケモン', 'pb-noreply'];

function normalizeEmail(addr) {
    if (!addr) return '';
    return String(addr).trim().toLowerCase().replace(/^<|>$/g, '');
}

function extractEmailsFromHeaderText(text) {
    const out = new Set();
    const raw = String(text || '');
    const matches = raw.match(/[\w.+-]+@[\w.-]+/gi);
    if (matches) matches.forEach((e) => out.add(normalizeEmail(e)));
    return out;
}

function collectAddresses(parsed) {
    const addrs = new Set();
    const push = (list) => {
        if (!list) return;
        const items = Array.isArray(list) ? list : [list];
        for (const a of items) {
            if (a && a.address) addrs.add(normalizeEmail(a.address));
        }
    };
    push(parsed.to);
    push(parsed.cc);
    push(parsed.bcc);
    if (parsed.headers) {
        for (const key of [
            'to', 'delivered-to', 'x-delivered-to',
            'x-original-to', 'envelope-to', 'x-envelope-to',
            'x-rcpt-to', 'resent-to'
        ]) {
            const raw = parsed.headers.get(key);
            if (!raw) continue;
            extractEmailsFromHeaderText(raw).forEach((e) => addrs.add(e));
        }
    }
    return addrs;
}

function emailMatchesTarget(parsed, targetEmail) {
    const t = normalizeEmail(targetEmail);
    if (!t) return false;
    const addrs = collectAddresses(parsed);
    if (addrs.has(t)) return true;

    if (parsed.to && parsed.to.text && parsed.to.text.toLowerCase().includes(t)) {
        return true;
    }

    if (parsed.headers && typeof parsed.headers.forEach === 'function') {
        let headerHit = false;
        parsed.headers.forEach((value) => {
            if (headerHit || value == null) return;
            if (String(value).toLowerCase().includes(t)) headerHit = true;
        });
        if (headerHit) return true;
    }
    return false;
}

function isWithinOtpAge(date) {
    const ageSec = (Date.now() - date.getTime()) / 1000;
    return ageSec >= 0 && ageSec <= MAX_AGE_MINUTES * 60 + MAX_AGE_GRACE_SECONDS;
}

function extractOtpCode(body) {
    const text = String(body || '');
    const match = text.match(/【パスコード】\s*(\d{6})/) ||
        text.match(/ログイン用パスコード[^\d]*(\d{6})/) ||
        text.match(/パスコード[^\d]{0,20}(\d{6})/);
    return match ? match[1] : null;
}

function normalizeBody(parsed) {
    let body = parsed.text || '';
    if ((!body || body.length < 16) && parsed.html) {
        body = String(parsed.html)
            .replace(/<style[\s\S]*?<\/style>/gi, ' ')
            .replace(/<script[\s\S]*?<\/script>/gi, ' ')
            .replace(/<[^>]+>/g, ' ')
            .replace(/&nbsp;/gi, ' ')
            .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(parseInt(n, 10)))
            .replace(/\s+/g, ' ');
    }
    return body;
}

function fromText(parsed) {
    if (!parsed.from) return '';
    if (parsed.from.text) return parsed.from.text;
    if (Array.isArray(parsed.from.value)) {
        return parsed.from.value.map((v) => v.address || '').join(' ');
    }
    return '';
}

function looksLikePokemonOtp(parsed) {
    const subject = parsed.subject || '';
    const from = fromText(parsed).toLowerCase();
    if (subject.includes(OTP_SUBJECT_KEY) || subject.includes('ログイン用')) return true;
    return POKEMON_FROM_HINTS.some((h) => from.includes(h.toLowerCase()));
}

function imapSearch(imap, criteria) {
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('IMAP検索タイムアウト')), IMAP_SEARCH_TIMEOUT_MS);
        imap.search(criteria, (err, results) => {
            clearTimeout(timer);
            if (err) reject(err);
            else resolve(results || []);
        });
    });
}

function sinceHoursAgo(hours) {
    const d = new Date();
    d.setHours(d.getHours() - hours);
    return d;
}

function sinceFromEpochMs(ms) {
    const d = new Date(ms);
    d.setSeconds(d.getSeconds() - 15);
    return d;
}

const LOGIN_OTP_LOOKBACK_MS = 2 * 60 * 1000;

// ログイン2分前までのOTPを許容。それより前は前回ログイン分として除外
function isAfterLoginRequest(date, notBeforeMs) {
    if (!notBeforeMs) return true;
    return date.getTime() >= notBeforeMs - LOGIN_OTP_LOOKBACK_MS;
}

function capLatestUids(uids, limit = MAX_UIDS_TO_SCAN) {
    const sorted = [...uids].sort((a, b) => a - b);
    if (sorted.length <= limit) return sorted;
    return sorted.slice(-limit);
}

async function gatherOtpCandidateUids(imap, notBeforeMs) {
    const tried = [];
    let uids = [];
    let source = 'none';
    const sinceBase = notBeforeMs ? sinceFromEpochMs(notBeforeMs) : sinceHoursAgo(1);

    let plans;
    if (notBeforeMs) {
        // 未読2587件の山を避ける: ログイン後の SINCE を先に（既読の新着も拾う）
        plans = [
            {
                key: 'since_subject_passcode',
                criteria: [['SUBJECT', OTP_SUBJECT_KEY], ['SINCE', sinceBase]]
            },
            {
                key: 'from_info_since_subject',
                criteria: [
                    ['FROM', 'info@pokemoncenter-online.com'],
                    ['SUBJECT', OTP_SUBJECT_KEY],
                    ['SINCE', sinceBase]
                ]
            },
            {
                key: 'unseen_subject_since',
                criteria: ['UNSEEN', ['SUBJECT', OTP_SUBJECT_KEY], ['SINCE', sinceBase]]
            },
            {
                key: 'since_from_pokemon',
                criteria: [['FROM', 'pokemoncenter-online.com'], ['SINCE', sinceBase]]
            }
        ];
    } else {
        plans = [
            { key: 'unseen_subject_passcode', criteria: ['UNSEEN', ['SUBJECT', OTP_SUBJECT_KEY]] },
            { key: 'since_subject_passcode', criteria: [['SUBJECT', OTP_SUBJECT_KEY], ['SINCE', sinceBase]] }
        ];
    }

    for (const plan of plans) {
        tried.push(plan.key);
        try {
            const found = await imapSearch(imap, plan.criteria);
            if (found.length > 0) {
                uids = found;
                source = plan.key;
                break;
            }
        } catch (e) {
            console.log('検索スキップ:', plan.key, e.message);
        }
    }

    if (source === 'none') source = tried[tried.length - 1] || 'no_match';

    const scanCap = uids.length > MAX_UIDS_TO_SCAN ? MAX_UIDS_TO_SCAN_BUSY : MAX_UIDS_TO_SCAN;

    return {
        uids: capLatestUids(uids, scanCap),
        source,
        tried,
        pokemonCount: uids.length,
        scanCap,
        notBefore: notBeforeMs || undefined
    };
}

function fetchMessage(imap, uid) {
    return new Promise((resolve, reject) => {
        let settled = false;
        const finish = (err, data) => {
            if (settled) return;
            settled = true;
            if (err) reject(err);
            else resolve(data);
        };

        const f = imap.fetch([uid], { bodies: '', markSeen: false });
        f.on('message', (msg) => {
            let emailData = '';
            msg.on('body', (stream) => {
                stream.on('data', (chunk) => {
                    emailData += chunk.toString('utf8');
                });
            });
            msg.once('end', async () => {
                try {
                    const parsed = await simpleParser(emailData);
                    finish(null, { parsed, uid });
                } catch (e) {
                    finish(e);
                }
            });
        });
        f.once('error', (err) => finish(err));
        f.once('end', () => {
            setTimeout(() => finish(new Error('メール本文なし')), FETCH_BODY_TIMEOUT_MS);
        });
    });
}

function sinceDateDaysAgo(days) {
    const d = new Date();
    d.setDate(d.getDate() - days);
    return d;
}

async function tryOtpFromUids(imap, uids, targetEmail, notBeforeMs) {
    const target = normalizeEmail(targetEmail);
    if (!target) {
        return { _reject: 'target_email_required' };
    }

    const sorted = [...uids].sort((a, b) => a - b);
    let checked = 0;
    let lastReject = 'no_match';
    let best = null;
    let nearMiss = null;

    for (let i = sorted.length - 1; i >= 0; i--) {
        const uid = sorted[i];
        let parsed;
        try {
            const msg = await fetchMessage(imap, uid);
            parsed = msg.parsed;
        } catch (e) {
            continue;
        }
        checked++;
        const subject = parsed.subject || '';
        if (!looksLikePokemonOtp(parsed)) {
            lastReject = 'not_pokemon';
            continue;
        }

        const date = parsed.date ? new Date(parsed.date) : null;
        if (!date || Number.isNaN(date.getTime())) {
            lastReject = 'no_date';
            continue;
        }

        const ageMinutes = (Date.now() - date.getTime()) / 1000 / 60;
        if (!isWithinOtpAge(date)) {
            if (ageMinutes < 120) {
                lastReject = `too_old_${Math.round(ageMinutes * 10) / 10}m_limit${MAX_AGE_MINUTES}m`;
            }
            continue;
        }

        if (!emailMatchesTarget(parsed, targetEmail)) {
            lastReject = 'email_mismatch';
            nearMiss = {
                subject,
                ageMinutes: Math.round(ageMinutes * 10) / 10,
                recipients: [...collectAddresses(parsed)].slice(0, 5),
                toText: parsed.to && parsed.to.text ? parsed.to.text : ''
            };
            continue;
        }

        const body = normalizeBody(parsed);
        const code = extractOtpCode(body);
        if (!code) {
            lastReject = 'no_code_in_body';
            nearMiss = {
                subject,
                ageMinutes: Math.round(ageMinutes * 10) / 10,
                bodyPreview: body.substring(0, 120)
            };
            continue;
        }

        const candidate = {
            code,
            date,
            ageMinutes,
            subject,
            uid,
            matchedTo: [...collectAddresses(parsed)].filter((a) => a === target)
        };
        if (!best || date.getTime() > best.date.getTime()) {
            best = candidate;
        }
        if (best && best.ageMinutes < 2) {
            break;
        }
    }

    if (best && notBeforeMs && !isAfterLoginRequest(best.date, notBeforeMs)) {
        nearMiss = {
            subject: best.subject,
            ageMinutes: Math.round(best.ageMinutes * 10) / 10,
            messageDate: best.date.toISOString(),
            toText: `notBefore=${new Date(notBeforeMs).toISOString()}`
        };
        best = null;
        lastReject = 'before_login';
    }

    if (!best && notBeforeMs && lastReject === 'before_login') {
        return {
            _reject: 'before_login',
            checkedMessages: checked,
            targetEmail: target,
            nearMiss,
            hint: 'ログイン後のOTP未到着、または候補がすべてログイン前'
        };
    }

    if (best) {
        imap.addFlags([best.uid], ['\\Seen'], () => {});
        return {
            status: 'success',
            code: best.code,
            ageMinutes: Math.round(best.ageMinutes * 10) / 10,
            messageDate: best.date.toISOString(),
            subject: best.subject,
            matchedUid: best.uid,
            checkedMessages: checked,
            targetEmail: target
        };
    }
    return {
        _reject: lastReject,
        checkedMessages: checked,
        targetEmail: target,
        nearMiss
    };
}

function fetchOTP(config, targetEmail, notBeforeMs) {
    return new Promise((resolve) => {
        const imap = new Imap(config);
        let resolved = false;
        const done = (result) => {
            if (resolved) return;
            resolved = true;
            clearTimeout(timeout);
            try { imap.end(); } catch (e) { /* ignore */ }
            resolve(result);
        };

        console.log('IMAP接続開始:', config.host, config.port, config.user, 'target:', targetEmail || 'none', 'notBefore:', notBeforeMs || 'none');

        const timeout = setTimeout(() => {
            done({ status: 'pending', message: 'タイムアウト（55秒）', phase: 'timeout' });
        }, REQUEST_TIMEOUT_MS);

        imap.once('error', (err) => {
            done({ status: 'error', message: 'IMAP接続エラー: ' + err.message });
        });

        imap.once('ready', () => {
            imap.openBox('INBOX', false, async (err, box) => {
                if (err) {
                    const msg = err.message || String(err);
                    const concurrent = /SELECT failed|UNAVAILABLE|maximum|too many|limit/i.test(msg);
                    return done({
                        status: concurrent ? 'pending' : 'error',
                        message: concurrent
                            ? `INBOX混雑（同時接続上限）: ${msg}`
                            : 'INBOX開けない: ' + msg,
                        phase: 'openbox',
                        retryAfterSec: concurrent ? 15 : undefined
                    });
                }

                const boxInfo = {
                    total: box && box.messages && box.messages.total,
                    unseen: box && box.messages && box.messages.unseen
                };

                try {
                    const gathered = await gatherOtpCandidateUids(imap, notBeforeMs);
                    const uids = gathered.uids;
                    const source = gathered.source;

                    if (uids.length === 0) {
                        return done({
                            status: 'pending',
                            message: notBeforeMs
                                ? 'ログイン後のOTPメール待ち'
                                : '該当メールなし（Zoho受信トレイにポケセンOTPが見えない可能性）',
                            targetEmail: targetEmail || 'none',
                            source,
                            inboxTotal: boxInfo.total,
                            inboxUnseen: boxInfo.unseen,
                            searchTried: gathered.tried.join(','),
                            notBefore: notBeforeMs || undefined
                        });
                    }

                    const success = await tryOtpFromUids(imap, uids, targetEmail, notBeforeMs);
                    if (success && success.status === 'success') {
                        success.source = source;
                        success.candidateCount = uids.length;
                        success.inboxUnseen = boxInfo.unseen;
                        return done(success);
                    }

                    const rejectHint = success && success._reject ? success._reject : 'no_match';
                    return done({
                        status: 'pending',
                        message: `候補${uids.length}件スキャンしたが有効なパスコードなし (${rejectHint})`,
                        targetEmail: targetEmail || 'none',
                        candidateCount: uids.length,
                        source,
                        inboxTotal: boxInfo.total,
                        inboxUnseen: boxInfo.unseen,
                        lastReject: rejectHint,
                        nearMiss: success && success.nearMiss ? success.nearMiss : undefined,
                        pokemonCount: gathered.pokemonCount,
                        scanCap: gathered.scanCap,
                        notBefore: notBeforeMs || undefined,
                        notBeforeIso: notBeforeMs ? new Date(notBeforeMs).toISOString() : undefined
                    });
                } catch (searchErr) {
                    return done({ status: 'error', message: searchErr.message, inboxTotal: boxInfo.total });
                }
            });
        });

        imap.connect();
    });
}

// 登録URL取得関数
function fetchRegUrl(config, targetEmail) {
    return new Promise((resolve, reject) => {
        const imap = new Imap(config);
        let resolved = false;
        let currentPhase = 'init';

        console.log('IMAP接続開始 (regurl):', config.host, config.port, config.user);

        const timeout = setTimeout(() => {
            if (!resolved) {
                resolved = true;
                try { imap.end(); } catch(e) {}
                resolve({ status: 'pending', message: 'タイムアウト（90秒）', phase: currentPhase });
            }
        }, 90000);

        imap.once('error', (err) => {
            console.log('IMAPエラー:', err.message);
            if (!resolved) {
                resolved = true;
                clearTimeout(timeout);
                resolve({ status: 'error', message: 'IMAP接続エラー: ' + err.message, phase: currentPhase });
            }
        });

        imap.once('ready', () => {
            console.log('IMAP ready (regurl)');
            currentPhase = 'ready';
            imap.openBox('INBOX', false, (err, box) => {
                console.log('INBOX opened (regurl)');
                currentPhase = 'openbox';
                if (err) {
                    resolved = true;
                    clearTimeout(timeout);
                    imap.end();
                    return resolve({ status: 'error', message: 'INBOX開けない: ' + err.message, phase: 'openbox' });
                }

                currentPhase = 'search';
                
                // 登録メールと「既に登録済み」メールの両方を検索
                const regSearchCriteria = ['UNSEEN', ['SUBJECT', '会員登録の手続き']];
                const dupSearchCriteria = ['UNSEEN', ['SUBJECT', '既に登録済み']];
                
                if (targetEmail) {
                    regSearchCriteria.push(['TO', targetEmail]);
                    dupSearchCriteria.push(['TO', targetEmail]);
                }

                // まず「既に登録済み」メールを検索
                imap.search(dupSearchCriteria, (err, dupResults) => {
                    if (err) {
                        console.log('既登録メール検索エラー:', err.message);
                    }

                    // 「既に登録済み」メールがあるか確認
                    if (dupResults && dupResults.length > 0) {
                        const latestDupUid = dupResults[dupResults.length - 1];
                        const dupFetch = imap.fetch([latestDupUid], { bodies: '', markSeen: false });
                        
                        dupFetch.on('message', (msg) => {
                            let emailData = '';
                            msg.on('body', (stream) => {
                                stream.on('data', (chunk) => {
                                    emailData += chunk.toString('utf8');
                                });
                            });
                            msg.once('end', async () => {
                                try {
                                    const parsed = await simpleParser(emailData);
                                    const date = parsed.date;
                                    const now = new Date();
                                    const ageMinutes = (now - date) / 1000 / 60;

                                    // 10分以内なら「既に登録済み」として処理
                                    if (ageMinutes <= 10) {
                                        imap.addFlags([latestDupUid], ['\\Seen'], () => {});
                                        resolved = true;
                                        clearTimeout(timeout);
                                        imap.end();
                                        return resolve({
                                            status: 'skip',
                                            message: 'メールアドレスは既に登録済みです',
                                            ageMinutes: Math.round(ageMinutes)
                                        });
                                    }
                                } catch (e) {
                                    console.log('既登録メール解析エラー:', e.message);
                                }
                            });
                        });
                        
                        dupFetch.once('end', () => {
                            // 既登録チェック完了後、登録URLメールを検索
                            if (!resolved) {
                                searchRegUrl();
                            }
                        });
                    } else {
                        // 「既に登録済み」メールがない場合、直接登録URLを検索
                        searchRegUrl();
                    }
                });

                function searchRegUrl() {
                    imap.search(regSearchCriteria, (err, results) => {
                        currentPhase = 'search_done';
                        if (err) {
                            resolved = true;
                            clearTimeout(timeout);
                            imap.end();
                            return resolve({ status: 'error', message: '検索エラー: ' + err.message, phase: 'search' });
                        }

                        if (!results || results.length === 0) {
                            resolved = true;
                            clearTimeout(timeout);
                            imap.end();
                            return resolve({ 
                                status: 'pending', 
                                message: '未読の登録メールなし',
                                searchCriteria: JSON.stringify(regSearchCriteria),
                                targetEmail: targetEmail || 'none'
                            });
                        }

                        const unseenCount = results.length;
                        const latestUid = results[results.length - 1];
                        const fetch = imap.fetch([latestUid], { bodies: '', markSeen: false });

                        fetch.on('message', (msg) => {
                            let emailData = '';

                            msg.on('body', (stream) => {
                                stream.on('data', (chunk) => {
                                    emailData += chunk.toString('utf8');
                                });
                            });

                            msg.once('end', async () => {
                                try {
                                    const parsed = await simpleParser(emailData);
                                    const body = parsed.text || '';
                                    const subject = parsed.subject || '';
                                    const date = parsed.date;

                                    // 登録メールかチェック
                                    if (!subject.includes('会員登録')) {
                                        resolved = true;
                                        clearTimeout(timeout);
                                        imap.end();
                                        return resolve({
                                            status: 'pending',
                                            message: '最新の未読メールは登録メールではない',
                                            subject: subject,
                                            unseenCount: unseenCount
                                        });
                                    }

                                    // 10分以内のメールか確認
                                    const now = new Date();
                                    const ageMinutes = (now - date) / 1000 / 60;

                                    if (ageMinutes > 10) {
                                        resolved = true;
                                        clearTimeout(timeout);
                                        imap.end();
                                        return resolve({
                                            status: 'pending',
                                            message: '登録メールが古い（10分超過）',
                                            ageMinutes: Math.round(ageMinutes),
                                            subject: subject
                                        });
                                    }

                                    // 登録URL抽出
                                    // パターン: https://www.pokemoncenter-online.com/new-customer/?token=...
                                    const urlMatch = body.match(/https:\/\/www\.pokemoncenter-online\.com\/new-customer\/\?token=[^\s\n\r]+/);

                                    if (urlMatch) {
                                        // 既読にする
                                        imap.addFlags([latestUid], ['\\Seen'], () => {});
                                        
                                        resolved = true;
                                        clearTimeout(timeout);
                                        imap.end();
                                        return resolve({
                                            status: 'success',
                                            url: urlMatch[0],
                                            ageMinutes: Math.round(ageMinutes),
                                            messageDate: date.toISOString(),
                                            subject: subject,
                                            unseenCount: unseenCount
                                        });
                                    }

                                    resolved = true;
                                    clearTimeout(timeout);
                                    imap.end();
                                    return resolve({
                                        status: 'error',
                                        message: '登録URL抽出失敗',
                                        subject: subject,
                                        bodyPreview: body.substring(0, 500),
                                        unseenCount: unseenCount
                                    });
                                } catch (parseErr) {
                                    resolved = true;
                                    clearTimeout(timeout);
                                    imap.end();
                                    return resolve({ status: 'error', message: 'メール解析エラー: ' + parseErr.message, phase: 'parse' });
                                }
                            });
                        });

                        fetch.once('error', (err) => {
                            resolved = true;
                            clearTimeout(timeout);
                            imap.end();
                            resolve({ status: 'error', message: 'Fetchエラー: ' + err.message, phase: 'fetch' });
                        });

                        fetch.once('end', () => {
                            if (!resolved) {
                                setTimeout(() => {
                                    if (!resolved) {
                                        resolved = true;
                                        clearTimeout(timeout);
                                        imap.end();
                                        resolve({ status: 'pending', message: 'メール取得完了待ち', phase: 'fetch_end' });
                                    }
                                }, 5000);
                            }
                        });
                    });
                }
            });
        });

        imap.connect();
    });
}

// メール変更URL取得エンドポイント
app.all('/api/emailchange', async (req, res) => {
    const params = req.method === 'POST' ? req.body : req.query;
    const { host, port, user, pass, security, email } = params;

    if (!host || !port || !user || !pass) {
        return res.json({
            status: 'error',
            message: 'host, port, user, pass は必須です'
        });
    }

    const imapConfig = {
        user: user,
        password: pass,
        host: host,
        port: parseInt(port, 10),
        tls: security === 'SSL/TLS' || security === 'ssl' || security === 'tls' || port === '993',
        tlsOptions: { rejectUnauthorized: false },
        authTimeout: 15000,
        connTimeout: 15000
    };

    try {
        const result = await runWithMailboxLock(imapConfig, () =>
            fetchEmailChangeUrl(imapConfig, email)
        );
        return res.json(result);
    } catch (err) {
        return res.json({
            status: 'error',
            message: err.message
        });
    }
});

// メール変更URL取得関数
function fetchEmailChangeUrl(config, targetEmail) {
    return new Promise((resolve, reject) => {
        const imap = new Imap(config);
        let resolved = false;
        let currentPhase = 'init';

        console.log('IMAP接続開始 (emailchange):', config.host, config.port, config.user);

        const timeout = setTimeout(() => {
            if (!resolved) {
                resolved = true;
                try { imap.end(); } catch(e) {}
                resolve({ status: 'pending', message: 'タイムアウト（90秒）', phase: currentPhase });
            }
        }, 90000);

        imap.once('error', (err) => {
            console.log('IMAPエラー:', err.message);
            if (!resolved) {
                resolved = true;
                clearTimeout(timeout);
                resolve({ status: 'error', message: 'IMAP接続エラー: ' + err.message, phase: currentPhase });
            }
        });

        imap.once('ready', () => {
            console.log('IMAP ready (emailchange)');
            currentPhase = 'ready';
            imap.openBox('INBOX', false, (err, box) => {
                console.log('INBOX opened (emailchange)');
                currentPhase = 'openbox';
                if (err) {
                    resolved = true;
                    clearTimeout(timeout);
                    imap.end();
                    return resolve({ status: 'error', message: 'INBOX開けない: ' + err.message, phase: 'openbox' });
                }

                currentPhase = 'search';
                
                // メールアドレス変更確認メールを検索（件名で判定）
                const searchCriteria = ['UNSEEN', ['SUBJECT', 'メールアドレス変更']];
                
                if (targetEmail) {
                    searchCriteria.push(['TO', targetEmail]);
                }

                imap.search(searchCriteria, (err, results) => {
                    currentPhase = 'search_done';
                    if (err) {
                        resolved = true;
                        clearTimeout(timeout);
                        imap.end();
                        return resolve({ status: 'error', message: '検索エラー: ' + err.message, phase: 'search' });
                    }

                    if (!results || results.length === 0) {
                        resolved = true;
                        clearTimeout(timeout);
                        imap.end();
                        return resolve({ 
                            status: 'pending', 
                            message: '未読のメール変更確認メールなし',
                            searchCriteria: JSON.stringify(searchCriteria),
                            targetEmail: targetEmail || 'none'
                        });
                    }

                    const unseenCount = results.length;
                    console.log('メール変更メール件数:', unseenCount);
                    
                    // 最新のメールのみ取得
                    const latestUid = results[results.length - 1];
                    currentPhase = 'fetch';
                    const fetch = imap.fetch([latestUid], { bodies: '', markSeen: false });

                    fetch.on('message', (msg) => {
                        let emailData = '';
                        msg.on('body', (stream) => {
                            stream.on('data', (chunk) => {
                                emailData += chunk.toString('utf8');
                            });
                        });
                        msg.once('end', async () => {
                            currentPhase = 'parse';
                            try {
                                const parsed = await simpleParser(emailData);
                                const body = parsed.text || '';
                                const date = parsed.date;
                                const subject = parsed.subject || '';
                                const now = new Date();
                                const ageMinutes = (now - date) / 1000 / 60;

                                console.log('メール変更メール解析:', subject, '経過時間:', Math.round(ageMinutes), '分');

                                // 10分以内のメールのみ有効
                                if (ageMinutes > 10) {
                                    resolved = true;
                                    clearTimeout(timeout);
                                    imap.end();
                                    return resolve({
                                        status: 'pending',
                                        message: 'メールが古い（10分超過）',
                                        ageMinutes: Math.round(ageMinutes),
                                        subject: subject
                                    });
                                }

                                // メール変更確認URL抽出
                                const urlMatch = body.match(/https:\/\/www\.pokemoncenter-online\.com\/mail-change-complete\/\?token=[^\s\n]+/);

                                if (urlMatch) {
                                    // 既読にする
                                    imap.addFlags([latestUid], ['\\Seen'], () => {});
                                    
                                    resolved = true;
                                    clearTimeout(timeout);
                                    imap.end();
                                    return resolve({
                                        status: 'success',
                                        url: urlMatch[0].trim(),
                                        ageMinutes: Math.round(ageMinutes),
                                        messageDate: date.toISOString(),
                                        subject: subject,
                                        unseenCount: unseenCount
                                    });
                                }

                                resolved = true;
                                clearTimeout(timeout);
                                imap.end();
                                return resolve({
                                    status: 'error',
                                    message: 'メール変更URL抽出失敗',
                                    subject: subject,
                                    bodyPreview: body.substring(0, 500),
                                    unseenCount: unseenCount
                                });
                            } catch (parseErr) {
                                resolved = true;
                                clearTimeout(timeout);
                                imap.end();
                                return resolve({ status: 'error', message: 'メール解析エラー: ' + parseErr.message, phase: 'parse' });
                            }
                        });
                    });

                    fetch.once('error', (err) => {
                        resolved = true;
                        clearTimeout(timeout);
                        imap.end();
                        resolve({ status: 'error', message: 'Fetchエラー: ' + err.message, phase: 'fetch' });
                    });

                    fetch.once('end', () => {
                        if (!resolved) {
                            setTimeout(() => {
                                if (!resolved) {
                                    resolved = true;
                                    clearTimeout(timeout);
                                    imap.end();
                                    resolve({ status: 'pending', message: 'メール取得完了待ち', phase: 'fetch_end' });
                                }
                            }, 5000);
                        }
                    });
                });
            });
        });

        imap.connect();
    });
}

// メール変更完了確認エンドポイント
app.all('/api/emailchangecomplete', async (req, res) => {
    const params = req.method === 'POST' ? req.body : req.query;
    const { host, port, user, pass, security, email } = params;

    if (!host || !port || !user || !pass) {
        return res.json({
            status: 'error',
            message: 'host, port, user, pass は必須です'
        });
    }

    const imapConfig = {
        user: user,
        password: pass,
        host: host,
        port: parseInt(port, 10),
        tls: security === 'SSL/TLS' || security === 'ssl' || security === 'tls' || port === '993',
        tlsOptions: { rejectUnauthorized: false },
        authTimeout: 15000,
        connTimeout: 15000
    };

    try {
        const result = await runWithMailboxLock(imapConfig, () =>
            fetchEmailChangeComplete(imapConfig, email)
        );
        return res.json(result);
    } catch (err) {
        return res.json({
            status: 'error',
            message: err.message
        });
    }
});

// メール変更完了確認関数
function fetchEmailChangeComplete(config, targetEmail) {
    return new Promise((resolve, reject) => {
        const imap = new Imap(config);
        let resolved = false;
        let currentPhase = 'init';

        console.log('IMAP接続開始 (emailchangecomplete):', config.host, config.port, config.user);

        const timeout = setTimeout(() => {
            if (!resolved) {
                resolved = true;
                try { imap.end(); } catch(e) {}
                resolve({ status: 'pending', message: 'タイムアウト（90秒）', phase: currentPhase });
            }
        }, 90000);

        imap.once('error', (err) => {
            console.log('IMAPエラー:', err.message);
            if (!resolved) {
                resolved = true;
                clearTimeout(timeout);
                resolve({ status: 'error', message: 'IMAP接続エラー: ' + err.message, phase: currentPhase });
            }
        });

        imap.once('ready', () => {
            console.log('IMAP ready (emailchangecomplete)');
            currentPhase = 'ready';
            imap.openBox('INBOX', false, (err, box) => {
                console.log('INBOX opened (emailchangecomplete)');
                currentPhase = 'openbox';
                if (err) {
                    resolved = true;
                    clearTimeout(timeout);
                    imap.end();
                    return resolve({ status: 'error', message: 'INBOX開けない: ' + err.message, phase: 'openbox' });
                }

                currentPhase = 'search';
                
                // 会員情報変更完了メールを検索（件名で判定）
                const searchCriteria = ['UNSEEN', ['SUBJECT', '会員情報変更完了']];
                
                if (targetEmail) {
                    searchCriteria.push(['TO', targetEmail]);
                }

                imap.search(searchCriteria, (err, results) => {
                    currentPhase = 'search_done';
                    if (err) {
                        resolved = true;
                        clearTimeout(timeout);
                        imap.end();
                        return resolve({ status: 'error', message: '検索エラー: ' + err.message, phase: 'search' });
                    }

                    if (!results || results.length === 0) {
                        resolved = true;
                        clearTimeout(timeout);
                        imap.end();
                        return resolve({ 
                            status: 'pending', 
                            message: '未読の完了メールなし',
                            searchCriteria: JSON.stringify(searchCriteria),
                            targetEmail: targetEmail || 'none'
                        });
                    }

                    const unseenCount = results.length;
                    console.log('完了メール件数:', unseenCount);
                    
                    // 最新のメールのみ取得
                    const latestUid = results[results.length - 1];
                    currentPhase = 'fetch';
                    const fetch = imap.fetch([latestUid], { bodies: '', markSeen: false });

                    fetch.on('message', (msg) => {
                        let emailData = '';
                        msg.on('body', (stream) => {
                            stream.on('data', (chunk) => {
                                emailData += chunk.toString('utf8');
                            });
                        });
                        msg.once('end', async () => {
                            currentPhase = 'parse';
                            try {
                                const parsed = await simpleParser(emailData);
                                const body = parsed.text || '';
                                const date = parsed.date;
                                const subject = parsed.subject || '';
                                const now = new Date();
                                const ageMinutes = (now - date) / 1000 / 60;

                                console.log('完了メール解析:', subject, '経過時間:', Math.round(ageMinutes), '分');

                                // 5分以内のメールのみ有効
                                if (ageMinutes > 5) {
                                    resolved = true;
                                    clearTimeout(timeout);
                                    imap.end();
                                    return resolve({
                                        status: 'pending',
                                        message: 'メールが古い（5分超過）',
                                        ageMinutes: Math.round(ageMinutes),
                                        subject: subject
                                    });
                                }

                                // 完了メールの内容を確認
                                if (body.includes('会員情報の変更が完了しました')) {
                                    // 既読にする
                                    imap.addFlags([latestUid], ['\\Seen'], () => {});
                                    
                                    resolved = true;
                                    clearTimeout(timeout);
                                    imap.end();
                                    return resolve({
                                        status: 'success',
                                        message: '会員情報変更完了',
                                        ageMinutes: Math.round(ageMinutes),
                                        messageDate: date.toISOString(),
                                        subject: subject,
                                        unseenCount: unseenCount
                                    });
                                }

                                resolved = true;
                                clearTimeout(timeout);
                                imap.end();
                                return resolve({
                                    status: 'pending',
                                    message: '完了メールの内容が一致しない',
                                    subject: subject,
                                    bodyPreview: body.substring(0, 200),
                                    unseenCount: unseenCount
                                });
                            } catch (parseErr) {
                                resolved = true;
                                clearTimeout(timeout);
                                imap.end();
                                return resolve({ status: 'error', message: 'メール解析エラー: ' + parseErr.message, phase: 'parse' });
                            }
                        });
                    });

                    fetch.once('error', (err) => {
                        resolved = true;
                        clearTimeout(timeout);
                        imap.end();
                        resolve({ status: 'error', message: 'Fetchエラー: ' + err.message, phase: 'fetch' });
                    });

                    fetch.once('end', () => {
                        if (!resolved) {
                            setTimeout(() => {
                                if (!resolved) {
                                    resolved = true;
                                    clearTimeout(timeout);
                                    imap.end();
                                    resolve({ status: 'pending', message: 'メール取得完了待ち', phase: 'fetch_end' });
                                }
                            }, 5000);
                        }
                    });
                });
            });
        });

        imap.connect();
    });
}

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});