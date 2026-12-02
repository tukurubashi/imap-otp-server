const express = require('express');
const Imap = require('imap');
const { simpleParser } = require('mailparser');

const app = express();
app.use(express.json());

// Zoho等は同時IMAP接続数に上限あり → 同一メールボックスの処理を直列化＋クールダウン
const mailboxChains = new Map();
const mailboxLastDone = new Map();
const MAILBOX_COOLDOWN_MS = 400;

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
    const { host, port, user, pass, security, targetEmail, notBefore, mailbox } = params;
    const notBeforeMs = notBefore ? parseInt(notBefore, 10) : 0;
    const otpMailbox = DEFAULT_OTP_MAILBOX;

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
            fetchOTP(imapConfig, String(targetEmail).trim(), notBeforeMs, otpMailbox)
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
// 受信からこの秒数以内だけ採用
const OTP_MAX_AGE_SECONDS = 600;
const MAX_UIDS_TO_SCAN = 6;
const REQUEST_TIMEOUT_MS = 12000;
const IMAP_SEARCH_TIMEOUT_MS = 4000;
const FETCH_BODY_TIMEOUT_MS = 3500;
// notBefore よりこれだけ前のメールは古いOTPとみなす（端末JSと同程度の猶予）
const NOT_BEFORE_GRACE_MS = 120000;
const POKEMON_OTP_FROM = 'pokemoncenter-online.com';
const DEFAULT_OTP_MAILBOX = 'INBOX';

function normalizeMailbox(mailbox) {
    const m = String(mailbox || DEFAULT_OTP_MAILBOX).trim();
    if (!m) return DEFAULT_OTP_MAILBOX;
    return m.replace(/[/\\]+/g, '');
}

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
    return ageSec >= 0 && ageSec <= OTP_MAX_AGE_SECONDS;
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

function imapOpenBox(imap, mailbox, readOnly = false) {
    const boxName = normalizeMailbox(mailbox);
    return new Promise((resolve, reject) => {
        imap.openBox(boxName, readOnly, (err, box) => {
            if (err) reject(err);
            else resolve({ box, mailbox: boxName });
        });
    });
}

async function imapOpenOtpMailbox(imap) {
    const opened = await imapOpenBox(imap, DEFAULT_OTP_MAILBOX, false);
    return {
        box: opened.box,
        mailbox: opened.mailbox,
        mailboxFallback: false
    };
}

// Zohoは検索前に再SELECTしないと新着がSEARCHに乗らないことがある
function imapMailboxRefresh(imap, mailbox) {
    const boxName = normalizeMailbox(mailbox);
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('メールボックス更新タイムアウト')), 8000);
        imap.closeBox(false, (closeErr) => {
            if (closeErr) {
                clearTimeout(timer);
                reject(closeErr);
                return;
            }
            imap.openBox(boxName, false, (openErr, box) => {
                clearTimeout(timer);
                if (openErr) reject(openErr);
                else resolve(box);
            });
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
    d.setSeconds(d.getSeconds() - 10);
    return d;
}

function capLatestUids(uids, limit = MAX_UIDS_TO_SCAN) {
    const sorted = [...uids].sort((a, b) => a - b);
    if (sorted.length <= limit) return sorted;
    return sorted.slice(-limit);
}

const RECENT_SCAN = 30;

function fetchRecentSeqHeaders(imap, total, count) {
    const start = Math.max(1, total - count + 1);
    const range = start + ':' + total;
    return new Promise((resolve, reject) => {
        const rows = [];
        let pending = 0;
        let ended = false;
        let settled = false;
        const finish = () => {
            if (settled || !ended || pending > 0) return;
            settled = true;
            clearTimeout(timer);
            resolve(rows);
        };
        const timer = setTimeout(() => {
            if (settled) return;
            settled = true;
            resolve(rows);
        }, 6000);
        let f;
        try {
            f = imap.seq.fetch(range, {
                bodies: 'HEADER.FIELDS (FROM TO SUBJECT DATE DELIVERED-TO X-DELIVERED-TO)',
                markSeen: false
            });
        } catch (e) {
            clearTimeout(timer);
            reject(e);
            return;
        }
        f.on('message', (msg) => {
            pending++;
            let uid = null;
            let header = '';
            msg.on('attributes', (attrs) => {
                if (attrs && attrs.uid) uid = attrs.uid;
            });
            msg.on('body', (stream) => {
                stream.on('data', (chunk) => { header += chunk.toString('utf8'); });
            });
            msg.once('end', () => {
                if (uid) rows.push({ uid, header });
                pending--;
                finish();
            });
        });
        f.once('error', (err) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            reject(err);
        });
        f.once('end', () => {
            ended = true;
            finish();
        });
    });
}

function headerLooksLikeOtp(header) {
    const h = String(header || '');
    return /pokemoncenter-online|pb-noreply|pokemoncenter|パスコード|ログイン用/i.test(h);
}

async function scanMailboxRecent(imap, mailbox) {
    const opened = await imapOpenBox(imap, mailbox, false);
    const total = (opened.box && opened.box.messages && opened.box.messages.total) || 0;
    if (!total) {
        return { mailbox: opened.mailbox, uids: [], total: 0, scanned: 0 };
    }
    const rows = await fetchRecentSeqHeaders(imap, total, RECENT_SCAN);
    const uids = rows.filter((row) => headerLooksLikeOtp(row.header)).map((row) => row.uid);
    return {
        mailbox: opened.mailbox,
        uids,
        total,
        scanned: rows.length
    };
}

async function gatherOtpCandidateUids(imap) {
    const tried = ['recent_headers_no_search'];
    const boxes = [DEFAULT_OTP_MAILBOX, 'PokeOTP'];
    let last = null;
    for (const name of boxes) {
        try {
            const scanned = await scanMailboxRecent(imap, name);
            tried.push(`${scanned.mailbox}:scanned${scanned.scanned}:hit${scanned.uids.length}`);
            last = scanned;
            if (scanned.uids.length > 0) {
                return {
                    uids: capLatestUids(scanned.uids, MAX_UIDS_TO_SCAN),
                    source: 'recent_header_' + scanned.mailbox,
                    tried,
                    mailbox: scanned.mailbox,
                    pokemonCount: scanned.uids.length,
                    scanned: scanned.scanned,
                    inboxTotal: scanned.total
                };
            }
        } catch (e) {
            tried.push(name + '_fail');
            console.log('フォルダスキップ:', name, e.message);
        }
    }
    return {
        uids: [],
        source: 'recent_header_none',
        tried,
        mailbox: last ? last.mailbox : DEFAULT_OTP_MAILBOX,
        pokemonCount: 0,
        scanned: last ? last.scanned : 0,
        inboxTotal: last ? last.total : 0
    };
}

function parseHeaderDate(headerBlock) {
    const m = String(headerBlock || '').match(/^Date:\s*(.+)$/im);
    if (!m) return null;
    const d = new Date(m[1].trim());
    return Number.isNaN(d.getTime()) ? null : d;
}

function messageEnvelopeDate(meta) {
    return parseHeaderDate(meta.header) || meta.internalDate || null;
}

function headerFromPokemon(header) {
    return /pokemoncenter-online|pb-noreply|pokemoncenter/i.test(String(header || ''));
}

function headerTargetMatch(headerBlock, targetEmail) {
    const target = normalizeEmail(targetEmail);
    if (!target) return false;
    const addrs = extractEmailsFromHeaderText(headerBlock);
    if (addrs.has(target)) return true;
    return String(headerBlock || '').toLowerCase().includes(target);
}

function envelopeTimeWindowOk(meta, notBeforeMs) {
    const date = messageEnvelopeDate(meta);
    if (!date || Number.isNaN(date.getTime())) return false;
    if (!isWithinOtpAge(date)) return false;
    if (notBeforeMs && date.getTime() < notBeforeMs - NOT_BEFORE_GRACE_MS) return false;
    return true;
}

function envelopeMetaPassesStrict(meta, targetEmail, notBeforeMs) {
    const header = String(meta.header || '');
    if (!headerTargetMatch(header, targetEmail)) return false;
    if (!envelopeTimeWindowOk(meta, notBeforeMs)) return false;
    if (headerFromPokemon(header)) return true;
    return /パスコード|ログイン/i.test(header);
}

function envelopeMetaPassesRelaxed(meta, notBeforeMs) {
    const header = String(meta.header || '');
    if (!headerFromPokemon(header) && !/パスコード|ログイン/i.test(header)) return false;
    return envelopeTimeWindowOk(meta, notBeforeMs);
}

function fetchEnvelopeHeadersBatch(imap, uids) {
    return new Promise((resolve, reject) => {
        const byUid = new Map();
        if (!uids.length) return resolve(byUid);

        let settled = false;
        const finish = (err, map) => {
            if (settled) return;
            settled = true;
            if (err) reject(err);
            else resolve(map || byUid);
        };

        const timer = setTimeout(() => finish(new Error('エンベロープ取得タイムアウト')), FETCH_ENVELOPE_TIMEOUT_MS);
        const f = imap.fetch(uids, {
            bodies: 'HEADER.FIELDS (FROM TO CC SUBJECT DATE DELIVERED-TO X-DELIVERED-TO ENVELOPE-TO X-ORIGINAL-TO X-ZM-ORIGINAL-RECIPIENT)',
            markSeen: false
        });

        f.on('message', (msg) => {
            let uid;
            let headerData = '';
            let internalDate = null;
            msg.on('attributes', (attrs) => {
                if (!attrs) return;
                uid = attrs.uid;
                if (attrs.date) internalDate = new Date(attrs.date);
            });
            msg.on('body', (stream) => {
                stream.on('data', (chunk) => {
                    headerData += chunk.toString('utf8');
                });
            });
            msg.once('end', () => {
                if (uid) byUid.set(uid, { header: headerData, internalDate });
            });
        });
        f.once('error', (err) => {
            clearTimeout(timer);
            finish(err);
        });
        f.once('end', () => {
            clearTimeout(timer);
            finish(null, byUid);
        });
    });
}

async function filterUidsByEnvelope(imap, uids, targetEmail, notBeforeMs, dedicatedMailbox) {
    const sorted = [...uids].sort((a, b) => b - a);
    let headersMap;
    try {
        headersMap = await fetchEnvelopeHeadersBatch(imap, sorted);
    } catch (e) {
        console.log('エンベロープスキップ:', e.message);
        return { uids: [], envelopeFiltered: false, envelopeError: e.message };
    }

    const strict = [];
    const relaxed = [];
    for (const uid of sorted) {
        const meta = headersMap.get(uid);
        if (!meta) continue;
        if (envelopeMetaPassesStrict(meta, targetEmail, notBeforeMs)) {
            strict.push(uid);
        } else if (dedicatedMailbox && envelopeMetaPassesRelaxed(meta, notBeforeMs)) {
            relaxed.push(uid);
        }
    }

    const envelopeRelaxed = strict.length === 0 && relaxed.length > 0;
    const chosen = strict.length > 0 ? strict : relaxed;

    return {
        uids: capLatestUids(chosen, MAX_UIDS_TO_SCAN),
        envelopeFiltered: true,
        envelopeScanned: sorted.length,
        freshCount: chosen.length,
        envelopeStrictCount: strict.length,
        envelopeRelaxed: envelopeRelaxed || undefined
    };
}

function fetchMessages(imap, uids) {
    return new Promise((resolve, reject) => {
        const byUid = new Map();
        if (!uids.length) return resolve(byUid);

        let pending = 0;
        let ended = false;
        let settled = false;
        const finish = () => {
            if (settled || !ended || pending > 0) return;
            settled = true;
            clearTimeout(timer);
            resolve(byUid);
        };

        const timer = setTimeout(() => {
            if (settled) return;
            settled = true;
            resolve(byUid);
        }, 8000);

        const f = imap.fetch(uids, { bodies: '', markSeen: false });
        f.on('message', (msg) => {
            pending++;
            let uid;
            let emailData = '';
            msg.on('attributes', (attrs) => {
                uid = attrs && attrs.uid;
            });
            msg.on('body', (stream) => {
                stream.on('data', (chunk) => {
                    emailData += chunk.toString('utf8');
                });
            });
            msg.once('end', async () => {
                try {
                    if (uid) {
                        const parsed = await simpleParser(emailData);
                        byUid.set(uid, parsed);
                    }
                } catch (e) { /* skip */ }
                pending--;
                finish();
            });
        });
        f.once('error', (err) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            reject(err);
        });
        f.once('end', () => {
            ended = true;
            finish();
        });
    });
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

    const sorted = [...uids].sort((a, b) => b - a);
    let checked = 0;
    let lastReject = 'no_match';
    let nearMiss = null;
    let parsedMap;
    try {
        parsedMap = await fetchMessages(imap, sorted);
    } catch (e) {
        return { _reject: 'fetch_fail:' + e.message, checkedMessages: 0, targetEmail: target };
    }

    for (const uid of sorted) {
        const parsed = parsedMap.get(uid);
        if (!parsed) continue;
        checked++;
        const subject = parsed.subject || '';

        const date = parsed.date ? new Date(parsed.date) : null;
        if (!date || Number.isNaN(date.getTime())) {
            lastReject = 'no_date';
            continue;
        }

        const ageSec = (Date.now() - date.getTime()) / 1000;
        if (!isWithinOtpAge(date)) {
            lastReject = `too_old_${Math.round(ageSec)}s_limit${OTP_MAX_AGE_SECONDS}s`;
            continue;
        }

        if (notBeforeMs && date.getTime() < notBeforeMs - NOT_BEFORE_GRACE_MS) {
            lastReject = 'before_login';
            continue;
        }

        if (!emailMatchesTarget(parsed, targetEmail)) {
            lastReject = 'email_mismatch';
            nearMiss = {
                subject,
                ageSec: Math.round(ageSec),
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
                ageSec: Math.round(ageSec),
                bodyPreview: body.substring(0, 120)
            };
            continue;
        }

        imap.addFlags([uid], ['\\Seen'], () => {});
        return {
            status: 'success',
            code,
            ageMinutes: Math.round((ageSec / 60) * 10) / 10,
            messageDate: date.toISOString(),
            subject,
            matchedUid: uid,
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

function fetchOTP(config, targetEmail, notBeforeMs, preferredMailbox) {
    return new Promise((resolve) => {
        const imap = new Imap(config);
        let resolved = false;
        let activeMailbox = normalizeMailbox(preferredMailbox);
        let mailboxFallback = false;
        const done = (result) => {
            if (resolved) return;
            resolved = true;
            clearTimeout(timeout);
            try { imap.end(); } catch (e) { /* ignore */ }
            resolve({
                mailbox: activeMailbox,
                mailboxRequested: normalizeMailbox(preferredMailbox),
                mailboxFallback: mailboxFallback || undefined,
                ...result
            });
        };

        console.log('IMAP接続開始:', config.host, config.port, config.user, 'mbox:', normalizeMailbox(preferredMailbox), 'target:', targetEmail || 'none', 'notBefore:', notBeforeMs || 'none');

        const timeout = setTimeout(() => {
            done({ status: 'pending', message: 'タイムアウト（12秒）', phase: 'timeout' });
        }, REQUEST_TIMEOUT_MS);

        imap.once('error', (err) => {
            done({ status: 'error', message: 'IMAP接続エラー: ' + err.message });
        });

        imap.once('ready', () => {
            gatherOtpCandidateUids(imap).then(async (gathered) => {
                activeMailbox = gathered.mailbox || DEFAULT_OTP_MAILBOX;
                const boxInfo = {
                    total: gathered.inboxTotal,
                    unseen: undefined
                };

                try {
                    const uids = gathered.uids;
                    const source = gathered.source;

                    if (uids.length === 0) {
                        return done({
                            status: 'pending',
                            message: `末尾${gathered.scanned || 0}通にポケセンOTPなし（INBOXとPokeOTP）`,
                            targetEmail: targetEmail || 'none',
                            source,
                            inboxTotal: boxInfo.total,
                            searchTried: gathered.tried.join(','),
                            pokemonCount: 0,
                            scanned: gathered.scanned,
                            notBefore: notBeforeMs || undefined
                        });
                    }

                    const success = await tryOtpFromUids(imap, uids, targetEmail, notBeforeMs);
                    if (success && success.status === 'success') {
                        success.source = source;
                        success.candidateCount = uids.length;
                        success.inboxUnseen = boxInfo.unseen;
                        success.searchTried = gathered.tried.join(',');
                        success.pokemonCount = gathered.pokemonCount;
                        return done(success);
                    }

                    const rejectHint = success && success._reject ? success._reject : 'no_match';
                    return done({
                        status: 'pending',
                        message: `INBOX候補${uids.length}件、有効パスコードなし (${rejectHint})`,
                        targetEmail: targetEmail || 'none',
                        candidateCount: uids.length,
                        source,
                        inboxTotal: boxInfo.total,
                        inboxUnseen: boxInfo.unseen,
                        lastReject: rejectHint,
                        nearMiss: success && success.nearMiss ? success.nearMiss : undefined,
                        pokemonCount: gathered.pokemonCount,
                        searchTried: gathered.tried.join(','),
                        notBefore: notBeforeMs || undefined,
                        notBeforeIso: notBeforeMs ? new Date(notBeforeMs).toISOString() : undefined
                    });
                } catch (searchErr) {
                    return done({ status: 'error', message: searchErr.message, inboxTotal: boxInfo.total });
                }
            }).catch((err) => {
                const msg = err.message || String(err);
                const concurrent = /SELECT failed|UNAVAILABLE|maximum|too many|limit/i.test(msg);
                const missingBox = /unknown|does not exist|not exist|invalid/i.test(msg);
                return done({
                    status: concurrent ? 'pending' : 'error',
                    message: concurrent
                        ? `メールボックス混雑（同時接続上限）: ${msg}`
                        : (missingBox
                            ? `フォルダ「${normalizeMailbox(preferredMailbox)}」がありません（Zohoで作成＋フィルタ確認）`
                            : 'メールボックスを開けない: ' + msg),
                    phase: 'openbox',
                    retryAfterSec: concurrent ? 15 : undefined
                });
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