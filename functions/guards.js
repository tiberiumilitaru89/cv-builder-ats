// @ts-check
/**
 * SEC-001: Shared request guards for HTTP Cloud Functions — App Check, Firebase ID token, atomic Firestore
 * rate limiting (fail-closed) — plus small shared helpers (TTL dates, headers).
 * Dependency-injected: index.js wires the real Admin SDK; tests inject in-memory fakes (no network).
 */
const {
    getCorrelationId,
    sendProblem,
    validateBrowserRequestOrigin,
    extractClientIp,
    hashRateLimitKey
} = require('./security-core');

const DAY_MS = 24 * 60 * 60 * 1000;
const TTL_DAYS = Object.freeze({
    auditLog: 400,
    processedEvent: 90,
    checkoutSession: 30,
    stripePayment: 400,
    deadLetter: 90
});

const RATE_LIMITS = Object.freeze({
    pdfPerUser: { limit: 6, windowMs: 2 * 60 * 1000 },
    pdfAnonymousPerIp: { limit: 3, windowMs: 2 * 60 * 1000 },
    pdfAnonymousGlobal: { limit: 30, windowMs: 2 * 60 * 1000 },
    checkoutPerUser: { limit: 5, windowMs: 10 * 60 * 1000 },
    deleteAccountPerUser: { limit: 3, windowMs: 60 * 60 * 1000 }
});

/**
 * @param {number} nowMs
 * @param {number} days
 * @returns {Date}
 */
function ttlDate(nowMs, days) {
    return new Date(nowMs + days * DAY_MS);
}

/** @param {unknown} v @returns {string | null} */
function str(v) {
    return typeof v === 'string' && v.trim() ? v.trim() : null;
}

/** @param {unknown} v @returns {number} */
function normalizeCredits(v) {
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

/** @param {any} res @param {string} correlationId */
function setSecurityHeaders(res, correlationId) {
    if (typeof res.setHeader === 'function') {
        res.setHeader('Cache-Control', 'private, no-store, max-age=0');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Correlation-ID', correlationId);
    }
}

/** @param {any} req @param {string} name @returns {string} */
function header(req, name) {
    const v = req && req.headers ? req.headers[name] : undefined;
    return typeof v === 'string' ? v.trim() : '';
}

// ════════════════════════════════════════════════════════════════
// SEC-001: Atomic Firestore rate limiter (fixed window, fail-closed)
// ════════════════════════════════════════════════════════════════
/**
 * @param {{ db: any, now?: () => number }} deps
 */
function createRateLimiter({ db, now = () => Date.now() }) {
    return {
        /**
         * Atomically consumes one unit from the bucket. Throws on any Firestore error — callers MUST fail closed.
         * @param {string} rawKey e.g. "pdf:uid:<uid>"; hashed before storage (no raw uid/IP in doc ids)
         * @param {{ limit: number, windowMs: number }} policy
         * @returns {Promise<{ limited: boolean, count: number }>}
         */
        async consume(rawKey, policy) {
            const ref = db.collection('rate_limits').doc(hashRateLimitKey(rawKey));
            return db.runTransaction(async (tx) => {
                const snap = await tx.get(ref);
                const nowMs = now();
                const data = snap.exists ? snap.data() || {} : {};
                const windowStart = Number(data.windowStart);
                const count = Number(data.count);
                if (!snap.exists || !Number.isFinite(windowStart) || nowMs - windowStart >= policy.windowMs || !Number.isFinite(count)) {
                    tx.set(ref, { count: 1, windowStart: nowMs, expireAt: new Date(nowMs + policy.windowMs + DAY_MS) });
                    return { limited: false, count: 1 };
                }
                if (count >= policy.limit) {
                    return { limited: true, count };
                }
                tx.update(ref, { count: count + 1 });
                return { limited: false, count: count + 1 };
            });
        }
    };
}

// ════════════════════════════════════════════════════════════════
// SEC-001: App Check + Firebase Auth guards for HTTP functions
// ════════════════════════════════════════════════════════════════
/**
 * @param {any} req
 * @param {{ appCheck: any, enforce: boolean }} deps
 * @returns {Promise<{ ok: boolean, reason: string }>}
 */
async function verifyAppCheckRequest(req, { appCheck, enforce }) {
    if (!enforce) return { ok: true, reason: 'not_enforced' };
    const token = header(req, 'x-firebase-appcheck');
    if (!token) return { ok: false, reason: 'missing_app_check_token' };
    try {
        await appCheck.verifyToken(token);
        return { ok: true, reason: 'verified' };
    } catch (_) {
        return { ok: false, reason: 'invalid_app_check_token' };
    }
}

/**
 * Verifies `Authorization: Bearer <Firebase ID token>` (header only; body tokens are no longer accepted).
 * @param {any} req
 * @param {{ auth: any, checkRevoked?: boolean }} deps
 * @returns {Promise<{ status: 'ok', uid: string, decoded: any } | { status: 'missing' } | { status: 'invalid' }>}
 */
async function verifyBearer(req, { auth, checkRevoked = false }) {
    const match = header(req, 'authorization').match(/^Bearer\s+(.+)$/i);
    if (!match) return { status: 'missing' };
    try {
        const decoded = await auth.verifyIdToken(match[1].trim(), checkRevoked);
        if (!decoded || typeof decoded.uid !== 'string' || !decoded.uid) return { status: 'invalid' };
        return { status: 'ok', uid: decoded.uid, decoded };
    } catch (_) {
        return { status: 'invalid' };
    }
}

/**
 * Common prelude for authenticated, browser-originated POST endpoints:
 * method → Origin/Fetch-Metadata → payload size → App Check → ID token → per-uid rate limit (fail-closed).
 * Sends the RFC 7807 problem itself and returns null when the request must stop.
 * @param {any} req
 * @param {any} res
 * @param {{ path: string, correlationId: string, deps: any, rateLimit: { limit: number, windowMs: number }, rateKeyPrefix: string, checkRevoked?: boolean }} opts
 * @returns {Promise<{ uid: string, decoded: any } | null>}
 */
async function guardAuthenticatedPost(req, res, opts) {
    const { path, correlationId, deps, rateLimit, rateKeyPrefix, checkRevoked = false } = opts;
    const log = deps.log || (() => {});
    if (req.method !== 'POST') {
        sendProblem(res, 405, 'Method Not Allowed', 'Only POST is allowed.', path, correlationId);
        return null;
    }
    const originCheck = validateBrowserRequestOrigin(req);
    if (!originCheck.allowed) {
        log('warn', 'Blocked request origin', correlationId, { path, reason: originCheck.reason });
        sendProblem(res, 403, 'Forbidden Origin', 'Originea cererii nu este autorizată.', path, correlationId);
        return null;
    }
    const rawLen = req.rawBody ? req.rawBody.length : Buffer.byteLength(JSON.stringify(req.body || {}), 'utf8');
    if (rawLen > 16 * 1024) {
        sendProblem(res, 413, 'Payload Too Large', 'Payload prea mare.', path, correlationId);
        return null;
    }
    const appCheckResult = await verifyAppCheckRequest(req, { appCheck: deps.appCheck, enforce: deps.appCheckEnforced() });
    if (!appCheckResult.ok) {
        log('warn', 'App Check verification failed', correlationId, { path, reason: appCheckResult.reason });
        sendProblem(res, 401, 'App Check Required', 'Cererea nu provine dintr-o aplicație verificată.', path, correlationId);
        return null;
    }
    const authResult = await verifyBearer(req, { auth: deps.auth, checkRevoked });
    if (authResult.status !== 'ok') {
        sendProblem(res, 401, 'Authentication Required', 'Autentificare necesară sau sesiune expirată.', path, correlationId);
        return null;
    }
    try {
        const rl = await deps.rateLimiter.consume(`${rateKeyPrefix}:uid:${authResult.uid}`, rateLimit);
        if (rl.limited) {
            sendProblem(res, 429, 'Too Many Requests', 'Prea multe solicitări. Încearcă din nou mai târziu.', path, correlationId);
            return null;
        }
    } catch (_) {
        log('error', 'Rate limiter unavailable (fail-closed)', correlationId, { path });
        sendProblem(res, 503, 'Service Unavailable', 'Serviciu temporar indisponibil.', path, correlationId);
        return null;
    }
    return { uid: authResult.uid, decoded: authResult.decoded };
}

/**
 * SEC-001: Gate for the PDF renderer, executed before any Firestore credit logic or Chromium launch.
 * Authenticated callers are rate-limited per uid; anonymous callers only when PDF_ALLOW_ANONYMOUS=true,
 * then per client IP plus a global anonymous bucket. Every limiter error fails closed (503).
 * @param {any} req
 * @param {{ auth: any, appCheck: any, appCheckEnforced: () => boolean, rateLimiter: any, allowAnonymous: () => boolean }} deps
 * @returns {Promise<{ ok: true, uid: string | null } | { ok: false, status: number, title: string, detail: string, reason: string }>}
 */
async function authorizePdfRequest(req, deps) {
    const appCheckResult = await verifyAppCheckRequest(req, { appCheck: deps.appCheck, enforce: deps.appCheckEnforced() });
    if (!appCheckResult.ok) {
        return { ok: false, status: 401, title: 'App Check Required', detail: 'Cererea nu provine dintr-o aplicație verificată.', reason: appCheckResult.reason };
    }
    const authResult = await verifyBearer(req, { auth: deps.auth });
    if (authResult.status === 'invalid') {
        return { ok: false, status: 401, title: 'Invalid Authentication Token', detail: 'Sesiunea de autentificare a expirat. Reîncarcă sesiunea și încearcă din nou.', reason: 'invalid_token' };
    }
    if (authResult.status === 'missing' && !deps.allowAnonymous()) {
        return { ok: false, status: 401, title: 'Authentication Required', detail: 'Autentifică-te pentru a exporta PDF-ul.', reason: 'missing_token' };
    }
    const uid = authResult.status === 'ok' ? authResult.uid : null;
    try {
        if (uid) {
            const rl = await deps.rateLimiter.consume(`pdf:uid:${uid}`, RATE_LIMITS.pdfPerUser);
            if (rl.limited) return { ok: false, status: 429, title: 'Too Many Requests', detail: 'Prea multe solicitări de export PDF. Te rugăm să aștepți 2 minute.', reason: 'rate_limited_uid' };
        } else {
            const ipRl = await deps.rateLimiter.consume(`pdf:ip:${extractClientIp(req)}`, RATE_LIMITS.pdfAnonymousPerIp);
            if (ipRl.limited) return { ok: false, status: 429, title: 'Too Many Requests', detail: 'Prea multe solicitări de export PDF. Te rugăm să aștepți 2 minute.', reason: 'rate_limited_ip' };
            const globalRl = await deps.rateLimiter.consume('pdf:anonymous:global', RATE_LIMITS.pdfAnonymousGlobal);
            if (globalRl.limited) return { ok: false, status: 429, title: 'Too Many Requests', detail: 'Serviciul de export este suprasolicitat. Autentifică-te sau încearcă mai târziu.', reason: 'rate_limited_global' };
        }
    } catch (_) {
        return { ok: false, status: 503, title: 'Service Unavailable', detail: 'Serviciu temporar indisponibil.', reason: 'rate_limiter_error' };
    }
    return { ok: true, uid };
}

module.exports = {
    DAY_MS,
    TTL_DAYS,
    RATE_LIMITS,
    ttlDate,
    str,
    normalizeCredits,
    setSecurityHeaders,
    header,
    getCorrelationId,
    createRateLimiter,
    verifyAppCheckRequest,
    verifyBearer,
    guardAuthenticatedPost,
    authorizePdfRequest
};
