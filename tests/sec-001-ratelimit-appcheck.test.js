// @ts-check
// SEC-001 regression: no trust in Fastly-Client-IP, App Check enforcement (default ON), per-uid atomic
// Firestore rate limit with fail-closed behaviour, maxInstances on costly functions.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { FakeFirestore } = require('./helpers/fake-firestore');
const { extractClientIp, isAppCheckEnforced } = require('../functions/security-core.js');
const { createRateLimiter, authorizePdfRequest, verifyAppCheckRequest, guardAuthenticatedPost, RATE_LIMITS } = require('../functions/guards.js');

const ROOT = path.resolve(__dirname, '..');

function fakeAuth(validTokens) {
    return {
        async verifyIdToken(token) {
            if (validTokens[token]) return validTokens[token];
            throw new Error('invalid token');
        }
    };
}
const fakeAppCheck = {
    async verifyToken(token) {
        if (token === 'good-app-check') return { appId: 'app' };
        throw new Error('bad app check');
    }
};

function mockRes() {
    const r = { statusCode: 200, body: null, headers: {} };
    return Object.assign(r, {
        setHeader(k, v) { r.headers[k.toLowerCase()] = v; },
        status(c) { r.statusCode = c; return r; },
        json(p) { r.body = p; return r; },
        send(p) { r.body = p; return r; }
    });
}

test('SEC-001: extractClientIp ignores spoofable Fastly-Client-IP', () => {
    const ip = extractClientIp({ headers: { 'fastly-client-ip': '6.6.6.6', 'x-forwarded-for': '1.1.1.1, 203.0.113.9' } });
    assert.equal(ip, '203.0.113.9');
    const src = fs.readFileSync(path.join(ROOT, 'functions', 'security-core.js'), 'utf8');
    assert.ok(!/headers\[['"]fastly-client-ip['"]\]/.test(src), 'security-core must not read fastly-client-ip');
});

test('SEC-001: App Check enforcement defaults ON, explicit opt-out only', () => {
    assert.equal(isAppCheckEnforced({}), true, 'unset in production => enforced');
    assert.equal(isAppCheckEnforced({ APP_CHECK_ENFORCE: 'false' }), false);
    assert.equal(isAppCheckEnforced({ APP_CHECK_ENFORCE: 'true', FUNCTIONS_EMULATOR: 'true' }), true);
    assert.equal(isAppCheckEnforced({ FUNCTIONS_EMULATOR: 'true' }), false, 'emulator without explicit value => off');
    assert.equal(isAppCheckEnforced({ APP_CHECK_ENFORCE: 'garbage' }), true, 'unknown value fails closed');
});

test('SEC-001: verifyAppCheckRequest rejects missing / invalid tokens when enforced', async () => {
    assert.equal((await verifyAppCheckRequest({ headers: {} }, { appCheck: fakeAppCheck, enforce: true })).ok, false);
    assert.equal((await verifyAppCheckRequest({ headers: { 'x-firebase-appcheck': 'forged' } }, { appCheck: fakeAppCheck, enforce: true })).ok, false);
    assert.equal((await verifyAppCheckRequest({ headers: { 'x-firebase-appcheck': 'good-app-check' } }, { appCheck: fakeAppCheck, enforce: true })).ok, true);
    assert.equal((await verifyAppCheckRequest({ headers: {} }, { appCheck: fakeAppCheck, enforce: false })).ok, true);
});

test('SEC-001: Firestore rate limiter is atomic per bucket and resets after the window', async () => {
    const db = new FakeFirestore();
    let now = 1_000_000;
    const rl = createRateLimiter({ db, now: () => now });
    const policy = { limit: 3, windowMs: 60_000 };
    const results = [];
    for (let i = 0; i < 5; i += 1) results.push((await rl.consume('pdf:uid:alice', policy)).limited);
    assert.deepEqual(results, [false, false, false, true, true]);
    assert.equal((await rl.consume('pdf:uid:bob', policy)).limited, false, 'buckets are per key');

    const docs = db.list('rate_limits');
    assert.ok(docs.every((d) => !d.id.includes('alice') && !d.id.includes('bob')), 'raw keys never used as doc ids');
    assert.ok(docs.every((d) => d.expireAt instanceof Date), 'TTL field present');

    now += 60_001;
    assert.equal((await rl.consume('pdf:uid:alice', policy)).limited, false, 'window reset');
});

test('SEC-001: authorizePdfRequest requires App Check + auth, rate-limits per uid, fails closed', async () => {
    const db = new FakeFirestore();
    const deps = {
        auth: fakeAuth({ 'tok-alice': { uid: 'alice' } }),
        appCheck: fakeAppCheck,
        appCheckEnforced: () => true,
        rateLimiter: createRateLimiter({ db }),
        allowAnonymous: () => false
    };
    const okHeaders = { 'x-firebase-appcheck': 'good-app-check', authorization: 'Bearer tok-alice' };

    let r = await authorizePdfRequest({ headers: { authorization: 'Bearer tok-alice' } }, deps);
    assert.equal(r.ok, false);
    assert.equal(/** @type {any} */ (r).status, 401, 'missing App Check => 401');

    r = await authorizePdfRequest({ headers: { 'x-firebase-appcheck': 'good-app-check' } }, deps);
    assert.equal(/** @type {any} */ (r).status, 401, 'anonymous disabled by default');

    r = await authorizePdfRequest({ headers: { 'x-firebase-appcheck': 'good-app-check', authorization: 'Bearer forged' } }, deps);
    assert.equal(/** @type {any} */ (r).status, 401, 'invalid token => 401');

    // Spoofing XFF / Fastly headers does not create new buckets for an authenticated user.
    const statuses = [];
    for (let i = 0; i < RATE_LIMITS.pdfPerUser.limit + 2; i += 1) {
        const res = await authorizePdfRequest({ headers: { ...okHeaders, 'x-forwarded-for': `10.0.0.${i}`, 'fastly-client-ip': `9.9.9.${i}` } }, deps);
        statuses.push(res.ok ? 200 : /** @type {any} */ (res).status);
    }
    assert.deepEqual(statuses.slice(-2), [429, 429]);
    assert.equal(statuses.filter((s) => s === 200).length, RATE_LIMITS.pdfPerUser.limit);

    // Fail-closed when the limiter store errors.
    db.failOn = 'transaction';
    r = await authorizePdfRequest({ headers: okHeaders }, deps);
    assert.equal(/** @type {any} */ (r).status, 503);
});

test('SEC-001: anonymous PDF only when explicitly allowed, bucketed per IP and globally', async () => {
    const db = new FakeFirestore();
    const deps = {
        auth: fakeAuth({}),
        appCheck: fakeAppCheck,
        appCheckEnforced: () => true,
        rateLimiter: createRateLimiter({ db }),
        allowAnonymous: () => true
    };
    const req = { headers: { 'x-firebase-appcheck': 'good-app-check', 'x-forwarded-for': '198.51.100.7' } };
    const statuses = [];
    for (let i = 0; i < RATE_LIMITS.pdfAnonymousPerIp.limit + 1; i += 1) {
        const res = await authorizePdfRequest(req, deps);
        statuses.push(res.ok ? 200 : /** @type {any} */ (res).status);
    }
    assert.equal(statuses[statuses.length - 1], 429);
    const ok = await authorizePdfRequest(req, { ...deps, allowAnonymous: () => false });
    assert.equal(/** @type {any} */ (ok).status, 401);
});

test('SEC-001: guardAuthenticatedPost enforces origin, App Check, token and fail-closed limiter', async () => {
    const db = new FakeFirestore();
    const deps = {
        auth: fakeAuth({ 'tok-a': { uid: 'a' } }),
        appCheck: fakeAppCheck,
        appCheckEnforced: () => true,
        rateLimiter: createRateLimiter({ db }),
        log: () => {}
    };
    const base = { method: 'POST', body: {}, headers: { origin: 'https://cvsmartats.web.app', 'x-firebase-appcheck': 'good-app-check', authorization: 'Bearer tok-a' } };
    const opts = { path: '/x', correlationId: 'corr_test_0001', deps, rateLimit: { limit: 1, windowMs: 60_000 }, rateKeyPrefix: 't' };

    let res = mockRes();
    assert.equal(await guardAuthenticatedPost({ ...base, headers: { ...base.headers, origin: 'https://evil.example' } }, res, opts), null);
    assert.equal(res.statusCode, 403);

    res = mockRes();
    assert.equal(await guardAuthenticatedPost({ ...base, headers: { ...base.headers, 'x-firebase-appcheck': '' } }, res, opts), null);
    assert.equal(res.statusCode, 401);

    res = mockRes();
    const ok = await guardAuthenticatedPost(base, res, opts);
    assert.equal(ok && ok.uid, 'a');

    res = mockRes();
    assert.equal(await guardAuthenticatedPost(base, res, opts), null);
    assert.equal(res.statusCode, 429);

    db.failOn = 'transaction';
    res = mockRes();
    assert.equal(await guardAuthenticatedPost(base, res, { ...opts, rateKeyPrefix: 'other' }), null);
    assert.equal(res.statusCode, 503);
});

test('SEC-001: costly functions declare maxInstances; generatePDF no longer uses the in-memory/IP limiter', () => {
    const fns = require('../functions/index.js');
    assert.equal(fns.generatePDF.__endpoint.maxInstances, 5);
    for (const name of ['stripeWebhook', 'healthz']) {
        assert.ok(Number.isInteger(fns[name].__endpoint.maxInstances), `${name} must declare maxInstances`);
    }
    const src = fs.readFileSync(path.join(ROOT, 'functions', 'index.js'), 'utf8');
    assert.ok(!src.includes('isRateLimitedAsync'), 'legacy fail-open limiter removed');
    assert.ok(!src.includes('body.token'), 'ID tokens are accepted from the Authorization header only');
    assert.ok(src.includes('authorizePdfRequest('), 'PDF gate wired');
});
