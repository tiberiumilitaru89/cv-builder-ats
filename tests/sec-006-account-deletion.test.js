// @ts-check
// SEC-006 regression: server-side account deletion (recent re-auth, subscription cancel, data + Auth user removal),
// TTL fields on internal collections, client wired to the endpoint.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const { FakeFirestore, FakeFieldValue } = require('./helpers/fake-firestore');
const { isRecentAuth } = require('../functions/security-core.js');
const { createRateLimiter } = require('../functions/guards.js');
const { createDeleteAccountHandler } = require('../functions/account.js');

function mockRes() {
    const r = { statusCode: 200, body: null, headers: {} };
    return Object.assign(r, {
        setHeader(k, v) { r.headers[k.toLowerCase()] = v; },
        status(c) { r.statusCode = c; return r; },
        json(p) { r.body = p; return r; },
        send(p) { r.body = p; return r; }
    });
}

const NOW_MS = 1_800_000_000_000;
const NOW_S = Math.floor(NOW_MS / 1000);

function setup({ authTime = NOW_S - 30, cancelError = null, user = null, subStatus = 'active', deleteCustomer = false } = {}) {
    const db = new FakeFirestore();
    const deletedUsers = [];
    const cancelled = [];
    const revokedChecks = [];
    const expired = [];
    const deletedCustomers = [];
    db.seed('users/alice', user || { isPro: true, status: 'active', subscriptionId: 'sub_alice', stripeCustomerId: 'cus_alice', exportCredits: 2 });
    db.seed('users/alice/drafts/d1', { cvData: {} });
    db.seed('credit_ledger/l1', { uid: 'alice', delta: 1 });
    db.seed('credit_ledger/l2', { uid: 'bob', delta: 1 });
    db.seed('checkout_sessions/cs_1', { uid: 'alice', status: 'fulfilled' });
    db.seed('checkout_sessions/cs_open', { uid: 'alice', status: 'created' });
    db.seed('stripe_payments/pi_1', { uid: 'alice' });
    db.seed('users/bob', { exportCredits: 1 });
    const handler = createDeleteAccountHandler({
        db,
        auth: {
            async verifyIdToken(token, checkRevoked) {
                revokedChecks.push(checkRevoked);
                if (token === 'tok-alice') return { uid: 'alice', auth_time: authTime };
                throw new Error('bad');
            },
            async deleteUser(uid) { deletedUsers.push(uid); }
        },
        appCheck: { async verifyToken(t) { if (t !== 'ac') throw new Error('bad'); return {}; } },
        appCheckEnforced: () => true,
        rateLimiter: createRateLimiter({ db, now: () => NOW_MS }),
        getStripeClient: () => ({
            subscriptions: {
                async retrieve(id) {
                    if (cancelError && cancelError.code === 'resource_missing') throw cancelError;
                    return { id, status: subStatus };
                },
                async cancel(id) {
                    if (cancelError) throw cancelError;
                    cancelled.push(id);
                    return {};
                }
            },
            checkout: { sessions: { async expire(id) { expired.push(id); return {}; } } },
            customers: { async del(id) { deletedCustomers.push(id); return { deleted: true }; } }
        }),
        deleteStripeCustomer: () => deleteCustomer,
        FieldValue: FakeFieldValue,
        log: () => {},
        now: () => NOW_MS
    });
    const req = (extra = {}) => ({
        method: 'POST',
        body: {},
        headers: { origin: 'https://cvsmartats.web.app', 'x-firebase-appcheck': 'ac', authorization: 'Bearer tok-alice', ...extra }
    });
    return { db, handler, req, deletedUsers, cancelled, revokedChecks, expired, deletedCustomers };
}

test('SEC-006: isRecentAuth uses auth_time with a bounded window', () => {
    assert.equal(isRecentAuth({ auth_time: NOW_S - 60 }, 300, NOW_S), true);
    assert.equal(isRecentAuth({ auth_time: NOW_S - 301 }, 300, NOW_S), false);
    assert.equal(isRecentAuth({}, 300, NOW_S), false);
    assert.equal(isRecentAuth({ auth_time: NOW_S + 3600 }, 300, NOW_S), false);
});

test('SEC-006: deleteAccount removes all user data, cancels the subscription and deletes the Auth user', async () => {
    const { db, handler, req, deletedUsers, cancelled, revokedChecks, expired, deletedCustomers } = setup();
    const res = mockRes();
    await handler(req(), res);
    assert.equal(res.statusCode, 200);
    assert.deepEqual(res.body, { deleted: true });
    assert.deepEqual(cancelled, ['sub_alice']);
    assert.deepEqual(expired, ['cs_open'], 'only open sessions are expired');
    assert.deepEqual(deletedCustomers, [], 'Stripe customer kept by default');
    assert.deepEqual(deletedUsers, ['alice']);
    assert.ok(revokedChecks.every((v) => v === true), 'revoked tokens are checked');
    assert.equal(db.read('users/alice'), undefined);
    assert.equal(db.read('users/alice/drafts/d1'), undefined, 'subcollections removed');
    assert.equal(db.read('credit_ledger/l1'), undefined);
    assert.equal(db.read('checkout_sessions/cs_1'), undefined);
    assert.equal(db.read('stripe_payments/pi_1'), undefined);
    assert.ok(db.read('credit_ledger/l2'), 'other users untouched');
    assert.ok(db.read('users/bob'));
    const audit = db.list('audit_logs').find((a) => a.action === 'ACCOUNT_DELETED');
    assert.ok(audit && !JSON.stringify(audit).includes('alice'), 'audit entry carries no raw uid');
    assert.ok(audit.expireAt instanceof Date);
});

test('SEC-006: stale login, missing App Check, bad origin or failed subscription cancel abort the deletion', async () => {
    let ctx = setup({ authTime: NOW_S - 3600 });
    let res = mockRes();
    await ctx.handler(ctx.req(), res);
    assert.equal(res.statusCode, 401);
    assert.ok(ctx.db.read('users/alice'), 'nothing deleted without recent re-auth');

    ctx = setup();
    res = mockRes();
    await ctx.handler(ctx.req({ 'x-firebase-appcheck': '' }), res);
    assert.equal(res.statusCode, 401);

    ctx = setup();
    res = mockRes();
    await ctx.handler(ctx.req({ origin: 'https://evil.example' }), res);
    assert.equal(res.statusCode, 403);

    ctx = setup({ cancelError: Object.assign(new Error('stripe down'), { code: 'api_error' }) });
    res = mockRes();
    await ctx.handler(ctx.req(), res);
    assert.equal(res.statusCode, 502);
    assert.ok(ctx.db.read('users/alice'), 'account kept when the subscription could not be cancelled');
    assert.deepEqual(ctx.deletedUsers, []);

    ctx = setup({ cancelError: Object.assign(new Error('gone'), { code: 'resource_missing' }) });
    res = mockRes();
    await ctx.handler(ctx.req(), res);
    assert.equal(res.statusCode, 200, 'already-deleted subscription does not block deletion');
});

test('SEC-006: client calls the server-side deletion endpoint after re-authentication', () => {
    const app = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
    const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
    const fb = JSON.parse(fs.readFileSync(path.join(ROOT, 'firebase.json'), 'utf8'));
    assert.ok(app.includes("'/api/delete-account'"));
    assert.ok(app.includes('reauthenticateWithPopup'));
    assert.ok(html.includes('id="deleteAccountBtn"'));
    assert.ok(fb.hosting.rewrites.some((r) => r.source === '/api/delete-account' && r.function === 'deleteAccount'));
});

test('SEC-006: subscription cancelled based on Stripe status even when the local doc says inactive', async () => {
    let ctx = setup({ user: { isPro: false, status: 'cancelled', subscriptionId: 'sub_alice', stripeCustomerId: 'cus_alice' }, subStatus: 'active' });
    let res = mockRes();
    await ctx.handler(ctx.req(), res);
    assert.equal(res.statusCode, 200);
    assert.deepEqual(ctx.cancelled, ['sub_alice'], 'stale local state must not skip the cancel');

    ctx = setup({ subStatus: 'canceled' });
    res = mockRes();
    await ctx.handler(ctx.req(), res);
    assert.equal(res.statusCode, 200);
    assert.deepEqual(ctx.cancelled, [], 'already terminal subscription is not cancelled again');

    ctx = setup({ subStatus: 'incomplete_expired' });
    res = mockRes();
    await ctx.handler(ctx.req(), res);
    assert.deepEqual(ctx.cancelled, []);
});

test('SEC-006: Stripe customer deletion is opt-in (STRIPE_DELETE_CUSTOMER_ON_ACCOUNT_DELETE)', async () => {
    const ctx = setup({ deleteCustomer: true });
    const res = mockRes();
    await ctx.handler(ctx.req(), res);
    assert.equal(res.statusCode, 200);
    assert.deepEqual(ctx.deletedCustomers, ['cus_alice']);
    const src = fs.readFileSync(path.join(ROOT, 'functions', 'index.js'), 'utf8');
    assert.ok(src.includes('STRIPE_DELETE_CUSTOMER_ON_ACCOUNT_DELETE'));
});
