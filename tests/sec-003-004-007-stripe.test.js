// @ts-check
// SEC-003 / SEC-004 / SEC-007 regression: server-side checkout binding, price/amount/currency allowlist,
// raw-body signature verification, atomic idempotency, subscription matching by subscriptionId,
// renewal / async payment / refund / dispute handling. Stripe & Firestore are mocked (no network).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Stripe = require('../functions/node_modules/stripe');

const { FakeFirestore, FakeFieldValue } = require('./helpers/fake-firestore');
const { getStripeCatalog, verifyCheckoutAgainstBinding, extractInvoiceSubscriptionId } = require('../functions/security-core.js');
const { createRateLimiter } = require('../functions/guards.js');
const {
    createStripeWebhookProcessor,
    createStripeWebhookHandler,
    createCheckoutSessionHandler
} = require('../functions/stripe-billing.js');

const ENV = {
    STRIPE_PRICE_ID_MONTHLY: 'price_monthly123',
    STRIPE_PRICE_AMOUNT_MONTHLY_CENTS: '500',
    STRIPE_PRICE_ID_ONETIME: 'price_onetime456',
    STRIPE_PRICE_AMOUNT_ONETIME_CENTS: '300',
    STRIPE_CURRENCY: 'eur'
};
const catalog = getStripeCatalog(ENV);
const WEBHOOK_SECRET = 'whsec_unit_test_only';
const realStripe = new Stripe('sk_test_unit_only_not_a_real_key');

function mockRes() {
    const r = { statusCode: 200, body: null, headers: {} };
    return Object.assign(r, {
        setHeader(k, v) { r.headers[k.toLowerCase()] = v; },
        status(c) { r.statusCode = c; return r; },
        json(p) { r.body = p; return r; },
        send(p) { r.body = p; return r; }
    });
}

function fakeStripe({ lineItems = {}, charges = {}, created = [], invoicePayments = {}, invoices = {}, sessionsBy = {}, fixedSessionId = null, subStatuses = {}, cancelledSubs = [] } = {}) {
    let n = 0;
    return {
        webhooks: realStripe.webhooks,
        checkout: {
            sessions: {
                async create(params, opts) {
                    n += 1;
                    created.push({ params, opts });
                    const id = fixedSessionId || `cs_test_${n}`;
                    return { id, url: `https://checkout.stripe.com/c/pay/${id}` };
                },
                async list(q) {
                    const key = q.subscription ? `sub:${q.subscription}` : `pi:${q.payment_intent}`;
                    return { data: sessionsBy[key] ? [{ id: sessionsBy[key] }] : [] };
                },
                async listLineItems(id) {
                    return { data: lineItems[id] || [] };
                }
            }
        },
        charges: { async retrieve(id) { return charges[id]; } },
        invoicePayments: {
            async list(q) {
                const inv = q && q.payment && q.payment.type === 'payment_intent' ? invoicePayments[q.payment.payment_intent] : null;
                return { data: inv ? [{ invoice: inv }] : [] };
            }
        },
        invoices: { async retrieve(id) { return invoices[id]; } },
        subscriptions: {
            async retrieve(id) { return { id, status: subStatuses[id] || 'active' }; },
            async cancel(id) { cancelledSubs.push(id); subStatuses[id] = 'canceled'; return { id, status: 'canceled' }; }
        }
    };
}

function line(priceId, amount, quantity = 1) {
    return { price: { id: priceId }, quantity, amount_total: amount };
}

function paidSession(overrides = {}) {
    return {
        id: 'cs_test_1',
        object: 'checkout.session',
        mode: 'payment',
        payment_status: 'paid',
        currency: 'eur',
        amount_total: 300,
        client_reference_id: 'alice',
        customer: null,
        payment_intent: 'pi_1',
        ...overrides
    };
}

function evt(id, type, object) {
    return { id, type, data: { object } };
}

async function seedBinding(db, sessionId, plan, uid = 'alice') {
    const p = catalog.plans[plan];
    db.seed(`checkout_sessions/${sessionId}`, { uid, plan, priceId: p.priceId, mode: p.mode, expectedAmount: p.amount, currency: 'eur', status: 'created' });
}

// ── Pure verification ──────────────────────────────────────────────
test('SEC-004: catalog config is fail-closed', () => {
    assert.throws(() => getStripeCatalog({}), /STRIPE_PRICE_ID_MONTHLY/);
    assert.throws(() => getStripeCatalog({ ...ENV, STRIPE_PRICE_AMOUNT_ONETIME_CENTS: '0' }), /ONETIME/);
    assert.throws(() => getStripeCatalog({ ...ENV, STRIPE_PRICE_ID_ONETIME: 'prod_123456' }), /ONETIME/);
    assert.equal(catalog.plans.monthly.mode, 'subscription');
});

test('SEC-004: verifyCheckoutAgainstBinding enforces binding, uid, price allowlist, exact amount, currency, quantity', () => {
    const binding = { uid: 'alice', plan: 'onetime', priceId: 'price_onetime456', status: 'created' };
    const items = [line('price_onetime456', 300)];
    assert.equal(verifyCheckoutAgainstBinding(paidSession(), items, binding, catalog).ok, true);
    const reason = (s, li = items, b = binding) => /** @type {any} */ (verifyCheckoutAgainstBinding(s, li, b, catalog)).reason;
    assert.equal(reason(paidSession(), items, null), 'unbound_session');
    assert.equal(reason(paidSession({ client_reference_id: 'mallory' })), 'uid_mismatch');
    assert.equal(reason(paidSession({ amount_total: 1 })), 'amount_mismatch', '100%/partial coupon rejected');
    assert.equal(reason(paidSession({ currency: 'ron' })), 'currency_mismatch');
    assert.equal(reason(paidSession(), [line('price_cheap_other', 300)]), 'price_not_allowed');
    assert.equal(reason(paidSession(), [line('price_onetime456', 300, 2)]), 'quantity_mismatch');
    assert.equal(reason(paidSession(), [items[0], items[0]]), 'line_items_count');
    assert.equal(reason(paidSession({ mode: 'subscription' })), 'mode_mismatch');
    assert.equal(reason(paidSession(), items, { ...binding, status: 'fulfilled' }), 'already_fulfilled');
});

test('SEC-007: extractInvoiceSubscriptionId supports legacy and 2025+ invoice shapes', () => {
    assert.equal(extractInvoiceSubscriptionId({ subscription: 'sub_legacy' }), 'sub_legacy');
    assert.equal(extractInvoiceSubscriptionId({ parent: { subscription_details: { subscription: 'sub_new' } } }), 'sub_new');
    assert.equal(extractInvoiceSubscriptionId({}), null);
});

// ── Checkout session creation ─────────────────────────────────────
test('SEC-004: createCheckoutSession binds the Stripe session to the authenticated uid server-side', async () => {
    const db = new FakeFirestore();
    const created = [];
    const stripe = fakeStripe({ created });
    const handler = createCheckoutSessionHandler({
        db,
        auth: { async verifyIdToken(t) { if (t === 'tok-alice') return { uid: 'alice' }; throw new Error('bad'); } },
        appCheck: { async verifyToken(t) { if (t !== 'ac') throw new Error('bad'); return {}; } },
        appCheckEnforced: () => true,
        rateLimiter: createRateLimiter({ db }),
        getStripeClient: () => stripe,
        getCatalog: () => catalog,
        getBaseUrl: () => 'https://cvsmartats.web.app',
        FieldValue: FakeFieldValue,
        log: () => {}
    });
    const req = (body, extra = {}) => ({
        method: 'POST',
        body,
        headers: { origin: 'https://cvsmartats.web.app', 'x-firebase-appcheck': 'ac', authorization: 'Bearer tok-alice', ...extra }
    });

    let res = mockRes();
    await handler(req({ plan: 'onetime', priceId: 'price_attacker' }), res);
    assert.equal(res.statusCode, 200);
    assert.match(res.body.url, /^https:\/\/checkout\.stripe\.com\//);
    const { params, opts } = created[0];
    assert.equal(params.client_reference_id, 'alice');
    assert.deepEqual(params.line_items, [{ price: 'price_onetime456', quantity: 1 }], 'client cannot choose the price');
    assert.equal(params.allow_promotion_codes, false);
    assert.deepEqual(params.adaptive_pricing, { enabled: false }, 'no FX-converted amounts');
    assert.equal(params.mode, 'payment');
    assert.ok(opts.idempotencyKey);
    const binding = db.read('checkout_sessions/cs_test_1');
    assert.equal(binding.uid, 'alice');
    assert.equal(binding.priceId, 'price_onetime456');
    assert.ok(binding.expireAt instanceof Date);

    res = mockRes();
    await handler(req({ plan: 'lifetime' }), res);
    assert.equal(res.statusCode, 400);

    res = mockRes();
    await handler(req({ plan: 'monthly' }, { authorization: '' }), res);
    assert.equal(res.statusCode, 401);

    // Fail-closed when the catalog is not configured.
    const unconfigured = createCheckoutSessionHandler({
        db, auth: { async verifyIdToken() { return { uid: 'bob' }; } }, appCheck: { async verifyToken() { return {}; } },
        appCheckEnforced: () => true, rateLimiter: createRateLimiter({ db }), getStripeClient: () => stripe,
        getCatalog: () => getStripeCatalog({}), getBaseUrl: () => 'https://cvsmartats.web.app', FieldValue: FakeFieldValue, log: () => {}
    });
    res = mockRes();
    await unconfigured(req({ plan: 'monthly' }), res);
    assert.equal(res.statusCode, 503);
});

// ── Webhook HTTP layer ─────────────────────────────────────────────
function makeWebhook(db, stripe, extra = {}) {
    return createStripeWebhookHandler({
        processor: createStripeWebhookProcessor({ db, FieldValue: FakeFieldValue }),
        getStripeClient: () => stripe,
        getWebhookSecret: () => WEBHOOK_SECRET,
        getCatalog: () => catalog,
        log: () => {},
        ...extra
    });
}

function signedReq(event, { secret = WEBHOOK_SECRET, timestamp } = {}) {
    const payload = JSON.stringify(event);
    const sig = realStripe.webhooks.generateTestHeaderString({ payload, secret, timestamp });
    return { method: 'POST', headers: { 'stripe-signature': sig }, rawBody: Buffer.from(payload), body: JSON.parse(payload) };
}

test('SEC-004: webhook verifies the signature over the raw body with a 300s tolerance', async () => {
    const db = new FakeFirestore();
    const handler = makeWebhook(db, fakeStripe());
    const event = evt('evt_sig', 'invoice.paid', { subscription: 'sub_x' });

    let res = mockRes();
    await handler(signedReq(event, { secret: 'whsec_wrong' }), res);
    assert.equal(res.statusCode, 400);

    res = mockRes();
    await handler(signedReq(event, { timestamp: Math.floor(Date.now() / 1000) - 600 }), res);
    assert.equal(res.statusCode, 400, 'replayed (stale) signature rejected');

    res = mockRes();
    const tampered = signedReq(event);
    tampered.rawBody = Buffer.from(JSON.stringify({ ...event, id: 'evt_other' }));
    await handler(tampered, res);
    assert.equal(res.statusCode, 400, 'body tampering detected');

    res = mockRes();
    await handler({ method: 'POST', headers: {}, body: event }, res);
    assert.equal(res.statusCode, 400, 'missing raw body rejected');

    res = mockRes();
    await handler(signedReq(event), res);
    assert.equal(res.statusCode, 200);
});

test('SEC-004: unconfigured catalog => 500 so Stripe retries instead of silently dropping a payment', async () => {
    const db = new FakeFirestore();
    const handler = makeWebhook(db, fakeStripe(), { getCatalog: () => getStripeCatalog({}) });
    const res = mockRes();
    await handler(signedReq(evt('evt_cfg', 'checkout.session.completed', paidSession())), res);
    assert.equal(res.statusCode, 500);
    assert.equal(db.read('processed_stripe_events/evt_cfg'), undefined);
});

// ── Fulfilment ─────────────────────────────────────────────────────
test('SEC-004/SEC-003: one-time purchase fulfilled once, credits +1, no stripeCustomerId stored', async () => {
    const db = new FakeFirestore();
    await seedBinding(db, 'cs_test_1', 'onetime');
    const stripe = fakeStripe({ lineItems: { cs_test_1: [line('price_onetime456', 300)] } });
    const handler = makeWebhook(db, stripe);
    const event = evt('evt_buy', 'checkout.session.completed', paidSession({ customer: 'cus_guest' }));

    for (let i = 0; i < 3; i += 1) {
        const res = mockRes();
        await handler(signedReq(event), res);
        assert.equal(res.statusCode, 200);
    }
    const user = db.read('users/alice');
    assert.equal(user.exportCredits, 1, 'replays do not mint extra credits');
    assert.equal(user.stripeCustomerId, undefined, 'SEC-003: one-time buyers never get stripeCustomerId');
    assert.equal(user.isPro, undefined);
    assert.equal(db.list('credit_ledger').length, 1);
    assert.equal(db.read('checkout_sessions/cs_test_1').status, 'fulfilled');
    assert.equal(db.read('stripe_payments/pi_1').uid, 'alice');
    const marker = db.read('processed_stripe_events/evt_buy');
    assert.equal(marker.outcome, 'fulfilled');
    assert.ok(marker.expireAt instanceof Date, 'TTL field on processed events');
    assert.ok(db.list('audit_logs').every((a) => a.expireAt instanceof Date), 'TTL field on audit logs');

    // A second event for the same session (e.g. async_payment_succeeded) cannot double-fulfil.
    const res = mockRes();
    await handler(signedReq(evt('evt_buy_async', 'checkout.session.async_payment_succeeded', paidSession())), res);
    assert.equal(db.read('users/alice').exportCredits, 1);
    assert.equal(db.read('processed_stripe_events/evt_buy_async').outcome, 'duplicate_session');
});

test('SEC-004: tampered bound sessions -> 500 + alert (no marker); unbound -> 200 + high-severity alert; never fulfilled', async () => {
    const cases = [
        { name: 'unbound (legacy Payment Link)', bind: false, session: paidSession(), items: [line('price_onetime456', 300)] },
        { name: 'uid in client_reference_id differs from creator', bind: true, session: paidSession({ client_reference_id: 'victim' }), items: [line('price_onetime456', 300)] },
        { name: 'other product on the account', bind: true, session: paidSession(), items: [line('price_cheap', 300)] },
        { name: 'discounted amount', bind: true, session: paidSession({ amount_total: 50 }), items: [line('price_onetime456', 50)] },
        { name: 'metadata-only uid', bind: false, session: paidSession({ client_reference_id: null, metadata: { firebaseUid: 'alice' } }), items: [line('price_onetime456', 300)] }
    ];
    for (const [i, c] of cases.entries()) {
        const db = new FakeFirestore();
        if (c.bind) await seedBinding(db, 'cs_test_1', 'onetime');
        const logs = [];
        const handler = makeWebhook(db, fakeStripe({ lineItems: { cs_test_1: c.items } }), {
            log: (level, msg, cid, data) => logs.push({ level, msg, data })
        });
        const res = mockRes();
        await handler(signedReq(evt(`evt_bad_${i}`, 'checkout.session.completed', c.session)), res);
        assert.equal(db.read('users/alice'), undefined, `${c.name}: no user mutation`);
        assert.equal(db.read('users/victim'), undefined, `${c.name}: no victim mutation`);
        if (c.bind) {
            assert.equal(res.statusCode, 500, `${c.name}: Stripe must retry`);
            assert.equal(db.read(`processed_stripe_events/evt_bad_${i}`), undefined, `${c.name}: not marked processed`);
            assert.equal(db.read('checkout_sessions/cs_test_1').status, 'created', `${c.name}: binding untouched`);
            assert.ok(logs.some((l) => l.level === 'error' && l.data && l.data.alert === 'STRIPE_CHECKOUT_VERIFICATION_FAILED'), c.name);
        } else {
            assert.equal(res.statusCode, 200, c.name);
            assert.equal(res.body.outcome, 'unbound_alert', c.name);
            assert.ok(db.list('audit_logs').some((a) => a.action === 'CHECKOUT_UNBOUND_ALERT' && a.sessionId === 'cs_test_1'), c.name);
            const alert = logs.find((l) => l.data && l.data.alert === 'STRIPE_UNBOUND_PAID_SESSION');
            assert.ok(alert && alert.data.severity === 'high' && alert.data.sessionId === 'cs_test_1', c.name);
            assert.ok(!JSON.stringify(alert).includes('@'), `${c.name}: no PII (email) in alert`);
        }
    }
});

test('SEC-007: unpaid async checkout skipped, fulfilled on async_payment_succeeded', async () => {
    const db = new FakeFirestore();
    await seedBinding(db, 'cs_test_1', 'onetime');
    const handler = makeWebhook(db, fakeStripe({ lineItems: { cs_test_1: [line('price_onetime456', 300)] } }));
    let res = mockRes();
    await handler(signedReq(evt('evt_async_1', 'checkout.session.completed', paidSession({ payment_status: 'unpaid' }))), res);
    assert.equal(res.body.outcome, 'skipped_unpaid');
    assert.equal(db.read('users/alice'), undefined);
    res = mockRes();
    await handler(signedReq(evt('evt_async_2', 'checkout.session.async_payment_succeeded', paidSession())), res);
    assert.equal(res.body.outcome, 'fulfilled');
    assert.equal(db.read('users/alice').exportCredits, 1);
});

test('SEC-003: subscription activation stores customer+subscription; revocation matches subscriptionId', async () => {
    const db = new FakeFirestore();
    await seedBinding(db, 'cs_sub', 'monthly');
    const handler = makeWebhook(db, fakeStripe({ lineItems: { cs_sub: [line('price_monthly123', 500)] } }));
    let res = mockRes();
    await handler(signedReq(evt('evt_sub', 'checkout.session.completed', paidSession({
        id: 'cs_sub', mode: 'subscription', amount_total: 500, customer: 'cus_alice', subscription: 'sub_alice', payment_intent: null
    }))), res);
    assert.equal(res.body.outcome, 'fulfilled');
    assert.equal(db.read('users/alice').isPro, true);
    assert.equal(db.read('users/alice').subscriptionId, 'sub_alice');

    // A second user sharing the same Stripe customer but a different (old) subscription is untouched.
    db.seed('users/bob', { isPro: true, status: 'active', stripeCustomerId: 'cus_alice', subscriptionId: 'sub_bob_new' });
    res = mockRes();
    await handler(signedReq(evt('evt_del', 'customer.subscription.deleted', { id: 'sub_alice', customer: 'cus_alice' })), res);
    assert.equal(db.read('users/alice').isPro, false);
    assert.equal(db.read('users/alice').status, 'cancelled');
    assert.equal(db.read('users/bob').isPro, true, 'customer-only matching would have revoked bob');

    // Customer mismatch on the same subscriptionId => skipped.
    db.seed('users/carol', { isPro: true, status: 'active', stripeCustomerId: 'cus_carol', subscriptionId: 'sub_carol' });
    res = mockRes();
    await handler(signedReq(evt('evt_fail', 'invoice.payment_failed', { subscription: 'sub_carol', customer: 'cus_other' })), res);
    assert.equal(db.read('users/carol').isPro, true);
    res = mockRes();
    await handler(signedReq(evt('evt_fail2', 'invoice.payment_failed', { parent: { subscription_details: { subscription: 'sub_carol' } }, customer: 'cus_carol' })), res);
    assert.equal(db.read('users/carol').status, 'past_due');

    // SEC-007: invoice.paid restores access (idempotent).
    for (let i = 0; i < 2; i += 1) {
        res = mockRes();
        await handler(signedReq(evt('evt_paid', 'invoice.paid', { subscription: 'sub_carol', customer: 'cus_carol' })), res);
    }
    assert.equal(db.read('users/carol').isPro, true);
    assert.equal(db.read('users/carol').status, 'active');
    assert.equal(db.list('audit_logs').filter((a) => a.action === 'SUBSCRIPTION_RENEWED').length, 1);
});

test('SEC-007: refunds and disputes revoke what was paid for, idempotently', async () => {
    const db = new FakeFirestore();
    db.seed('users/alice', { exportCredits: 2 });
    db.seed('stripe_payments/pi_one', { uid: 'alice', kind: 'onetime', creditsGranted: 1, reversed: false });
    db.seed('users/sam', { isPro: true, status: 'active', stripeCustomerId: 'cus_sam', subscriptionId: 'sub_sam' });
    const stripe = fakeStripe({
        charges: { ch_sub: { customer: 'cus_sam', payment_intent: 'pi_sub' }, ch_one: { customer: null, payment_intent: 'pi_one' } },
        invoicePayments: { pi_sub: 'in_sub' },
        invoices: { in_sub: { id: 'in_sub', parent: { subscription_details: { subscription: 'sub_sam' } } } }
    });
    const handler = makeWebhook(db, stripe);

    let res = mockRes();
    await handler(signedReq(evt('evt_partial', 'charge.refunded', { refunded: false, payment_intent: 'pi_one' })), res);
    assert.equal(res.body.outcome, 'ignored_partial_refund');
    assert.equal(db.read('users/alice').exportCredits, 2);

    for (let i = 0; i < 2; i += 1) {
        res = mockRes();
        await handler(signedReq(evt('evt_refund', 'charge.refunded', { refunded: true, payment_intent: 'pi_one', customer: null })), res);
    }
    assert.equal(db.read('users/alice').exportCredits, 1, 'one credit revoked once');
    // Dispute on the same, already-reversed payment does not revoke twice.
    res = mockRes();
    await handler(signedReq(evt('evt_dispute_one', 'charge.dispute.created', { charge: 'ch_one', payment_intent: 'pi_one' })), res);
    assert.equal(res.body.outcome, 'already_reversed');
    assert.equal(db.read('users/alice').exportCredits, 1);

    res = mockRes();
    await handler(signedReq(evt('evt_dispute_sub', 'charge.dispute.created', { charge: 'ch_sub' })), res);
    assert.equal(res.body.outcome, 'subscription_revoked');
    assert.equal(db.read('users/sam').isPro, false);
    assert.equal(db.read('users/sam').status, 'disputed');
});

test('SEC-004: a failed transaction leaves no partial state and returns 500 (Stripe retries)', async () => {
    const db = new FakeFirestore();
    await seedBinding(db, 'cs_test_1', 'onetime');
    const handler = makeWebhook(db, fakeStripe({ lineItems: { cs_test_1: [line('price_onetime456', 300)] } }));
    db.failOn = 'transaction';
    const res = mockRes();
    await handler(signedReq(evt('evt_tx', 'checkout.session.completed', paidSession())), res);
    assert.equal(res.statusCode, 500);
    db.failOn = null;
    assert.equal(db.read('processed_stripe_events/evt_tx'), undefined);
    assert.equal(db.read('users/alice'), undefined);
});

// ── Event ordering (review item 2) ─────────────────────────────────
function evtAt(id, type, object, created) {
    return { id, type, created, data: { object } };
}

test('ordering: subscription.deleted then a late (older) invoice.paid keeps the user non-PRO', async () => {
    const db = new FakeFirestore();
    db.seed('users/u1', { isPro: true, status: 'active', stripeCustomerId: 'cus_u1', subscriptionId: 'sub_u1', subscriptionEventCreated: 1000 });
    const handler = makeWebhook(db, fakeStripe());
    let res = mockRes();
    await handler(signedReq(evtAt('evt_o_del', 'customer.subscription.deleted', { id: 'sub_u1', customer: 'cus_u1' }, 2000)), res);
    assert.equal(db.read('users/u1').status, 'cancelled');
    res = mockRes();
    await handler(signedReq(evtAt('evt_o_paid_late', 'invoice.paid', { subscription: 'sub_u1', customer: 'cus_u1' }, 1500)), res);
    assert.equal(res.body.outcome, 'skipped_stale');
    assert.equal(db.read('users/u1').isPro, false);
    // Even a same-second / newer invoice.paid cannot resurrect a deleted subscription (terminal state).
    res = mockRes();
    await handler(signedReq(evtAt('evt_o_paid_new', 'invoice.paid', { subscription: 'sub_u1', customer: 'cus_u1' }, 2000)), res);
    assert.equal(db.read('users/u1').isPro, false);
    assert.equal(db.read('users/u1').subscriptionEventId, 'evt_o_del');
});

test('ordering: invoice.paid then a late (older) payment_failed keeps the user PRO', async () => {
    const db = new FakeFirestore();
    db.seed('users/u2', { isPro: false, status: 'past_due', stripeCustomerId: 'cus_u2', subscriptionId: 'sub_u2', subscriptionEventCreated: 100 });
    const handler = makeWebhook(db, fakeStripe());
    let res = mockRes();
    await handler(signedReq(evtAt('evt_o2_paid', 'invoice.paid', { subscription: 'sub_u2', customer: 'cus_u2' }, 3000)), res);
    assert.equal(db.read('users/u2').isPro, true);
    res = mockRes();
    await handler(signedReq(evtAt('evt_o2_failed_late', 'invoice.payment_failed', { subscription: 'sub_u2', customer: 'cus_u2' }, 2500)), res);
    assert.equal(res.body.outcome, 'skipped_stale');
    assert.equal(db.read('users/u2').isPro, true);
    assert.equal(db.read('users/u2').status, 'active');
    assert.equal(db.read('users/u2').subscriptionEventCreated, 3000);
});

test('ordering: customer.subscription.updated maps status and respects ordering', async () => {
    const db = new FakeFirestore();
    db.seed('users/u3', { isPro: true, status: 'active', stripeCustomerId: 'cus_u3', subscriptionId: 'sub_u3', subscriptionEventCreated: 10 });
    const handler = makeWebhook(db, fakeStripe());
    let res = mockRes();
    await handler(signedReq(evtAt('evt_u3_pd', 'customer.subscription.updated', { id: 'sub_u3', customer: 'cus_u3', status: 'past_due' }, 20)), res);
    assert.equal(db.read('users/u3').isPro, false);
    res = mockRes();
    await handler(signedReq(evtAt('evt_u3_old', 'customer.subscription.updated', { id: 'sub_u3', customer: 'cus_u3', status: 'active' }, 15)), res);
    assert.equal(db.read('users/u3').isPro, false, 'older update ignored');
    res = mockRes();
    await handler(signedReq(evtAt('evt_u3_new', 'customer.subscription.updated', { id: 'sub_u3', customer: 'cus_u3', status: 'active' }, 30)), res);
    assert.equal(db.read('users/u3').isPro, true);
});


// ── Refund / dispute resolution (review items 5, 6) ────────────────
test('SEC-007: refund resolves charge -> invoice -> subscription; never revokes on stripeCustomerId alone', async () => {
    const db = new FakeFirestore();
    // Two users share a Stripe customer (legacy data); only the one owning the refunded subscription is revoked.
    db.seed('users/old', { isPro: true, status: 'active', stripeCustomerId: 'cus_shared', subscriptionId: 'sub_old' });
    db.seed('users/new', { isPro: true, status: 'active', stripeCustomerId: 'cus_shared', subscriptionId: 'sub_new' });
    const stripe = fakeStripe({
        invoicePayments: { pi_old: 'in_old' },
        invoices: { in_old: { id: 'in_old', parent: { subscription_details: { subscription: 'sub_old' } } } }
    });
    const handler = makeWebhook(db, stripe);
    let res = mockRes();
    await handler(signedReq(evt('evt_r_sub', 'charge.refunded', { refunded: true, payment_intent: 'pi_old', customer: 'cus_shared' })), res);
    assert.equal(res.body.outcome, 'subscription_revoked');
    assert.equal(db.read('users/old').isPro, false);
    assert.equal(db.read('users/new').isPro, true, 'customer-only matching would have revoked this user');

    // Unresolvable charge (no stripe_payments, no invoice, no session) for a known customer -> no_match, nobody revoked.
    res = mockRes();
    await handler(signedReq(evt('evt_r_unknown', 'charge.refunded', { refunded: true, payment_intent: 'pi_unknown', customer: 'cus_shared' })), res);
    assert.equal(res.body.outcome, 'no_match');
    assert.equal(db.read('users/new').isPro, true);
    assert.ok(db.list('audit_logs').some((a) => a.action === 'REVERSAL_UNMATCHED'));
});

test('SEC-007: refund before fulfilment marks the binding revoked; the late checkout event grants nothing', async () => {
    const db = new FakeFirestore();
    await seedBinding(db, 'cs_test_1', 'onetime');
    const stripe = fakeStripe({ lineItems: { cs_test_1: [line('price_onetime456', 300)] }, sessionsBy: { 'pi:pi_1': 'cs_test_1' } });
    const handler = makeWebhook(db, stripe);
    let res = mockRes();
    await handler(signedReq(evt('evt_early_refund', 'charge.refunded', { refunded: true, payment_intent: 'pi_1', customer: null })), res);
    assert.equal(res.body.outcome, 'binding_revoked');
    assert.equal(db.read('checkout_sessions/cs_test_1').revoked, true);
    res = mockRes();
    await handler(signedReq(evt('evt_late_checkout', 'checkout.session.completed', paidSession())), res);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body.outcome, 'revoked_before_fulfilment');
    assert.equal(db.read('users/alice'), undefined, 'no credits granted');
    assert.equal(db.read('stripe_payments/pi_1'), undefined);
});

test('SEC-004: binding is written with create(); an existing binding is never overwritten', async () => {
    const db = new FakeFirestore();
    db.seed('checkout_sessions/cs_fixed', { uid: 'alice', plan: 'onetime', status: 'fulfilled' });
    const stripe = fakeStripe({ fixedSessionId: 'cs_fixed' });
    const handler = createCheckoutSessionHandler({
        db,
        auth: { async verifyIdToken() { return { uid: 'alice' }; } },
        appCheck: { async verifyToken() { return {}; } },
        appCheckEnforced: () => true,
        rateLimiter: createRateLimiter({ db }),
        getStripeClient: () => stripe,
        getCatalog: () => catalog,
        getBaseUrl: () => 'https://cvsmartats.web.app',
        FieldValue: FakeFieldValue,
        log: () => {}
    });
    const req = () => ({
        method: 'POST',
        body: { plan: 'onetime' },
        headers: { origin: 'https://cvsmartats.web.app', 'x-firebase-appcheck': 'ac', authorization: 'Bearer tok' }
    });
    let res = mockRes();
    await handler(req(), res);
    assert.equal(res.statusCode, 503, 'fulfilled binding cannot be re-opened');
    assert.equal(db.read('checkout_sessions/cs_fixed').status, 'fulfilled');
    // Same idempotent session for an identical, still-open binding of the same uid is reused.
    db.seed('checkout_sessions/cs_fixed', { uid: 'alice', plan: 'onetime', status: 'created' });
    res = mockRes();
    await handler(req(), res);
    assert.equal(res.statusCode, 200);
    // ... but never for another user's binding.
    db.seed('checkout_sessions/cs_fixed', { uid: 'mallory', plan: 'onetime', status: 'created' });
    res = mockRes();
    await handler(req(), res);
    assert.equal(res.statusCode, 503);
    assert.equal(db.read('checkout_sessions/cs_fixed').uid, 'mallory');
    const src = fs.readFileSync(path.join(__dirname, '..', 'functions', 'stripe-billing.js'), 'utf8');
    assert.ok(/bindingRef\.create\(/.test(src));
});

// ── Re-review: reversed subscriptions + dead letters ───────────────
test('reversal: dispute -> newer subscription.updated(active) stays non-PRO; Stripe subscription cancelled once', async () => {
    const db = new FakeFirestore();
    db.seed('users/dan', { isPro: true, status: 'active', stripeCustomerId: 'cus_dan', subscriptionId: 'sub_dan', subscriptionEventCreated: 100 });
    const cancelledSubs = [];
    const stripe = fakeStripe({
        charges: { ch_dan: { customer: 'cus_dan', payment_intent: 'pi_dan' } },
        invoicePayments: { pi_dan: 'in_dan' },
        invoices: { in_dan: { id: 'in_dan', parent: { subscription_details: { subscription: 'sub_dan' } } } },
        cancelledSubs
    });
    const handler = makeWebhook(db, stripe);
    let res = mockRes();
    await handler(signedReq(evtAt('evt_dan_dispute', 'charge.dispute.created', { charge: 'ch_dan' }, 200)), res);
    assert.equal(res.body.outcome, 'subscription_revoked');
    assert.equal(db.read('users/dan').status, 'disputed');
    assert.deepEqual(cancelledSubs, ['sub_dan'], 'subscription cancelled in Stripe');
    // Portal toggle (cancel_at_period_end) emits a newer updated(active): must NOT re-grant.
    res = mockRes();
    await handler(signedReq(evtAt('evt_dan_upd', 'customer.subscription.updated', { id: 'sub_dan', customer: 'cus_dan', status: 'active' }, 300)), res);
    assert.equal(res.body.outcome, 'skipped_reversed');
    assert.equal(db.read('users/dan').isPro, false);
    assert.equal(db.read('users/dan').status, 'disputed');
    // Dunning update (past_due) must not erase the reversed marker either.
    res = mockRes();
    await handler(signedReq(evtAt('evt_dan_pd', 'customer.subscription.updated', { id: 'sub_dan', customer: 'cus_dan', status: 'past_due' }, 310)), res);
    assert.equal(db.read('users/dan').status, 'disputed');
    // A second reversal event is idempotent towards Stripe (already canceled -> no second cancel).
    res = mockRes();
    await handler(signedReq(evtAt('evt_dan_refund', 'charge.refunded', { refunded: true, payment_intent: 'pi_dan', customer: 'cus_dan' }, 320)), res);
    assert.deepEqual(cancelledSubs, ['sub_dan']);
});

test('reversal: dispute -> newer invoice.paid re-grants PRO (real payment)', async () => {
    const db = new FakeFirestore();
    db.seed('users/eve', { isPro: true, status: 'active', stripeCustomerId: 'cus_eve', subscriptionId: 'sub_eve', subscriptionEventCreated: 100 });
    const stripe = fakeStripe({
        charges: { ch_eve: { customer: 'cus_eve', payment_intent: 'pi_eve' } },
        invoicePayments: { pi_eve: 'in_eve' },
        invoices: { in_eve: { id: 'in_eve', parent: { subscription_details: { subscription: 'sub_eve' } } } }
    });
    const handler = makeWebhook(db, stripe);
    let res = mockRes();
    await handler(signedReq(evtAt('evt_eve_dispute', 'charge.dispute.created', { charge: 'ch_eve' }, 200)), res);
    assert.equal(db.read('users/eve').isPro, false);
    res = mockRes();
    await handler(signedReq(evtAt('evt_eve_old_paid', 'invoice.paid', { subscription: 'sub_eve', customer: 'cus_eve' }, 150)), res);
    assert.equal(db.read('users/eve').isPro, false, 'older invoice.paid ignored');
    res = mockRes();
    await handler(signedReq(evtAt('evt_eve_paid', 'invoice.paid', { subscription: 'sub_eve', customer: 'cus_eve' }, 400)), res);
    assert.equal(db.read('users/eve').isPro, true);
    assert.equal(db.read('users/eve').status, 'active');
});

test('dead letter: bound+paid session failing verification writes stripe_dead_letters once (no PII), still 500', async () => {
    const db = new FakeFirestore();
    await seedBinding(db, 'cs_test_1', 'onetime');
    const handler = makeWebhook(db, fakeStripe({ lineItems: { cs_test_1: [line('price_cheap', 300)] } }));
    for (const id of ['evt_dl_1', 'evt_dl_2']) {
        const res = mockRes();
        await handler(signedReq(evt(id, 'checkout.session.completed', paidSession({ customer_details: { email: 'x@example.com' } }))), res);
        assert.equal(res.statusCode, 500);
        assert.equal(db.read(`processed_stripe_events/${id}`), undefined);
    }
    const dl = db.read('stripe_dead_letters/cs_test_1');
    assert.ok(dl, 'dead letter written');
    assert.equal(dl.sessionId, 'cs_test_1');
    assert.equal(dl.reason, 'price_not_allowed');
    assert.equal(dl.firstEventId, 'evt_dl_1', 'idempotent by session id (first failure kept)');
    assert.ok(dl.expireAt instanceof Date, 'TTL');
    assert.ok(!JSON.stringify(dl).includes('@'), 'no PII');
    assert.equal(db.list('stripe_dead_letters').length, 1);
    assert.equal(db.read('users/alice'), undefined);
});
