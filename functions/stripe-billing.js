// @ts-check
/**
 * SEC-003 / SEC-004 / SEC-007: Stripe billing — server-side Checkout Session creation (session -> uid binding),
 * webhook verification (raw body + signature tolerance) and an atomic, idempotent event processor.
 */
const crypto = require('node:crypto');
const {
    getCorrelationId,
    sendProblem,
    maskIdentifier,
    evaluateStripeCheckoutSession,
    verifyCheckoutAgainstBinding,
    extractInvoiceSubscriptionId
} = require('./security-core');
const {
    TTL_DAYS,
    RATE_LIMITS,
    ttlDate,
    str,
    normalizeCredits,
    setSecurityHeaders,
    header,
    guardAuthenticatedPost
} = require('./guards');

const MAX_WEBHOOK_BODY_BYTES = 1024 * 1024;
const STRIPE_SIGNATURE_TOLERANCE_SECONDS = 300;

const SUPPORTED_STRIPE_EVENTS = new Set([
    'checkout.session.completed',
    'checkout.session.async_payment_succeeded',
    'invoice.paid',
    'invoice.payment_failed',
    'customer.subscription.deleted',
    'customer.subscription.updated',
    'charge.refunded',
    'charge.dispute.created'
]);
const CHECKOUT_EVENTS = new Set(['checkout.session.completed', 'checkout.session.async_payment_succeeded']);
/** Verification failures that are expected duplicates (recorded, 200) rather than alerts (5xx + retry). */
const BENIGN_CHECKOUT_REJECTIONS = new Set(['already_fulfilled']);
/** User statuses set by a full refund / dispute: only a newer invoice.paid (or cancellation) may leave them. */
const REVERSED_STATUSES = new Set(['refunded', 'disputed']);
const TERMINAL_SUBSCRIPTION_STATUSES = new Set(['canceled', 'incomplete_expired']);

/**
 * Maps a Stripe Subscription status to the user-doc update (customer.subscription.updated).
 * @param {unknown} status
 * @returns {{ isPro: boolean, status: string } | null}
 */
function subscriptionStatusUpdate(status) {
    switch (status) {
        case 'active':
        case 'trialing':
            return { isPro: true, status: 'active' };
        case 'past_due':
        case 'unpaid':
            return { isPro: false, status: 'past_due' };
        case 'canceled':
        case 'incomplete_expired':
            return { isPro: false, status: 'cancelled' };
        case 'incomplete':
        case 'paused':
            return { isPro: false, status: String(status) };
        default:
            return null;
    }
}

// ════════════════════════════════════════════════════════════════
// SEC-003 / SEC-004 / SEC-007: Stripe webhook processor (atomic + idempotent)
// ════════════════════════════════════════════════════════════════
/**
 * @param {{ db: any, FieldValue: any, now?: () => number }} deps
 */
function createStripeWebhookProcessor({ db, FieldValue, now = () => Date.now() }) {
    const users = () => db.collection('users');

    /** @param {any} tx @param {Record<string, unknown>} fields @param {string} correlationId */
    const audit = (tx, fields, correlationId) => {
        tx.set(db.collection('audit_logs').doc(), {
            ...fields,
            correlationId,
            timestamp: FieldValue.serverTimestamp(),
            expireAt: ttlDate(now(), TTL_DAYS.auditLog)
        });
    };

    /**
     * Runs `body` inside one transaction guarded by processed_stripe_events/{event.id}.
     * The marker is written with tx.create() (create-if-absent) in the same commit as the mutations.
     * `body` must perform all its reads before its writes.
     * @param {any} event
     * @param {string} correlationId
     * @param {(tx: any) => Promise<Record<string, any>>} body
     */
    const runIdempotent = (event, correlationId, body) => {
        const markerRef = db.collection('processed_stripe_events').doc(String(event.id));
        return db.runTransaction(async (tx) => {
            const marker = await tx.get(markerRef);
            if (marker.exists) return { outcome: 'already_processed' };
            const result = await body(tx);
            // retry=true: nothing was written; no marker so Stripe redelivers (handler answers 5xx).
            if (result.retry) return result;
            tx.create(markerRef, {
                eventId: event.id,
                type: event.type,
                outcome: result.outcome,
                correlationId,
                processedAt: FieldValue.serverTimestamp(),
                expireAt: ttlDate(now(), TTL_DAYS.processedEvent)
            });
            return result;
        });
    };

    /** @param {any} event @param {{ stripe: any, catalog: any, correlationId: string }} ctx */
    async function handleCheckout(event, ctx) {
        const session = (event.data && event.data.object) || {};
        if (session.payment_status !== 'paid') {
            // Async methods (SEPA, etc.): fulfilment happens on checkout.session.async_payment_succeeded.
            return { outcome: 'skipped_unpaid' };
        }
        const catalog = ctx.catalog;
        const pre = evaluateStripeCheckoutSession(session, {
            expectedCurrency: catalog.currency,
            subscriptionMinCents: catalog.plans.monthly.amount,
            onetimeMinCents: catalog.plans.onetime.amount
        });
        let lineItems = [];
        if (pre.ok) {
            const listed = await ctx.stripe.checkout.sessions.listLineItems(String(session.id), { limit: 5 });
            lineItems = listed && Array.isArray(listed.data) ? listed.data : [];
        }
        const sessionId = str(session.id) || 'missing_session_id';

        const result = await runIdempotent(event, ctx.correlationId, async (tx) => {
            const bindingRef = db.collection('checkout_sessions').doc(sessionId);
            const bindingSnap = await tx.get(bindingRef);
            const binding = bindingSnap.exists ? bindingSnap.data() : null;
            if (binding && binding.revoked === true) {
                audit(tx, { action: 'CHECKOUT_SKIPPED_REVOKED', sessionId, stripeEventId: event.id }, ctx.correlationId);
                return { outcome: 'revoked_before_fulfilment' };
            }
            const verdict = pre.ok
                ? verifyCheckoutAgainstBinding(session, lineItems, binding, catalog)
                : { ok: false, reason: String(pre.reason) };

            if (!verdict.ok) {
                if (!binding) {
                    // Paid session without server-side binding (e.g. a legacy Payment Link): never fulfilled
                    // automatically; recorded + high-severity alert for manual handling (session id only, no PII).
                    audit(tx, { action: 'CHECKOUT_UNBOUND_ALERT', reason: verdict.reason, sessionId, stripeEventId: event.id }, ctx.correlationId);
                    return { outcome: 'unbound_alert', reason: verdict.reason, sessionId, alert: 'STRIPE_UNBOUND_PAID_SESSION' };
                }
                if (BENIGN_CHECKOUT_REJECTIONS.has(verdict.reason)) {
                    audit(tx, { action: 'CHECKOUT_DUPLICATE', reason: verdict.reason, sessionId, stripeEventId: event.id }, ctx.correlationId);
                    return { outcome: 'duplicate_session', reason: verdict.reason };
                }
                // Bound + paid but inconsistent with the binding/catalog: do NOT mark processed; 5xx so Stripe
                // retries while the alert is investigated (no writes in this transaction).
                return { outcome: 'verification_failed', reason: verdict.reason, sessionId, retry: true, alert: 'STRIPE_CHECKOUT_VERIFICATION_FAILED' };
            }

            const userRef = users().doc(verdict.uid);
            const userSnap = await tx.get(userRef);
            const userData = userSnap.exists ? userSnap.data() || {} : {};
            const stripeCustomerId = str(session.customer);

            // ── writes ──
            if (verdict.isSubscription) {
                // SEC-003: stripeCustomerId / subscriptionId are only ever written for subscriptions.
                tx.set(userRef, {
                    isPro: true,
                    status: 'active',
                    stripeCustomerId,
                    subscriptionId: str(session.subscription),
                    subscriptionEventCreated: Number(event.created) || 0,
                    subscriptionEventId: event.id,
                    proActivatedAt: FieldValue.serverTimestamp()
                }, { merge: true });
            } else {
                const nextCredits = normalizeCredits(userData.exportCredits) + 1;
                tx.set(userRef, { exportCredits: nextCredits }, { merge: true });
                tx.set(db.collection('credit_ledger').doc(), {
                    userId: verdict.uid,
                    uid: verdict.uid,
                    delta: +1,
                    balanceAfter: nextCredits,
                    reason: 'CREDIT_PURCHASE',
                    stripeEventId: event.id,
                    timestamp: FieldValue.serverTimestamp()
                });
                const paymentIntentId = str(session.payment_intent);
                if (paymentIntentId) {
                    tx.set(db.collection('stripe_payments').doc(paymentIntentId), {
                        uid: verdict.uid,
                        kind: 'onetime',
                        creditsGranted: 1,
                        sessionId,
                        reversed: false,
                        createdAt: FieldValue.serverTimestamp(),
                        expireAt: ttlDate(now(), TTL_DAYS.stripePayment)
                    });
                }
            }
            tx.set(bindingRef, { status: 'fulfilled', fulfilledAt: FieldValue.serverTimestamp(), stripeEventId: event.id }, { merge: true });
            audit(tx, {
                action: verdict.isSubscription ? 'SUBSCRIPTION_ACTIVATED' : 'CREDIT_PURCHASE',
                userId: verdict.uid,
                stripeCustomerMasked: maskIdentifier(stripeCustomerId),
                amountTotal: session.amount_total,
                currency: session.currency,
                stripeEventId: event.id
            }, ctx.correlationId);
            return { outcome: 'fulfilled', plan: verdict.plan, uid: verdict.uid };
        });
        if (result.retry && result.alert === 'STRIPE_CHECKOUT_VERIFICATION_FAILED') {
            // Dead letter outside the (write-free) transaction; create() keeps it idempotent per session id.
            // Session id + reason only (no PII). The handler still answers 500 so Stripe keeps retrying.
            try {
                await db.collection('stripe_dead_letters').doc(sessionId).create({
                    sessionId,
                    reason: String(result.reason),
                    firstEventId: event.id,
                    eventType: event.type,
                    correlationId: ctx.correlationId,
                    createdAt: FieldValue.serverTimestamp(),
                    expireAt: ttlDate(now(), TTL_DAYS.deadLetter)
                });
                result.deadLetter = 'created';
            } catch (_) {
                result.deadLetter = 'exists_or_failed';
            }
        }
        return result;
    }

    /**
     * SEC-003: users are matched by subscriptionId (and customer, when both are known) — never by customer alone.
     * Ordering: the user doc stores the `created` time + id of the last applied subscription event; strictly older
     * events are skipped, and a cancelled subscription is terminal (only a new checkout sets a new subscriptionId).
     * @param {any} event @param {string} correlationId @param {{ subscriptionId: string | null, customerId: string | null }} ids
     * @param {Record<string, unknown>} update @param {string} action
     */
    function updateBySubscription(event, correlationId, ids, update, action, opts = {}) {
        // opts.fromReversed: may this event move a user out of `refunded`/`disputed`? Only a newer invoice.paid
        // (re-grant after a real payment) or a terminal cancellation may; portal toggles / dunning updates may not.
        const fromReversed = opts.fromReversed === true;
        if (!ids.subscriptionId) return Promise.resolve({ outcome: 'ignored_no_subscription' });
        return runIdempotent(event, correlationId, async (tx) => {
            const snap = await tx.get(users().where('subscriptionId', '==', ids.subscriptionId).limit(5));
            const eventCreated = Number(event.created) || 0;
            let matched = 0;
            let skippedCustomerMismatch = 0;
            let skippedStale = 0;
            let skippedReversed = 0;
            snap.forEach((doc) => {
                const data = doc.data() || {};
                if (ids.customerId && data.stripeCustomerId && data.stripeCustomerId !== ids.customerId) {
                    skippedCustomerMismatch += 1;
                    return;
                }
                const lastCreated = Number(data.subscriptionEventCreated) || 0;
                if (eventCreated < lastCreated || data.status === 'cancelled') {
                    skippedStale += 1;
                    return;
                }
                if (REVERSED_STATUSES.has(String(data.status)) && !fromReversed) {
                    skippedReversed += 1;
                    return;
                }
                matched += 1;
                tx.set(doc.ref, { ...update, subscriptionEventCreated: eventCreated, subscriptionEventId: event.id }, { merge: true });
                audit(tx, {
                    action,
                    userId: doc.id,
                    stripeCustomerMasked: maskIdentifier(ids.customerId),
                    eventType: event.type,
                    stripeEventId: event.id
                }, correlationId);
            });
            const outcome = matched ? 'updated' : (skippedStale ? 'skipped_stale' : (skippedReversed ? 'skipped_reversed' : 'no_match'));
            return { outcome, matched, skippedCustomerMismatch, skippedStale, skippedReversed };
        });
    }

    /**
     * SEC-007: Refund / dispute -> revoke exactly what the charge paid for, resolved from Stripe objects:
     *   one-time  : payment_intent -> stripe_payments/{pi} (credits) or, before fulfilment, the checkout binding;
     *   subscription: charge -> invoice_payment -> invoice -> subscriptionId -> users.where(subscriptionId).
     * Never matches on stripeCustomerId alone. An unfulfilled binding is marked revoked so a later (retried)
     * checkout event grants nothing.
     * @param {any} event @param {string} correlationId
     * @param {{ paymentIntentId: string | null, subscriptionId: string | null, checkoutSessionId: string | null,
     *   customerId: string | null, reason: 'refunded' | 'disputed' }} info
     */
    function reverseCharge(event, correlationId, info) {
        return runIdempotent(event, correlationId, async (tx) => {
            // ── reads first (Firestore transactions require all reads before writes) ──
            const paymentRef = info.paymentIntentId ? db.collection('stripe_payments').doc(info.paymentIntentId) : null;
            const paymentSnap = paymentRef ? await tx.get(paymentRef) : null;
            const payment = paymentSnap && paymentSnap.exists ? paymentSnap.data() || {} : null;
            const isOnetime = !!payment && payment.kind === 'onetime';
            const userRef = isOnetime ? users().doc(String(payment.uid)) : null;
            const userSnap = userRef ? await tx.get(userRef) : null;
            const subSnap = !isOnetime && info.subscriptionId
                ? await tx.get(users().where('subscriptionId', '==', info.subscriptionId).limit(5))
                : null;
            const bindingRef = info.checkoutSessionId ? db.collection('checkout_sessions').doc(info.checkoutSessionId) : null;
            const bindingSnap = bindingRef ? await tx.get(bindingRef) : null;
            const binding = bindingSnap && bindingSnap.exists ? bindingSnap.data() || {} : null;

            // ── writes ──
            let bindingRevoked = false;
            if (bindingRef && binding && binding.status !== 'fulfilled' && binding.revoked !== true) {
                tx.set(bindingRef, { revoked: true, revokedReason: info.reason, status: 'revoked', revokedAt: FieldValue.serverTimestamp() }, { merge: true });
                audit(tx, { action: 'CHECKOUT_REVOKED_BEFORE_FULFILMENT', sessionId: info.checkoutSessionId, reason: info.reason, stripeEventId: event.id }, correlationId);
                bindingRevoked = true;
            }

            if (isOnetime && payment && userRef && userSnap && paymentRef) {
                if (payment.reversed === true) return { outcome: 'already_reversed' };
                const current = normalizeCredits(userSnap.exists ? (userSnap.data() || {}).exportCredits : 0);
                const removed = Math.min(current, normalizeCredits(payment.creditsGranted) || 1);
                const next = current - removed;
                if (userSnap.exists) tx.set(userRef, { exportCredits: next }, { merge: true });
                tx.set(db.collection('credit_ledger').doc(), {
                    userId: payment.uid,
                    uid: payment.uid,
                    delta: -removed,
                    balanceAfter: next,
                    reason: info.reason === 'refunded' ? 'CREDIT_REVOKED_REFUND' : 'CREDIT_REVOKED_DISPUTE',
                    stripeEventId: event.id,
                    timestamp: FieldValue.serverTimestamp()
                });
                tx.set(paymentRef, { reversed: true, reversedReason: info.reason, reversedAt: FieldValue.serverTimestamp() }, { merge: true });
                audit(tx, {
                    action: info.reason === 'refunded' ? 'CREDIT_REVOKED_REFUND' : 'CREDIT_REVOKED_DISPUTE',
                    userId: payment.uid,
                    creditsRemoved: removed,
                    stripeEventId: event.id
                }, correlationId);
                return { outcome: 'credits_revoked', removed };
            }

            let matched = 0;
            if (subSnap) {
                const eventCreated = Number(event.created) || 0;
                subSnap.forEach((doc) => {
                    const data = doc.data() || {};
                    if (info.customerId && data.stripeCustomerId && data.stripeCustomerId !== info.customerId) return;
                    matched += 1;
                    tx.set(doc.ref, {
                        isPro: false,
                        status: info.reason,
                        subRevokedAt: FieldValue.serverTimestamp(),
                        subscriptionEventCreated: Math.max(eventCreated, Number(data.subscriptionEventCreated) || 0),
                        subscriptionEventId: event.id
                    }, { merge: true });
                    audit(tx, {
                        action: info.reason === 'refunded' ? 'SUBSCRIPTION_REVOKED_REFUND' : 'SUBSCRIPTION_REVOKED_DISPUTE',
                        userId: doc.id,
                        stripeCustomerMasked: maskIdentifier(info.customerId),
                        stripeEventId: event.id
                    }, correlationId);
                });
            }
            if (matched) return { outcome: 'subscription_revoked', matched, bindingRevoked };
            if (bindingRevoked) return { outcome: 'binding_revoked' };
            audit(tx, { action: 'REVERSAL_UNMATCHED', reason: info.reason, stripeEventId: event.id }, correlationId);
            return { outcome: 'no_match' };
        });
    }

    /**
     * Explicit policy: a FULL refund or a dispute of a subscription charge cancels the Stripe Subscription
     * immediately so the customer is not billed again. Idempotent (retrieve first; cancel only if not terminal);
     * runs before the Firestore transaction so a failure -> 5xx -> Stripe retries the whole event.
     * @param {any} stripe @param {string | null} subscriptionId
     * @returns {Promise<boolean>} true if a cancel call was made
     */
    async function cancelSubscriptionAfterReversal(stripe, subscriptionId) {
        if (!subscriptionId) return false;
        let sub;
        try {
            sub = await stripe.subscriptions.retrieve(subscriptionId);
        } catch (err) {
            if (err && typeof err === 'object' && /** @type {any} */ (err).code === 'resource_missing') return false;
            throw err;
        }
        if (TERMINAL_SUBSCRIPTION_STATUSES.has(String(sub && sub.status))) return false;
        await stripe.subscriptions.cancel(subscriptionId);
        return true;
    }

    /**
     * Resolves what a charge paid for, from Stripe (outside the transaction; errors -> 5xx -> Stripe retries).
     * @param {any} stripe @param {any} charge
     */
    async function resolveCharge(stripe, charge) {
        const paymentIntentId = str(charge && charge.payment_intent);
        const customerId = str(charge && charge.customer);
        let invoiceId = str(charge && charge.invoice); // pre-basil API versions only
        if (!invoiceId && paymentIntentId) {
            const list = await stripe.invoicePayments.list({ payment: { type: 'payment_intent', payment_intent: paymentIntentId }, limit: 1 });
            const first = list && Array.isArray(list.data) ? list.data[0] : null;
            invoiceId = first ? str(typeof first.invoice === 'string' ? first.invoice : first.invoice && first.invoice.id) : null;
        }
        let subscriptionId = null;
        if (invoiceId) {
            const invoice = await stripe.invoices.retrieve(invoiceId);
            subscriptionId = extractInvoiceSubscriptionId(invoice);
        }
        const query = subscriptionId ? { subscription: subscriptionId, limit: 1 } : (paymentIntentId ? { payment_intent: paymentIntentId, limit: 1 } : null);
        let checkoutSessionId = null;
        if (query) {
            const sessions = await stripe.checkout.sessions.list(query);
            const first = sessions && Array.isArray(sessions.data) ? sessions.data[0] : null;
            checkoutSessionId = first ? str(first.id) : null;
        }
        return { paymentIntentId, customerId, subscriptionId, checkoutSessionId };
    }

    return {
        /**
         * @param {any} event verified Stripe event
         * @param {{ stripe: any, catalog: any, correlationId: string }} ctx
         * @returns {Promise<Record<string, any>>}
         */
        async processEvent(event, ctx) {
            const obj = (event.data && event.data.object) || {};
            switch (event.type) {
                case 'checkout.session.completed':
                case 'checkout.session.async_payment_succeeded':
                    return handleCheckout(event, ctx);
                case 'invoice.paid':
                    return updateBySubscription(event, ctx.correlationId, {
                        subscriptionId: extractInvoiceSubscriptionId(obj),
                        customerId: str(obj.customer)
                    }, { isPro: true, status: 'active', lastInvoicePaidAt: FieldValue.serverTimestamp() }, 'SUBSCRIPTION_RENEWED', { fromReversed: true });
                case 'invoice.payment_failed':
                    return updateBySubscription(event, ctx.correlationId, {
                        subscriptionId: extractInvoiceSubscriptionId(obj),
                        customerId: str(obj.customer)
                    }, { isPro: false, status: 'past_due', subRevokedAt: FieldValue.serverTimestamp() }, 'SUBSCRIPTION_REVOKED');
                case 'customer.subscription.deleted':
                    return updateBySubscription(event, ctx.correlationId, {
                        subscriptionId: str(obj.id),
                        customerId: str(obj.customer)
                    }, { isPro: false, status: 'cancelled', subRevokedAt: FieldValue.serverTimestamp() }, 'SUBSCRIPTION_REVOKED', { fromReversed: true });
                case 'customer.subscription.updated': {
                    const mapped = subscriptionStatusUpdate(obj.status);
                    if (!mapped) return { outcome: 'ignored_status' };
                    return updateBySubscription(event, ctx.correlationId, {
                        subscriptionId: str(obj.id),
                        customerId: str(obj.customer)
                    }, mapped.isPro
                        ? { ...mapped }
                        : { ...mapped, subRevokedAt: FieldValue.serverTimestamp() }, mapped.isPro ? 'SUBSCRIPTION_UPDATED_ACTIVE' : 'SUBSCRIPTION_UPDATED_INACTIVE',
                    // Never PRO again from refunded/disputed via an update (e.g. cancel_at_period_end toggle); only cancellation.
                    { fromReversed: mapped.status === 'cancelled' });
                }
                case 'charge.refunded': {
                    if (obj.refunded !== true) return { outcome: 'ignored_partial_refund' };
                    const ids = await resolveCharge(ctx.stripe, obj);
                    const cancelled = await cancelSubscriptionAfterReversal(ctx.stripe, ids.subscriptionId);
                    return { ...(await reverseCharge(event, ctx.correlationId, { ...ids, reason: 'refunded' })), subscriptionCancelled: cancelled };
                }
                case 'charge.dispute.created': {
                    const chargeId = typeof obj.charge === 'string' ? obj.charge : (obj.charge && obj.charge.id) || null;
                    const charge = chargeId ? await ctx.stripe.charges.retrieve(chargeId) : { payment_intent: obj.payment_intent };
                    const ids = await resolveCharge(ctx.stripe, { ...charge, payment_intent: (charge && charge.payment_intent) || obj.payment_intent });
                    const cancelled = await cancelSubscriptionAfterReversal(ctx.stripe, ids.subscriptionId);
                    return { ...(await reverseCharge(event, ctx.correlationId, { ...ids, reason: 'disputed' })), subscriptionCancelled: cancelled };
                }
                default:
                    return { outcome: 'ignored_type' };
            }
        }
    };
}

/**
 * HTTP entrypoint: raw-body signature verification → type allowlist → processor. Config / DB errors return 5xx
 * so Stripe retries; integrity rejections return 200 (recorded in audit_logs + processed_stripe_events).
 * @param {{ processor: any, getStripeClient: () => any, getWebhookSecret: () => string, getCatalog: () => any, log: Function }} deps
 */
function createStripeWebhookHandler(deps) {
    const PATH = '/stripeWebhook';
    return async (req, res) => {
        const correlationId = getCorrelationId(req, 'strp');
        setSecurityHeaders(res, correlationId);
        if (req.method !== 'POST') {
            return sendProblem(res, 405, 'Method Not Allowed', 'Only POST requests are accepted on Stripe webhook.', PATH, correlationId);
        }
        const rawBody = req.rawBody;
        if (!Buffer.isBuffer(rawBody) || rawBody.length === 0) {
            return sendProblem(res, 400, 'Webhook Payload Error', 'Raw body lipsă.', PATH, correlationId);
        }
        if (rawBody.length > MAX_WEBHOOK_BODY_BYTES) {
            return sendProblem(res, 413, 'Payload Too Large', 'Payload webhook prea mare.', PATH, correlationId);
        }
        const secret = (deps.getWebhookSecret() || '').trim();
        if (!secret || secret.includes('REPLACE_ME')) {
            deps.log('error', 'Missing STRIPE_WEBHOOK_SECRET in runtime environment', correlationId);
            return sendProblem(res, 500, 'Webhook Configuration Error', 'Webhook secret neconfigurat.', PATH, correlationId);
        }
        let stripe;
        try {
            stripe = deps.getStripeClient();
        } catch (_) {
            deps.log('error', 'Missing STRIPE_SECRET_KEY in runtime environment', correlationId);
            return sendProblem(res, 500, 'Webhook Configuration Error', 'Stripe API key neconfigurată.', PATH, correlationId);
        }
        const sig = header(req, 'stripe-signature');
        let event;
        try {
            if (!sig) throw new Error('missing signature');
            event = stripe.webhooks.constructEvent(rawBody, sig, secret, STRIPE_SIGNATURE_TOLERANCE_SECONDS);
        } catch (_) {
            deps.log('warn', 'Webhook signature verification failed', correlationId, { errorName: 'SignatureVerificationError' });
            return sendProblem(res, 400, 'Webhook Signature Error', 'Semnătură webhook invalidă.', PATH, correlationId);
        }
        if (!SUPPORTED_STRIPE_EVENTS.has(event.type)) {
            return res.json({ received: true, ignored: true });
        }
        let catalog = null;
        if (CHECKOUT_EVENTS.has(event.type)) {
            try {
                catalog = deps.getCatalog();
            } catch (_) {
                deps.log('error', 'Stripe catalog not configured; refusing to fulfil (Stripe will retry)', correlationId, { eventId: event.id });
                return sendProblem(res, 500, 'Webhook Configuration Error', 'Catalog Stripe neconfigurat.', PATH, correlationId);
            }
        }
        try {
            const result = await deps.processor.processEvent(event, { stripe, catalog, correlationId });
            if (result.alert) {
                deps.log('error', `ALERT ${result.alert}`, correlationId, {
                    alert: result.alert,
                    severity: 'high',
                    eventId: event.id,
                    eventType: event.type,
                    sessionId: result.sessionId,
                    reason: result.reason
                });
            }
            if (result.retry) {
                return sendProblem(res, 500, 'Webhook Verification Failed', 'Eveniment neconfirmat; va fi reîncercat.', PATH, correlationId);
            }
            deps.log('info', 'Stripe event processed', correlationId, { eventId: event.id, eventType: event.type, outcome: result.outcome, reason: result.reason });
            return res.json({ received: true, outcome: result.outcome });
        } catch (_) {
            deps.log('error', 'Stripe event processing failed', correlationId, { eventId: event.id, eventType: event.type });
            return sendProblem(res, 500, 'Webhook Processing Failed', 'Eroare procesare eveniment.', PATH, correlationId);
        }
    };
}

// ════════════════════════════════════════════════════════════════
// SEC-004: Server-side Checkout Session creation (session → uid binding)
// ════════════════════════════════════════════════════════════════
/**
 * @param {{ db: any, auth: any, appCheck: any, appCheckEnforced: () => boolean, rateLimiter: any, getStripeClient: () => any,
 *   getCatalog: () => any, getBaseUrl: () => string, FieldValue: any, log: Function, now?: () => number }} deps
 */
function createCheckoutSessionHandler(deps) {
    const PATH = '/api/create-checkout-session';
    const now = deps.now || (() => Date.now());
    return async (req, res) => {
        const correlationId = getCorrelationId(req, 'chk');
        setSecurityHeaders(res, correlationId);
        if (req.method === 'OPTIONS') return res.status(204).send('');
        const guard = await guardAuthenticatedPost(req, res, {
            path: PATH, correlationId, deps, rateLimit: RATE_LIMITS.checkoutPerUser, rateKeyPrefix: 'checkout'
        });
        if (!guard) return undefined;

        const body = req.body && typeof req.body === 'object' ? req.body : {};
        const planKey = body.plan === 'monthly' || body.plan === 'onetime' ? body.plan : null;
        if (!planKey) return sendProblem(res, 400, 'Validation Error', 'Plan invalid.', PATH, correlationId);

        let catalog;
        let baseUrl;
        let stripe;
        try {
            catalog = deps.getCatalog();
            baseUrl = deps.getBaseUrl();
            stripe = deps.getStripeClient();
        } catch (_) {
            deps.log('error', 'Checkout not configured (catalog / base URL / Stripe key)', correlationId);
            return sendProblem(res, 503, 'Payments Not Configured', 'Plățile nu sunt configurate momentan.', PATH, correlationId);
        }
        const plan = catalog.plans[planKey];

        let userData = {};
        try {
            const snap = await deps.db.collection('users').doc(guard.uid).get();
            userData = snap.exists ? snap.data() || {} : {};
        } catch (_) {
            return sendProblem(res, 503, 'Service Unavailable', 'Serviciu temporar indisponibil.', PATH, correlationId);
        }
        if (planKey === 'monthly' && userData.isPro === true && userData.status === 'active') {
            return sendProblem(res, 409, 'Already Subscribed', 'Ai deja un abonament activ.', PATH, correlationId);
        }

        /** @type {Record<string, any>} */
        const params = {
            mode: plan.mode,
            line_items: [{ price: plan.priceId, quantity: 1 }],
            client_reference_id: guard.uid,
            metadata: { firebaseUid: guard.uid, plan: planKey },
            allow_promotion_codes: false,
            // Adaptive Pricing would charge a converted local-currency amount -> exact amount/currency checks fail.
            adaptive_pricing: { enabled: false },
            success_url: `${baseUrl}/?session_id={CHECKOUT_SESSION_ID}`,
            cancel_url: `${baseUrl}/?checkout=cancelled`
        };
        if (plan.mode === 'subscription') {
            params.subscription_data = { metadata: { firebaseUid: guard.uid } };
            const existingCustomer = str(userData.stripeCustomerId);
            if (existingCustomer) params.customer = existingCustomer;
        } else {
            params.payment_intent_data = { metadata: { firebaseUid: guard.uid } };
        }

        let session;
        try {
            session = await stripe.checkout.sessions.create(params, {
                idempotencyKey: `cs_${crypto.createHash('sha256').update(`${guard.uid}:${planKey}:${Math.floor(now() / 60000)}`).digest('hex').slice(0, 40)}`
            });
        } catch (_) {
            deps.log('error', 'Stripe checkout session creation failed', correlationId);
            return sendProblem(res, 502, 'Payment Provider Error', 'Nu s-a putut iniția plata.', PATH, correlationId);
        }
        const sessionId = str(session && session.id);
        const url = str(session && session.url);
        if (!sessionId || !url || !url.startsWith('https://checkout.stripe.com/')) {
            deps.log('error', 'Unexpected Stripe checkout session shape', correlationId);
            return sendProblem(res, 502, 'Payment Provider Error', 'Răspuns invalid de la procesatorul de plăți.', PATH, correlationId);
        }
        const bindingRef = deps.db.collection('checkout_sessions').doc(sessionId);
        try {
            // create(): never overwrite an existing binding (would reset `fulfilled` / `revoked`).
            await bindingRef.create({
                uid: guard.uid,
                plan: planKey,
                priceId: plan.priceId,
                mode: plan.mode,
                expectedAmount: plan.amount,
                currency: catalog.currency,
                status: 'created',
                correlationId,
                createdAt: deps.FieldValue.serverTimestamp(),
                expireAt: ttlDate(now(), TTL_DAYS.checkoutSession)
            });
        } catch (_) {
            // Same Stripe idempotency key (same uid/plan/minute) returns the same session: reuse an identical,
            // still-open binding; anything else (other uid, fulfilled, revoked, DB error) fails closed.
            let reusable = false;
            try {
                const existing = await bindingRef.get();
                const data = existing.exists ? existing.data() || {} : null;
                reusable = !!data && data.uid === guard.uid && data.plan === planKey && data.status === 'created' && data.revoked !== true;
            } catch (_) {
                reusable = false;
            }
            if (!reusable) {
                deps.log('error', 'Failed to persist checkout session binding', correlationId);
                return sendProblem(res, 503, 'Service Unavailable', 'Serviciu temporar indisponibil.', PATH, correlationId);
            }
        }
        return res.status(200).json({ url });
    };
}

module.exports = {
    SUPPORTED_STRIPE_EVENTS,
    createStripeWebhookProcessor,
    createStripeWebhookHandler,
    createCheckoutSessionHandler
};
