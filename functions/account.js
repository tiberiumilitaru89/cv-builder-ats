// @ts-check
/**
 * SEC-006: Server-side account deletion (Admin SDK): cancels an active Stripe subscription, deletes the user's
 * Firestore data and the Firebase Auth user. Requires a recent re-authentication (auth_time).
 */
const crypto = require('node:crypto');
const { sendProblem, isRecentAuth } = require('./security-core');
const {
    TTL_DAYS,
    RATE_LIMITS,
    ttlDate,
    str,
    setSecurityHeaders,
    getCorrelationId,
    guardAuthenticatedPost
} = require('./guards');

const RECENT_LOGIN_MAX_AGE_SECONDS = 5 * 60;

// ════════════════════════════════════════════════════════════════
// SEC-006: Server-side account deletion (Admin SDK)
// ════════════════════════════════════════════════════════════════
/**
 * @param {any} db @param {string} collection @param {string} field @param {string} value
 * @returns {Promise<number>}
 */
async function deleteWhere(db, collection, field, value) {
    let deleted = 0;
    // Bounded loop: at most 50 * 400 docs per collection.
    for (let round = 0; round < 50; round += 1) {
        const snap = await db.collection(collection).where(field, '==', value).limit(400).get();
        if (snap.empty) break;
        const batch = db.batch();
        snap.docs.forEach((doc) => batch.delete(doc.ref));
        await batch.commit();
        deleted += snap.size;
        if (snap.size < 400) break;
    }
    return deleted;
}

/**
 * @param {{ db: any, auth: any, appCheck: any, appCheckEnforced: () => boolean, rateLimiter: any, getStripeClient: () => any,
 *   FieldValue: any, log: Function, now?: () => number }} deps
 */
function createDeleteAccountHandler(deps) {
    const PATH = '/api/delete-account';
    const now = deps.now || (() => Date.now());
    return async (req, res) => {
        const correlationId = getCorrelationId(req, 'del');
        setSecurityHeaders(res, correlationId);
        if (req.method === 'OPTIONS') return res.status(204).send('');
        const guard = await guardAuthenticatedPost(req, res, {
            path: PATH, correlationId, deps, rateLimit: RATE_LIMITS.deleteAccountPerUser, rateKeyPrefix: 'delete', checkRevoked: true
        });
        if (!guard) return undefined;
        if (!isRecentAuth(guard.decoded, RECENT_LOGIN_MAX_AGE_SECONDS, Math.floor(now() / 1000))) {
            return sendProblem(res, 401, 'Recent Login Required', 'Reautentifică-te pentru a confirma ștergerea contului.', PATH, correlationId);
        }
        const uid = guard.uid;
        const userRef = deps.db.collection('users').doc(uid);
        try {
            const snap = await userRef.get();
            const data = snap.exists ? snap.data() || {} : {};
            const subscriptionId = str(data.subscriptionId);
            if (subscriptionId && (data.status === 'active' || data.status === 'past_due' || data.isPro === true)) {
                try {
                    await deps.getStripeClient().subscriptions.cancel(subscriptionId);
                } catch (err) {
                    const code = err && typeof err === 'object' ? /** @type {any} */ (err).code : '';
                    if (code !== 'resource_missing') {
                        deps.log('error', 'Subscription cancel failed; account deletion aborted', correlationId);
                        return sendProblem(res, 502, 'Payment Provider Error', 'Nu s-a putut anula abonamentul. Contul nu a fost șters.', PATH, correlationId);
                    }
                }
            }
            const removed = {
                creditLedger: await deleteWhere(deps.db, 'credit_ledger', 'uid', uid),
                checkoutSessions: await deleteWhere(deps.db, 'checkout_sessions', 'uid', uid),
                stripePayments: await deleteWhere(deps.db, 'stripe_payments', 'uid', uid)
            };
            await deps.db.recursiveDelete(userRef);
            await deps.auth.deleteUser(uid);
            await deps.db.collection('audit_logs').doc().set({
                action: 'ACCOUNT_DELETED',
                userHash: crypto.createHash('sha256').update(uid).digest('hex').slice(0, 16),
                removed,
                correlationId,
                timestamp: deps.FieldValue.serverTimestamp(),
                expireAt: ttlDate(now(), TTL_DAYS.auditLog)
            });
            deps.log('info', 'Account deleted', correlationId, { removed });
            return res.status(200).json({ deleted: true });
        } catch (_) {
            deps.log('error', 'Account deletion failed', correlationId);
            return sendProblem(res, 500, 'Account Deletion Failed', 'Ștergerea contului a eșuat. Încearcă din nou.', PATH, correlationId);
        }
    };
}

module.exports = {
    RECENT_LOGIN_MAX_AGE_SECONDS,
    createDeleteAccountHandler
};
