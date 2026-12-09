#!/usr/bin/env node
'use strict';
/**
 * READ-ONLY diagnostic (review item 7) — NOT run by CI, NOT deployed (firebase.json functions.ignore: scripts/**).
 *
 * Lists users/{uid} that have a `subscriptionId` whose stored `stripeCustomerId` differs from the customer that
 * actually owns that Stripe Subscription (legacy data written by the old Payment-Link / customer-only flow).
 * It performs NO writes: only Firestore reads (users where subscriptionId != null) and Stripe
 * `subscriptions.retrieve`. Output masks identifiers (uid hash, last 4 chars of Stripe ids).
 *
 * Run it yourself, with your own credentials (nothing is read from files by this script):
 *   cd functions
 *   GOOGLE_APPLICATION_CREDENTIALS / `gcloud auth application-default login`   (Firestore read access)
 *   STRIPE_SECRET_KEY=<restricted key with Subscriptions:read>                 (set in your shell)
 *   node scripts/check-legacy-customers.js [--project cvsmartats] [--limit 1000]
 *
 * Exit code: 0 = no mismatches, 2 = mismatches found, 1 = error.
 */
const crypto = require('crypto');

const PAGE_SIZE = 200;

/** @param {unknown} value */
function mask(value) {
    const s = typeof value === 'string' ? value : '';
    if (!s) return '(none)';
    return s.length <= 8 ? '****' : `${s.slice(0, s.indexOf('_') + 1)}…${s.slice(-4)}`;
}

/** @param {string} uid */
function uidHash(uid) {
    return crypto.hash('sha256', uid, 'hex').slice(0, 12); // node >= 21.7
}

/**
 * Pure, injectable core (unit-tested with fakes; read-only by construction: only .get() and .retrieve()).
 * @param {{ db: any, stripe: any, limit?: number }} deps
 * @returns {Promise<{ scanned: number, mismatches: Array<Record<string, string>>, errors: Array<Record<string, string>> }>}
 */
async function findLegacyCustomerMismatches({ db, stripe, limit = 1000 }) {
    const mismatches = [];
    const errors = [];
    let scanned = 0;
    let cursor = null;
    while (scanned < limit) {
        let q = db.collection('users').where('subscriptionId', '!=', null).orderBy('subscriptionId').limit(Math.min(PAGE_SIZE, limit - scanned));
        if (cursor) q = q.startAfter(cursor);
        const snap = await q.get();
        if (snap.empty) break;
        for (const doc of snap.docs) {
            scanned += 1;
            const data = doc.data() || {};
            const subscriptionId = typeof data.subscriptionId === 'string' ? data.subscriptionId : '';
            if (!subscriptionId) continue;
            try {
                const sub = await stripe.subscriptions.retrieve(subscriptionId);
                const owner = sub && (typeof sub.customer === 'string' ? sub.customer : sub.customer && sub.customer.id);
                if (owner !== data.stripeCustomerId) {
                    mismatches.push({
                        user: uidHash(doc.id),
                        subscription: mask(subscriptionId),
                        storedCustomer: mask(data.stripeCustomerId),
                        subscriptionCustomer: mask(owner),
                        subscriptionStatus: String((sub && sub.status) || 'unknown'),
                        localStatus: String(data.status || 'unknown')
                    });
                }
            } catch (err) {
                errors.push({ user: uidHash(doc.id), subscription: mask(subscriptionId), code: String((err && err.code) || 'error') });
            }
        }
        cursor = snap.docs[snap.docs.length - 1];
        if (snap.docs.length < PAGE_SIZE) break;
    }
    return { scanned, mismatches, errors };
}

/** @param {string[]} argv */
function parseArgs(argv) {
    const out = { project: '', limit: 1000 };
    for (let i = 0; i < argv.length; i += 1) {
        if (argv[i] === '--project') out.project = String(argv[++i] || '');
        else if (argv[i] === '--limit') out.limit = Math.max(1, Math.min(100000, Number(argv[++i]) || 1000));
    }
    return out;
}

async function main() {
    const args = parseArgs(process.argv.slice(2));
    const key = (process.env.STRIPE_SECRET_KEY || '').trim();
    if (!key) {
        console.error('STRIPE_SECRET_KEY is not set in the environment (use a restricted, read-only key).');
        process.exit(1);
    }
    const { initializeApp, applicationDefault } = require('firebase-admin/app');
    const { getFirestore } = require('firebase-admin/firestore');
    initializeApp({ credential: applicationDefault(), ...(args.project ? { projectId: args.project } : {}) });
    const Stripe = require('stripe');
    const stripe = new Stripe(key, { maxNetworkRetries: 2 });
    const result = await findLegacyCustomerMismatches({ db: getFirestore(), stripe, limit: args.limit });
    console.log(JSON.stringify({ scanned: result.scanned, mismatchCount: result.mismatches.length, errorCount: result.errors.length }, null, 2));
    if (result.mismatches.length) console.table(result.mismatches);
    if (result.errors.length) console.table(result.errors);
    process.exit(result.mismatches.length ? 2 : 0);
}

if (require.main === module) {
    main().catch((err) => {
        console.error('check-legacy-customers failed:', err && err.message ? err.message : err);
        process.exit(1);
    });
}

module.exports = { findLegacyCustomerMismatches, mask, uidHash, parseArgs };
