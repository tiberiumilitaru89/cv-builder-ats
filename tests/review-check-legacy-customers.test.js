'use strict';
// Review item 7: read-only diagnostic for users whose stripeCustomerId differs from their subscription's customer.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const SCRIPT = path.join(__dirname, '..', 'functions', 'scripts', 'check-legacy-customers.js');
const { findLegacyCustomerMismatches } = require(SCRIPT);

/** Firestore fake exposing ONLY read APIs; any write-ish call throws. */
function readOnlyDb(users) {
    const forbidden = new Set(['set', 'update', 'delete', 'create', 'add', 'batch', 'runTransaction', 'recursiveDelete', 'bulkWriter']);
    const guard = (obj) => new Proxy(obj, {
        get(target, prop) {
            if (forbidden.has(String(prop))) throw new Error(`write API used: ${String(prop)}`);
            return target[prop];
        }
    });
    const docs = Object.entries(users)
        .filter(([, d]) => d.subscriptionId != null)
        .sort((a, b) => String(a[1].subscriptionId).localeCompare(String(b[1].subscriptionId)))
        .map(([id, d]) => guard({ id, data: () => d }));
    const query = (start = 0, lim = Infinity) => guard({
        where: () => query(start, lim),
        orderBy: () => query(start, lim),
        limit: (n) => query(start, n),
        startAfter: (doc) => query(docs.indexOf(doc) + 1, lim),
        async get() {
            const page = docs.slice(start, start + lim);
            return { empty: page.length === 0, docs: page };
        }
    });
    return guard({ collection: () => query() });
}

test('check-legacy-customers: reports only mismatched customers, masked, using read-only calls', async () => {
    const db = readOnlyDb({
        ok: { subscriptionId: 'sub_okokokok1', stripeCustomerId: 'cus_match0001', status: 'active' },
        bad: { subscriptionId: 'sub_badbadba2', stripeCustomerId: 'cus_legacy0002', status: 'active' },
        gone: { subscriptionId: 'sub_missing03', stripeCustomerId: 'cus_x0000003' },
        free: { exportCredits: 1 }
    });
    const calls = [];
    const stripe = new Proxy({
        subscriptions: {
            async retrieve(id) {
                calls.push(id);
                if (id === 'sub_missing03') { const e = new Error('nope'); e.code = 'resource_missing'; throw e; }
                return { id, status: 'active', customer: id === 'sub_okokokok1' ? 'cus_match0001' : 'cus_real00002' };
            }
        }
    }, { get(t, p) { if (p !== 'subscriptions') throw new Error(`unexpected Stripe API: ${String(p)}`); return t[p]; } });

    const result = await findLegacyCustomerMismatches({ db, stripe });
    assert.equal(result.scanned, 3);
    assert.equal(result.mismatches.length, 1);
    const m = result.mismatches[0];
    assert.equal(m.storedCustomer, 'cus_…0002');
    assert.equal(m.subscriptionCustomer, 'cus_…0002'); // cus_real00002
    assert.ok(!JSON.stringify(result).includes('bad'), 'uid is hashed, not printed');
    assert.ok(!JSON.stringify(result).includes('cus_legacy0002'), 'Stripe ids are masked');
    assert.deepEqual(result.errors.map((e) => e.code), ['resource_missing']);
    assert.equal(calls.length, 3);
});

test('check-legacy-customers: source contains no write / mutating API calls and is excluded from deploy', () => {
    const src = fs.readFileSync(SCRIPT, 'utf8');
    for (const re of [/\.set\(/, /\.update\(/, /\.delete\(/, /\.create\(/, /\.add\(/, /\.cancel\(/, /\.del\(/, /runTransaction/, /batch\(/]) {
        assert.ok(!re.test(src), `forbidden call ${re}`);
    }
    const fb = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'firebase.json'), 'utf8'));
    assert.ok(fb.functions[0].ignore.includes('scripts/**'), 'diagnostic script is not deployed');
});
