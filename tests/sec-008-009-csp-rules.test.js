// @ts-check
// SEC-008 / SEC-009 regression: tight CSP (no apis.google.com, gstatic pinned to the exact Firebase SDK
// version path, no wildcard RTDB/Cloud Functions origins) and no client-writable drafts / internal collections.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const fb = JSON.parse(fs.readFileSync(path.join(ROOT, 'firebase.json'), 'utf8'));
const csp = (fb.hosting.headers || []).flatMap((h) => h.headers || []).find((h) => h.key === 'Content-Security-Policy').value;
/** @param {string} name */
const directive = (name) => (csp.split(';').map((d) => d.trim()).find((d) => d.startsWith(`${name} `)) || '').split(/\s+/).slice(1);

test('SEC-008: script-src pins gstatic to /firebasejs/<exact version>/ and allows the Auth gapi loader', () => {
    const scriptSrc = directive('script-src');
    // signInWithPopup / reauthenticateWithPopup load the gapi iframe loader from apis.google.com.
    assert.ok(scriptSrc.includes('https://apis.google.com'), 'Firebase Auth popup needs https://apis.google.com');
    assert.ok(!scriptSrc.includes('https://www.gstatic.com'), 'bare gstatic host not allowed');
    assert.ok(!scriptSrc.some((s) => s.includes('*') || s === "'unsafe-inline'" || s === "'unsafe-eval'"));
    const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
    const versions = [...html.matchAll(/https:\/\/www\.gstatic\.com\/firebasejs\/([0-9.]+)\//g)].map((m) => m[1]);
    assert.ok(versions.length >= 4);
    for (const v of versions) assert.ok(scriptSrc.includes(`https://www.gstatic.com/firebasejs/${v}/`), `CSP must allow exactly ${v}`);
});

test('SEC-008: frame-src authDomain matches the client config and the Hosting project', () => {
    const app = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
    const authDomain = (app.match(/authDomain:\s*'([^']+)'/) || [])[1];
    const project = JSON.parse(fs.readFileSync(path.join(ROOT, '.firebaserc'), 'utf8')).projects.default;
    assert.equal(authDomain, `${project}.firebaseapp.com`);
    assert.ok(directive('frame-src').includes(`https://${authDomain}`));
    const { ALLOWED_ORIGINS } = require('../functions/security-core.js');
    for (const origin of ALLOWED_ORIGINS) {
        assert.ok(origin.includes(project) || origin.startsWith('http://localhost') || origin.startsWith('http://127.0.0.1'), `${origin} not tied to ${project}`);
    }
});

test('SEC-008: form-action no longer allows Payment Links (removed from the frontend)', () => {
    const app = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
    assert.ok(!app.includes('buy.stripe.com'));
    assert.deepEqual(directive('form-action'), ["'self'", 'https://checkout.stripe.com']);
});

test('SEC-008: connect-src / frame-src have no unused wildcard origins', () => {
    const connect = directive('connect-src');
    assert.deepEqual(connect, ["'self'", 'https://*.googleapis.com']);
    const frames = directive('frame-src');
    assert.ok(frames.every((f) => f === "'self'" || f.startsWith('https://')));
    assert.ok(!frames.some((f) => f.includes('*')));
    assert.deepEqual(directive('frame-ancestors'), ["'none'"]);
    assert.deepEqual(directive('object-src'), ["'none'"]);
});

test('SEC-009: drafts rule removed (client does not use it) and internal collections explicitly denied', () => {
    const rules = fs.readFileSync(path.join(ROOT, 'firestore.rules'), 'utf8');
    const app = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
    assert.ok(!/match\s+\/drafts\//.test(rules.replace(/\/\/.*$/gm, '')), 'no active drafts match block');
    assert.ok(!/drafts/.test(app), 'client never touches drafts');
    for (const coll of ['checkout_sessions', 'stripe_payments', 'rate_limits', 'processed_stripe_events', 'audit_logs', 'stripe_dead_letters']) {
        const re = new RegExp(`match /${coll}/\\{[^}]+\\} \\{\\s*allow read, write: if false;`);
        assert.match(rules, re, `${coll} must be admin-only`);
    }
    assert.match(rules, /match \/\{document=\*\*\} \{\s*allow read, write: if false;/);
});
