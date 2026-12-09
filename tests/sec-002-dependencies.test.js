// @ts-check
// SEC-002 regression: transitive websocket-driver (via firebase-admin) pinned to a patched release (> 0.8.2)
// through exact npm overrides, so a fresh `npm install` cannot resolve the vulnerable 0.7.x line again.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const FN = path.resolve(__dirname, '..', 'functions');

/** @param {string} v */
const parse = (v) => v.split('.').map(Number);
/** @param {string} a @param {string} b */
const gte = (a, b) => {
    const [x, y] = [parse(a), parse(b)];
    for (let i = 0; i < 3; i += 1) if (x[i] !== y[i]) return x[i] > y[i];
    return true;
};

test('SEC-002: exact overrides pin websocket-driver/websocket-extensions to patched versions', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(FN, 'package.json'), 'utf8'));
    assert.ok(pkg.overrides, 'overrides block present');
    for (const name of ['websocket-driver', 'websocket-extensions']) {
        assert.match(String(pkg.overrides[name]), /^\d+\.\d+\.\d+$/, `${name} override must be an exact version`);
    }
    assert.ok(gte(pkg.overrides['websocket-driver'], '0.8.3'));

    const lock = JSON.parse(fs.readFileSync(path.join(FN, 'package-lock.json'), 'utf8'));
    const locked = lock.packages['node_modules/websocket-driver'];
    assert.ok(locked && gte(locked.version, '0.8.3'), 'lockfile resolves websocket-driver >= 0.8.3');
    assert.equal(locked.version, pkg.overrides['websocket-driver']);
});

test('SEC-002: direct runtime dependencies stay exactly pinned', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(FN, 'package.json'), 'utf8'));
    for (const [name, version] of Object.entries(pkg.dependencies)) {
        assert.match(String(version), /^\d+\.\d+\.\d+$/, `${name} must be pinned exactly`);
    }
});
