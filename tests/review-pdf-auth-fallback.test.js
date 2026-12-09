'use strict';
// Review item 6: anonymous / unverifiable PDF export (401/403) falls back to the browser print dialog
// with a clear message instead of surfacing a raw error.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const APP = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');

function loadHelper() {
    const start = APP.indexOf('function pdfAuthFallbackMessage(');
    assert.ok(start > 0, 'helper present');
    let depth = 0;
    let end = APP.indexOf('{', start);
    for (; end < APP.length; end += 1) {
        if (APP[end] === '{') depth += 1;
        else if (APP[end] === '}') { depth -= 1; if (depth === 0) break; }
    }
    const ctx = {};
    vm.runInNewContext(APP.slice(start, end + 1) + '; this.fn = pdfAuthFallbackMessage;', ctx);
    return ctx.fn;
}

test('PDF 401/403 -> clear message (ro/en, signed-in vs anonymous); other statuses -> null', () => {
    const fn = loadHelper();
    assert.match(fn(401, false, 'ro'), /necesită autentificare/);
    assert.match(fn(403, false, 'en'), /requires sign-in/);
    assert.match(fn(403, true, 'ro'), /nu a putut fi verificată/);
    assert.equal(fn(429, false, 'ro'), null);
    assert.equal(fn(400, true, 'en'), null);
    assert.equal(fn(500, true, 'en'), null);
});

test('generateSecurePDF uses the auth fallback before the generic 4xx toast and opens print', () => {
    const body = APP.slice(APP.indexOf('generateSecurePDF: async function'));
    const fallbackIdx = body.indexOf('pdfAuthFallbackMessage(response.status');
    const generic4xx = body.indexOf('response.status >= 400 && response.status < 500');
    assert.ok(fallbackIdx > 0 && fallbackIdx < generic4xx);
    assert.ok(/authFallback\) \{[\s\S]{0,200}window\.print\(\)/.test(body));
});
