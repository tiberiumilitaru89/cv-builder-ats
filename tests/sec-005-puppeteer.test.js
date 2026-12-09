// @ts-check
// SEC-005 regression: Chromium launched without --disable-web-security / site-isolation opt-outs, network
// allowlist limited to about:blank + raster data: images, photo fully decoded + dimension-capped, optional
// dedicated service account for the PDF function.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const chromium = require('../functions/node_modules/@sparticuz/chromium');
const {
    buildChromiumArgs,
    isAllowedRenderRequest,
    sanitizePhotoUrl,
    inspectRasterImage,
    MAX_PHOTO_DIMENSION
} = require('../functions/security-core.js');

function png(width, height) {
    const buf = Buffer.alloc(33);
    Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]).copy(buf, 0);
    buf.writeUInt32BE(13, 8);
    buf.write('IHDR', 12, 'ascii');
    buf.writeUInt32BE(width, 16);
    buf.writeUInt32BE(height, 20);
    buf[24] = 8; buf[25] = 6;
    return buf;
}
function jpeg(width, height) {
    // SOI, APP0 (len 16), SOF0 (len 17)
    const app0 = Buffer.concat([Buffer.from([0xFF, 0xE0, 0x00, 0x10]), Buffer.from('JFIF\0'), Buffer.alloc(9)]);
    const sof = Buffer.alloc(19);
    sof[0] = 0xFF; sof[1] = 0xC0; sof.writeUInt16BE(17, 2); sof[4] = 8;
    sof.writeUInt16BE(height, 5); sof.writeUInt16BE(width, 7);
    return Buffer.concat([Buffer.from([0xFF, 0xD8]), app0, sof, Buffer.from([0xFF, 0xD9])]);
}
function webpVp8x(width, height) {
    const buf = Buffer.alloc(30);
    buf.write('RIFF', 0, 'ascii'); buf.writeUInt32LE(22, 4); buf.write('WEBP', 8, 'ascii'); buf.write('VP8X', 12, 'ascii');
    buf.writeUInt32LE(10, 16); buf.writeUIntLE(width - 1, 24, 3); buf.writeUIntLE(height - 1, 27, 3);
    return buf;
}
const uri = (type, buf) => `data:image/${type};base64,${buf.toString('base64')}`;

test('SEC-005: Chromium args drop web-security / site-isolation opt-outs from @sparticuz/chromium defaults', () => {
    const defaults = chromium.args;
    assert.ok(defaults.includes('--disable-web-security'), 'precondition: upstream defaults contain the dangerous flag');
    const args = buildChromiumArgs(defaults);
    for (const bad of ['--disable-web-security', '--disable-site-isolation-trials', '--allow-running-insecure-content', '--enable-unsafe-swiftshader']) {
        assert.ok(!args.includes(bad), `${bad} must be removed`);
    }
    const disabled = args.find((a) => a.startsWith('--disable-features=')) || '';
    assert.ok(!/IsolateOrigins|site-per-process/i.test(disabled), 'site isolation must not be disabled');
    assert.ok(!args.some((a) => /SharedArrayBuffer/i.test(a)));
    assert.ok(args.includes('--disable-background-networking'));
    assert.equal(new Set(args).size, args.length, 'deduplicated');
    assert.ok(!buildChromiumArgs(['--remote-debugging-port=9222', '--user-data-dir=/tmp/x']).some((a) => /remote-debugging|user-data-dir/.test(a)));
});

test('SEC-005: renderer network allowlist only permits about:blank and raster data: URIs', () => {
    assert.equal(isAllowedRenderRequest('about:blank'), true);
    assert.equal(isAllowedRenderRequest('data:image/png;base64,AAAA'), true);
    for (const url of [
        'https://fonts.gstatic.com/x.woff2', 'http://169.254.169.254/computeMetadata/v1/', 'file:///etc/passwd',
        'data:image/svg+xml;base64,PHN2Zz4=', 'data:text/html,<script>1</script>', 'about:srcdoc', 'blob:null/abc', 'ws://x'
    ]) {
        assert.equal(isAllowedRenderRequest(url), false, url);
    }
    const src = fs.readFileSync(path.join(ROOT, 'functions', 'index.js'), 'utf8');
    assert.ok(src.includes('isAllowedRenderRequest(interceptedReq.url()'), 'interceptor uses the allowlist');
    assert.ok(src.includes('buildChromiumArgs(chromium.args)'), 'launch uses the filtered args');
    assert.ok(src.includes("default-src 'none'; img-src data:"), 'rendered document carries a deny-all CSP');
    assert.ok(!src.includes("'--disable-web-security'"));
});

test('SEC-005: photo validation decodes fully, checks real dimensions and re-serializes canonically', () => {
    const okPng = uri('png', png(400, 400));
    assert.equal(sanitizePhotoUrl(okPng), okPng);
    assert.deepEqual(inspectRasterImage(png(10, 20)), { type: 'png', width: 10, height: 20, animated: false });
    assert.deepEqual(inspectRasterImage(jpeg(640, 480)), { type: 'jpeg', width: 640, height: 480 });
    assert.deepEqual(inspectRasterImage(webpVp8x(300, 200)), { type: 'webp', width: 300, height: 200, animated: false });

    assert.equal(sanitizePhotoUrl(uri('png', png(MAX_PHOTO_DIMENSION + 1, 10))), '', 'oversized width (pixel bomb) rejected');
    assert.equal(sanitizePhotoUrl(uri('png', png(0, 10))), '', 'zero dimension rejected');
    assert.equal(sanitizePhotoUrl(uri('jpeg', jpeg(50000, 50000))), '');
    assert.equal(sanitizePhotoUrl(uri('jpg', jpeg(200, 200))), uri('jpeg', jpeg(200, 200)), 'jpg normalized to jpeg');
    assert.equal(sanitizePhotoUrl(uri('webp', webpVp8x(300, 200))), uri('webp', webpVp8x(300, 200)));
    assert.equal(sanitizePhotoUrl(uri('png', jpeg(10, 10))), '', 'declared type must match real format');

    // Non-canonical base64 (bad length, smuggled trailing bits) is rejected.
    const b64 = png(10, 10).toString('base64');
    assert.equal(sanitizePhotoUrl(`data:image/png;base64,${b64.slice(0, -1)}`), '', 'bad length');
    const nonCanonical = b64.replace(/=+$/, '') + 'B=';
    assert.equal(sanitizePhotoUrl(`data:image/png;base64,${nonCanonical}`), '');
});

test('SEC-005: PDF function can run under a dedicated service account (optional, deploy-time)', () => {
    const script = "const m=require('./functions/index.js');process.stdout.write(JSON.stringify(m.generatePDF.__endpoint.serviceAccountEmail||null))";
    const run = (env) => execFileSync(process.execPath, ['-e', script], { cwd: ROOT, env: { ...process.env, ...env }, encoding: 'utf8' });
    assert.equal(run({ PDF_SERVICE_ACCOUNT: '' }), 'null');
    assert.equal(run({ PDF_SERVICE_ACCOUNT: 'pdf-renderer@cvsmartats.iam.gserviceaccount.com' }), '"pdf-renderer@cvsmartats.iam.gserviceaccount.com"');
    assert.equal(run({ PDF_SERVICE_ACCOUNT: 'not an email' }), 'null', 'malformed value ignored');
});

// Review item 6: animated images (unbounded frame count) are rejected.
function pngChunk(type, data = Buffer.alloc(0)) {
    const head = Buffer.alloc(8);
    head.writeUInt32BE(data.length, 0);
    head.write(type, 4, 'latin1');
    return Buffer.concat([head, data, Buffer.alloc(4)]);
}
function apng(width, height) {
    const actl = Buffer.alloc(8); actl.writeUInt32BE(100000, 0); // num_frames
    return Buffer.concat([png(width, height), pngChunk('acTL', actl), pngChunk('IDAT', Buffer.alloc(4)), pngChunk('IEND')]);
}
function riffChunk(type, data) {
    const head = Buffer.alloc(8);
    head.write(type, 0, 'latin1');
    head.writeUInt32LE(data.length, 4);
    return Buffer.concat([head, data, data.length & 1 ? Buffer.alloc(1) : Buffer.alloc(0)]);
}
function webpAnimated(width, height, { flag = true } = {}) {
    const vp8x = Buffer.alloc(10);
    if (flag) vp8x[0] = 0x02;
    vp8x.writeUIntLE(width - 1, 4, 3); vp8x.writeUIntLE(height - 1, 7, 3);
    const body = Buffer.concat([Buffer.from('WEBP'), riffChunk('VP8X', vp8x), riffChunk('ANIM', Buffer.alloc(6)), riffChunk('ANMF', Buffer.alloc(16))]);
    const head = Buffer.alloc(8); head.write('RIFF', 0); head.writeUInt32LE(body.length, 4);
    return Buffer.concat([head, body]);
}

test('SEC-005: animated PNG (acTL) and animated WebP (VP8X flag or ANIM/ANMF chunks) are rejected', () => {
    assert.equal(inspectRasterImage(apng(10, 10)).animated, true);
    assert.equal(sanitizePhotoUrl(uri('png', apng(10, 10))), '');
    const still = Buffer.concat([png(10, 10), pngChunk('IDAT', Buffer.alloc(4)), pngChunk('IEND')]);
    assert.notEqual(sanitizePhotoUrl(uri('png', still)), '', 'static multi-chunk PNG still accepted');

    assert.equal(inspectRasterImage(webpAnimated(50, 50)).animated, true);
    assert.equal(sanitizePhotoUrl(uri('webp', webpAnimated(50, 50))), '');
    assert.equal(sanitizePhotoUrl(uri('webp', webpAnimated(50, 50, { flag: false }))), '', 'ANMF chunk without the flag');

    // Malformed chunk table (length past the end) -> rejected.
    const broken = Buffer.concat([png(10, 10), Buffer.from([0x7F, 0xFF, 0xFF, 0xFF]), Buffer.from('IDAT'), Buffer.alloc(8)]);
    assert.equal(sanitizePhotoUrl(uri('png', broken)), '');
});
