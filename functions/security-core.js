// @ts-check
/**
 * Pure domain & security module for CV Builder ATS Cloud Functions.
 * Zero external runtime dependencies — shared directly between functions/index.js and tests.
 */
const crypto = require('node:crypto');

const CORRELATION_ID_REGEX = /^[a-zA-Z0-9_-]{8,64}$/;
const MAX_PHOTO_DATA_URI_LENGTH = Math.floor(2.5 * 1024 * 1024); // 2.5 MB
const MAX_PAYLOAD_BYTES = 512 * 1024; // 512 KB Denial-of-Wallet guard

const ALLOWED_CV_FONTS = new Set([
    "'Inter', sans-serif",
    "'Roboto', sans-serif",
    "'Lora', serif",
    'Georgia, serif'
]);

const ALLOWED_CV_SECTIONS = [
    'summary',
    'experience',
    'projects',
    'education',
    'certifications',
    'languages',
    'skills'
];

const ALLOWED_ORIGINS = new Set([
    'https://cvsmartats.web.app',
    'https://cvsmartats.firebaseapp.com',
    // Hosting project = "cvsmartats" (.firebaserc). The former cv-builder-ats-2026 origins were dropped;
    // re-add them only if that second Hosting site is really live.
    'http://localhost:5000',
    'http://127.0.0.1:5000'
]);

/**
 * Generates or propagates a sanitized correlation ID using CSPRNG.
 * @param {any} req
 * @param {string} [prefix]
 * @returns {string}
 */
function getCorrelationId(req, prefix = 'cvb') {
    const rawHeader = req && req.headers ? req.headers['x-correlation-id'] : '';
    const incoming = typeof rawHeader === 'string' ? rawHeader.trim() : '';
    if (CORRELATION_ID_REGEX.test(incoming)) {
        return incoming;
    }
    const cleanPrefix = String(prefix || 'cvb').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 8) || 'cvb';
    return `${cleanPrefix}_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
}

/**
 * Emits an RFC 7807 Problem Details JSON response with private no-store caching.
 * @param {any} res
 * @param {number} status
 * @param {string} title
 * @param {string} detail
 * @param {string} instance
 * @param {string} correlationId
 */
function sendProblem(res, status, title, detail, instance, correlationId) {
    if (typeof res.setHeader === 'function') {
        res.setHeader('Content-Type', 'application/problem+json');
        res.setHeader('Cache-Control', 'private, no-store, max-age=0');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Correlation-ID', correlationId);
    }
    return res.status(status).json({
        type: `https://cvsmartats.web.app/problems/http-${status}`,
        title,
        status,
        detail,
        instance,
        correlation_id: correlationId,
        error: detail
    });
}

/**
 * Checks whether an Origin header belongs to the strict whitelist.
 * Note: For POST endpoints, callers should use validateBrowserRequestOrigin(req).
 * @param {string | undefined | null} origin
 * @returns {boolean}
 */
function isAllowedOrigin(origin) {
    if (!origin) return true;
    return ALLOWED_ORIGINS.has(String(origin).trim());
}

/**
 * Enforces browser Origin & Fetch Metadata checks on mutating / expensive endpoints.
 * @param {any} req
 * @returns {{ allowed: boolean, reason: string, origin: string }}
 */
function validateBrowserRequestOrigin(req) {
    const headers = (req && req.headers) || {};
    const origin = typeof headers.origin === 'string' ? headers.origin.trim() : '';
    const secFetchSite = typeof headers['sec-fetch-site'] === 'string' ? headers['sec-fetch-site'].trim().toLowerCase() : '';

    if (origin) {
        if (!ALLOWED_ORIGINS.has(origin)) {
            return { allowed: false, reason: 'Origin not in allowlist', origin };
        }
        return { allowed: true, reason: 'origin_allowed', origin };
    }

    // Without an Origin header, only permit explicit same-origin browser metadata (or HEAD/GET preflight exempt callers)
    if (secFetchSite === 'same-origin') {
        return { allowed: true, reason: 'sec_fetch_same_origin', origin: '' };
    }

    return { allowed: false, reason: 'Missing Origin header on POST request', origin: '' };
}

/**
 * Extracts client IP conservatively to defeat X-Forwarded-For left-side header spoofing.
 * Behind Firebase Hosting / Cloud Run / GFE, the platform appends the true client IP near the right edge.
 * @param {any} req
 * @returns {string}
 */
function extractClientIp(req) {
    const headers = (req && req.headers) || {};

    // Nu se folosește Fastly-Client-IP — header injectabil de client
    // Se folosește doar X-Forwarded-For (ultimul IP, adăugat de Firebase Hosting)

    const rawXff = typeof headers['x-forwarded-for'] === 'string' ? headers['x-forwarded-for'] : '';
    if (rawXff) {
        const parts = rawXff
            .split(',')
            .map((part) => part.trim())
            .filter((part) => /^[0-9a-fA-F:.]{3,45}$/.test(part));
        if (parts.length > 0) {
            return parts[parts.length - 1];
        }
    }

    const directIp = (req && (req.ip || req.socket?.remoteAddress)) ? String(req.ip || req.socket.remoteAddress).trim() : '';
    return directIp || 'unknown';
}

/**
 * Hashes rate-limit bucket identifiers so raw client IPs never enter Redis keys or logs.
 * @param {string} rawKey
 * @returns {string}
 */
function hashRateLimitKey(rawKey) {
    const normalized = typeof rawKey === 'string' && rawKey.trim() && rawKey.trim().toLowerCase() !== 'unknown'
        ? rawKey.trim()
        : 'global_unknown_ip';
    return crypto.createHash('sha256').update(normalized).digest('hex').slice(0, 32);
}

/**
 * Escapes HTML special characters for safe XSS-free HTML rendering.
 * @param {unknown} str
 * @returns {string}
 */
function escapeHtml(str) {
    if (typeof str !== 'string') return '';
    return str
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

/**
 * Checks whether an IPv4 tuple falls into private, loopback, link-local, or CGNAT space.
 * @param {number} a
 * @param {number} b
 * @returns {boolean}
 */
function isPrivateIpv4Octets(a, b) {
    if (!Number.isInteger(a) || !Number.isInteger(b)) return true;
    return (
        a === 10 ||
        a === 127 ||
        a === 0 ||
        (a === 169 && b === 254) ||
        (a === 192 && b === 168) ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 100 && b >= 64 && b <= 127)
    );
}

/**
 * Detects private, loopback, cloud metadata, IPv4-mapped IPv6, and DNS rebinding hosts.
 * @param {string} urlStr
 * @returns {boolean}
 */
function isPrivateOrInternalUrl(urlStr) {
    try {
        const parsed = new URL(urlStr);
        const host = (parsed.hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
        if (!host) return true;
        if (
            host === 'localhost' ||
            host === '0.0.0.0' ||
            host === '::1' ||
            host === '::' ||
            host === '0:0:0:0:0:0:0:1' ||
            host.endsWith('.internal') ||
            host.endsWith('.local') ||
            host.endsWith('.nip.io') ||
            host.endsWith('.sslip.io') ||
            host.endsWith('.xip.io') ||
            host.endsWith('.localtest.me') ||
            host.endsWith('.lvh.me') ||
            host.includes('metadata.google')
        ) {
            return true;
        }
        if (/^(fe80:|fc00:|fd00:|::ffff:)/i.test(host)) {
            return true;
        }
        // Catch hex-encoded IPv4-mapped IPv6 produced by Node URL parser (e.g. ::ffff:a9fe:a9fe -> ::ffff:7f00:1)
        const v6MappedHex = host.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
        if (v6MappedHex) {
            const hi = parseInt(v6MappedHex[1], 16);
            const a = (hi >> 8) & 0xff;
            const b = hi & 0xff;
            if (isPrivateIpv4Octets(a, b)) return true;
        }
        const embeddedIpv4Match = host.match(/(?:^|\.)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\.|$)/);
        if (embeddedIpv4Match) {
            const [, a, b] = embeddedIpv4Match.map(Number);
            if (isPrivateIpv4Octets(a, b)) {
                return true;
            }
        }
        return false;
    } catch (_) {
        return true;
    }
}

/**
 * Verifies binary Magic Bytes for supported raster image formats (JPEG, PNG, WebP).
 * @param {Buffer} buffer
 * @param {string} type
 * @returns {boolean}
 */
function hasValidMagicBytes(buffer, type) {
    if (!Buffer.isBuffer(buffer) || buffer.length < 4) return false;
    const normalizedType = String(type).toLowerCase();
    if (normalizedType === 'jpeg' || normalizedType === 'jpg') {
        return buffer[0] === 0xFF && buffer[1] === 0xD8 && buffer[2] === 0xFF;
    }
    if (normalizedType === 'png') {
        return (
            buffer.length >= 8 &&
            buffer[0] === 0x89 &&
            buffer[1] === 0x50 &&
            buffer[2] === 0x4E &&
            buffer[3] === 0x47
        );
    }
    if (normalizedType === 'webp') {
        return (
            buffer.length >= 12 &&
            buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
            buffer.subarray(8, 12).toString('ascii') === 'WEBP'
        );
    }
    return false;
}

/**
 * SEC-005: Parses raster headers (PNG IHDR, JPEG SOFn, WebP VP8/VP8L/VP8X) to obtain real dimensions.
 * Returns null for anything it cannot fully parse (fail-closed).
 * @param {Buffer} buf
 * @returns {{ type: 'png' | 'jpeg' | 'webp', width: number, height: number } | null}
 */
function inspectRasterImage(buf) {
    if (!Buffer.isBuffer(buf) || buf.length < 24) return null;
    // PNG: 8-byte signature + IHDR as first chunk; APNG = an acTL chunk before the first IDAT.
    if (buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]))) {
        if (buf.subarray(12, 16).toString('ascii') !== 'IHDR') return null;
        const animated = hasRiffOrPngChunk(buf, 'png', new Set(['acTL', 'fcTL', 'fdAT']));
        if (animated === null) return null;
        return { type: 'png', width: buf.readUInt32BE(16), height: buf.readUInt32BE(20), animated };
    }
    // JPEG: walk segments until a Start-Of-Frame marker
    if (buf[0] === 0xFF && buf[1] === 0xD8) {
        const SOF = new Set([0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF]);
        let i = 2;
        while (i + 9 < buf.length) {
            if (buf[i] !== 0xFF) return null;
            const marker = buf[i + 1];
            if (marker === 0xFF) { i += 1; continue; }
            if (marker === 0xD8 || marker === 0x01 || (marker >= 0xD0 && marker <= 0xD7)) { i += 2; continue; }
            if (marker === 0xD9 || marker === 0xDA) return null; // EOI / SOS before SOF
            if (SOF.has(marker)) {
                return { type: 'jpeg', height: buf.readUInt16BE(i + 5), width: buf.readUInt16BE(i + 7) };
            }
            const segLen = buf.readUInt16BE(i + 2);
            if (segLen < 2) return null;
            i += 2 + segLen;
        }
        return null;
    }
    // WebP: RIFF container
    if (buf.length >= 30 && buf.subarray(0, 4).toString('ascii') === 'RIFF' && buf.subarray(8, 12).toString('ascii') === 'WEBP') {
        const chunk = buf.subarray(12, 16).toString('ascii');
        const animatedChunks = hasRiffOrPngChunk(buf, 'webp', new Set(['ANIM', 'ANMF']));
        if (animatedChunks === null) return null;
        if (chunk === 'VP8 ') {
            if (buf[23] !== 0x9D || buf[24] !== 0x01 || buf[25] !== 0x2A) return null;
            return { type: 'webp', width: buf.readUInt16LE(26) & 0x3FFF, height: buf.readUInt16LE(28) & 0x3FFF, animated: animatedChunks };
        }
        if (chunk === 'VP8L') {
            if (buf[20] !== 0x2F) return null;
            const b0 = buf[21], b1 = buf[22], b2 = buf[23], b3 = buf[24];
            return {
                type: 'webp',
                width: 1 + (((b1 & 0x3F) << 8) | b0),
                height: 1 + (((b3 & 0x0F) << 10) | (b2 << 2) | ((b1 & 0xC0) >> 6)),
                animated: animatedChunks
            };
        }
        if (chunk === 'VP8X') {
            const animationFlag = (buf[20] & 0x02) !== 0;
            return { type: 'webp', width: 1 + buf.readUIntLE(24, 3), height: 1 + buf.readUIntLE(27, 3), animated: animationFlag || animatedChunks };
        }
    }
    return null;
}

/**
 * Walks PNG chunks (length/type/data/crc) or RIFF/WebP chunks (fourcc/size/data, even-padded) and reports
 * whether any chunk type in `types` is present. Returns null on a malformed / truncated chunk table.
 * Iteration is bounded by the (already size-capped) buffer and a hard chunk limit.
 * @param {Buffer} buf @param {'png' | 'webp'} format @param {Set<string>} types
 * @returns {boolean | null}
 */
function hasRiffOrPngChunk(buf, format, types) {
    let i = format === 'png' ? 8 : 12;
    for (let n = 0; n < 4096 && i < buf.length; n += 1) {
        if (format === 'png') {
            if (i + 12 > buf.length) return null;
            const len = buf.readUInt32BE(i);
            const type = buf.subarray(i + 4, i + 8).toString('latin1');
            if (types.has(type)) return true;
            if (type === 'IEND') return false;
            if (len > buf.length - i - 12) return null;
            i += 12 + len;
        } else {
            if (i + 8 > buf.length) return null;
            const type = buf.subarray(i, i + 4).toString('latin1');
            const len = buf.readUInt32LE(i + 4);
            if (types.has(type)) return true;
            if (len > buf.length - i - 8) return null;
            i += 8 + len + (len & 1);
        }
    }
    return i >= buf.length ? false : null;
}

const MAX_PHOTO_DECODED_BYTES = Math.floor(1.5 * 1024 * 1024); // 1.5 MB decoded
const MAX_PHOTO_DIMENSION = 4096;
const MAX_PHOTO_PIXELS = 4096 * 4096;

/**
 * Validates photo strictly as a base64 raster data-URI.
 * SEC-005: the whole payload is decoded (canonical base64 only), magic bytes + real header dimensions are
 * verified against the declared type, and decoded size / pixel count are capped (decompression-bomb guard).
 * The returned value is re-serialized from the decoded bytes (canonical form), never the raw input.
 * Rejects all http/https/svg/script URLs to make Puppeteer SSRF impossible.
 * @param {unknown} url
 * @returns {string}
 */
function sanitizePhotoUrl(url) {
    if (typeof url !== 'string' || !url) return '';
    const trimmed = url.trim();
    if (trimmed.length > MAX_PHOTO_DATA_URI_LENGTH) return '';

    const dataMatch = trimmed.match(/^data:image\/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/]+={0,2})$/i);
    if (!dataMatch) return '';

    const declared = dataMatch[1].toLowerCase() === 'jpg' ? 'jpeg' : dataMatch[1].toLowerCase();
    const b64 = dataMatch[2];
    if (b64.length % 4 !== 0) return '';
    const buf = Buffer.from(b64, 'base64');
    if (buf.length === 0 || buf.length > MAX_PHOTO_DECODED_BYTES) return '';
    if (buf.toString('base64') !== b64) return ''; // non-canonical / smuggled base64
    if (!hasValidMagicBytes(buf, declared)) return '';

    const info = inspectRasterImage(buf);
    if (!info || info.type !== declared) return '';
    if (info.animated) return ''; // animated WebP / APNG: unbounded frame count -> rejected

    if (
        !Number.isInteger(info.width) || !Number.isInteger(info.height) ||
        info.width < 1 || info.height < 1 ||
        info.width > MAX_PHOTO_DIMENSION || info.height > MAX_PHOTO_DIMENSION ||
        info.width * info.height > MAX_PHOTO_PIXELS
    ) {
        return '';
    }
    return `data:image/${declared};base64,${buf.toString('base64')}`;
}

// ════════════════════════════════════════════════════════════════
// SEC-005: Headless Chromium launch flags & network allowlist
// ════════════════════════════════════════════════════════════════
const FORBIDDEN_CHROMIUM_FLAGS = new Set([
    '--disable-web-security',
    '--disable-site-isolation-trials',
    '--allow-running-insecure-content',
    '--enable-unsafe-swiftshader',
    '--use-angle',
    '--use-gl',
    '--remote-debugging-port',
    '--remote-debugging-address',
    '--user-data-dir'
]);
const FORBIDDEN_DISABLED_FEATURES = new Set(['isolateorigins', 'site-per-process']);
const FORBIDDEN_ENABLED_FEATURES = new Set(['sharedarraybuffer']);
const HARDENED_CHROMIUM_FLAGS = [
    '--no-sandbox', // required: Cloud Functions gen1 sandbox has no user namespaces; JS is disabled + network blocked
    '--disable-setuid-sandbox',
    '--disable-dev-shm-usage',
    '--disable-gpu',
    '--disable-webgl',
    '--no-first-run',
    '--no-zygote',
    '--disable-extensions',
    '--disable-background-networking',
    '--disable-component-update',
    '--disable-sync',
    '--disable-default-apps'
];

/**
 * Removes security-degrading flags (e.g. --disable-web-security, site isolation opt-outs) from
 * @sparticuz/chromium defaults and appends the hardened baseline. Order-preserving, de-duplicated.
 * @param {unknown} baseArgs
 * @returns {string[]}
 */
function buildChromiumArgs(baseArgs) {
    const out = [];
    const seen = new Set();
    const push = (arg) => {
        if (!seen.has(arg)) {
            seen.add(arg);
            out.push(arg);
        }
    };
    const source = Array.isArray(baseArgs) ? baseArgs : [];
    for (const raw of [...source, ...HARDENED_CHROMIUM_FLAGS]) {
        if (typeof raw !== 'string' || !raw.startsWith('--')) continue;
        const eq = raw.indexOf('=');
        const name = (eq === -1 ? raw : raw.slice(0, eq)).toLowerCase();
        if (FORBIDDEN_CHROMIUM_FLAGS.has(name)) continue;
        if (name === '--disable-features' || name === '--enable-features') {
            const forbidden = name === '--disable-features' ? FORBIDDEN_DISABLED_FEATURES : FORBIDDEN_ENABLED_FEATURES;
            const kept = raw.slice(eq + 1).split(',').map((f) => f.trim()).filter((f) => f && !forbidden.has(f.toLowerCase()));
            if (kept.length) push(`${raw.slice(0, eq)}=${kept.join(',')}`);
            continue;
        }
        push(raw);
    }
    return out;
}

/**
 * Network allowlist for the PDF renderer: only the initial about:blank document and raster data: images.
 * Everything else (http(s), file:, ws:, data:text/html, data:image/svg+xml, blob:) is aborted.
 * @param {unknown} url
 * @returns {boolean}
 */
function isAllowedRenderRequest(url) {
    if (typeof url !== 'string') return false;
    const lower = url.toLowerCase();
    if (lower === 'about:blank') return true;
    return /^data:image\/(png|jpeg|jpg|webp);base64,/.test(lower);
}

/**
 * Normalizes and strictly validates external HTTP(S) profile/project hyperlinks.
 * Blocks control characters, protocol-relative URLs, credentials, and dangerous schemes.
 * @param {unknown} rawUrl
 * @returns {string}
 */
function safeHttpUrl(rawUrl) {
    if (typeof rawUrl !== 'string') return '';
    // Strip ASCII control characters to prevent scheme smuggling (e.g. java\tscript:)
    const cleaned = rawUrl.replace(/[\u0000-\u001f\u007f]+/g, '').trim().slice(0, 512);
    if (!cleaned || cleaned.startsWith('//')) return '';

    const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(cleaned);
    const candidate = hasScheme ? cleaned : `https://${cleaned}`;
    try {
        const parsed = new URL(candidate);
        if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '';
        if (parsed.username || parsed.password) return '';
        return parsed.href;
    } catch (_) {
        return '';
    }
}

/**
 * Sanitizes string values with strict length caps.
 * @param {unknown} val
 * @param {number} maxLen
 * @returns {string}
 */
function capString(val, maxLen) {
    if (typeof val !== 'string') return '';
    return val.replace(/\u0000/g, '').slice(0, maxLen);
}

/**
 * Validates and normalizes incoming CV payload to bound memory/DOM complexity and enforce styling allowlists.
 * @param {unknown} rawCvData
 * @returns {Record<string, any> | null}
 */
function validateAndSanitizeCvData(rawCvData) {
    if (!rawCvData || typeof rawCvData !== 'object' || Array.isArray(rawCvData)) {
        return null;
    }
    const src = /** @type {Record<string, any>} */ (rawCvData);

    const clampNum = (val, min, max, fallback) => {
        const num = Number(val);
        return Number.isFinite(num) && num >= min && num <= max ? num : fallback;
    };

    const sanitizeList = (arr, maxItems, mapper) => {
        if (!Array.isArray(arr)) return [];
        return arr
            .slice(0, maxItems)
            .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
            .map(mapper);
    };

    const rawColor = typeof src.color === 'string' ? src.color.trim() : '';
    const safeColor = /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/.test(rawColor) ? rawColor : '#3b82f6';
    const rawFont = typeof src.font === 'string' ? src.font.trim() : '';
    const safeFont = ALLOWED_CV_FONTS.has(rawFont) ? rawFont : "'Inter', sans-serif";

    const rawOrder = Array.isArray(src.order)
        ? src.order.filter((key) => typeof key === 'string' && ALLOWED_CV_SECTIONS.includes(key))
        : [];
    const safeOrder = [...new Set([...rawOrder, ...ALLOWED_CV_SECTIONS])];
    const safeHidden = Array.isArray(src.hidden)
        ? [...new Set(src.hidden.filter((key) => typeof key === 'string' && ALLOWED_CV_SECTIONS.includes(key)))]
        : [];

    return {
        name: capString(src.name, 120),
        title: capString(src.title, 140),
        email: capString(src.email, 160),
        phone: capString(src.phone, 40),
        location: capString(src.location, 120),
        linkedin: safeHttpUrl(src.linkedin),
        github: safeHttpUrl(src.github),
        portfolio: safeHttpUrl(src.portfolio),
        summary: capString(src.summary, 5000),
        photo: sanitizePhotoUrl(src.photo),
        color: safeColor,
        font: safeFont,
        padding: clampNum(src.padding, 5, 40, 20),
        size: clampNum(src.size, 11, 18, 14),
        lh: clampNum(src.lh, 1.2, 2.2, 1.6),
        gap: clampNum(src.gap, 10, 40, 24),
        order: safeOrder,
        hidden: safeHidden,
        links: sanitizeList(src.links, 20, (l) => ({
            label: capString(l.label, 60),
            url: safeHttpUrl(l.url)
        })).filter((l) => l.label && l.url),
        experiences: sanitizeList(src.experiences, 35, (e) => ({
            company: capString(e.company, 140),
            role: capString(e.role, 140),
            period: capString(e.period, 80),
            desc: capString(e.desc, 2500)
        })),
        projects: sanitizeList(src.projects, 35, (p) => ({
            name: capString(p.name, 140),
            tech: capString(p.tech, 200),
            url: safeHttpUrl(p.url),
            period: capString(p.period, 80),
            desc: capString(p.desc, 2500)
        })),
        educations: sanitizeList(src.educations, 25, (e) => ({
            institution: capString(e.institution, 160),
            degree: capString(e.degree, 160),
            period: capString(e.period, 80)
        })),
        certifications: sanitizeList(src.certifications, 25, (c) => ({
            name: capString(c.name, 160),
            issuer: capString(c.issuer, 140),
            period: capString(c.period, 80)
        })),
        languages: sanitizeList(src.languages, 20, (l) => ({
            name: capString(l.name, 80),
            level: capString(l.level, 60)
        })),
        skills: Array.isArray(src.skills)
            ? src.skills.slice(0, 60).map((sk) => capString(sk, 60)).filter(Boolean)
            : []
    };
}

/**
 * Redacts Stripe customer IDs and emails before storing in SOC 2 audit logs.
 * @param {unknown} value
 * @returns {string | null}
 */
function maskIdentifier(value) {
    if (typeof value !== 'string' || !value.trim()) return null;
    const trimmed = value.trim();
    if (trimmed.length <= 8) return '***';
    return `${trimmed.slice(0, 5)}***${trimmed.slice(-4)}`;
}

/**
 * Validates Stripe checkout.session.completed payment integrity (status, mode, currency, minimum amount).
 * @param {any} sessionObj
 * @param {{ expectedCurrency?: string, subscriptionMinCents?: number, onetimeMinCents?: number }} [config]
 * @returns {{ ok: boolean, reason?: string, isSubscription?: boolean, amountTotal?: number, currency?: string, firebaseUid?: string | null, customerEmail?: string | null, stripeCustomerId?: string | null, subscriptionId?: string | null }}
 */
function evaluateStripeCheckoutSession(sessionObj, config = {}) {
    if (!sessionObj || typeof sessionObj !== 'object') {
        return { ok: false, reason: 'missing_session' };
    }
    if (sessionObj.payment_status !== 'paid') {
        return { ok: false, reason: `unpaid_status:${String(sessionObj.payment_status || 'unknown')}` };
    }

    const mode = sessionObj.mode;
    if (mode !== 'subscription' && mode !== 'payment') {
        return { ok: false, reason: `unsupported_mode:${String(mode || 'unknown')}` };
    }

    const expectedCurrency = String(config.expectedCurrency || 'eur').toLowerCase();
    const actualCurrency = typeof sessionObj.currency === 'string' ? sessionObj.currency.toLowerCase() : '';
    if (actualCurrency !== expectedCurrency) {
        return { ok: false, reason: `currency_mismatch:${actualCurrency || 'missing'}` };
    }

    const isSubscription = mode === 'subscription';
    const minCents = isSubscription
        ? (Number.isInteger(config.subscriptionMinCents) ? Number(config.subscriptionMinCents) : 500)
        : (Number.isInteger(config.onetimeMinCents) ? Number(config.onetimeMinCents) : 300);

    // SEC-004: the amount actually charged (amount_total) must reach the minimum; amount_subtotal is
    // ignored so promotion codes / coupons can no longer pass a discounted session as full price.
    // Exact price/amount verification against the server-side binding happens in verifyCheckoutAgainstBinding().
    const amountTotal = Number(sessionObj.amount_total);
    if (!Number.isInteger(amountTotal) || amountTotal <= 0 || amountTotal < minCents) {
        return { ok: false, reason: `amount_below_minimum:${amountTotal}<${minCents}` };
    }

    const firebaseUid = typeof sessionObj.client_reference_id === 'string' && sessionObj.client_reference_id.trim()
        ? sessionObj.client_reference_id.trim()
        : null;
    const customerEmail = sessionObj.customer_details && typeof sessionObj.customer_details.email === 'string'
        ? sessionObj.customer_details.email.trim().toLowerCase()
        : null;
    const stripeCustomerId = typeof sessionObj.customer === 'string' && sessionObj.customer.trim()
        ? sessionObj.customer.trim()
        : null;
    const subscriptionId = typeof sessionObj.subscription === 'string' && sessionObj.subscription.trim()
        ? sessionObj.subscription.trim()
        : null;

    return {
        ok: true,
        isSubscription,
        amountTotal,
        currency: actualCurrency,
        firebaseUid,
        customerEmail,
        stripeCustomerId,
        subscriptionId
    };
}

const STRIPE_PRICE_ID_REGEX = /^price_[A-Za-z0-9]{6,64}$/;

/**
 * SEC-004: Loads the Stripe catalog (allowed price IDs + exact amounts) from configuration. Fail-closed:
 * throws when any value is missing or malformed, so no checkout can be created or fulfilled without it.
 * Env names: STRIPE_PRICE_ID_MONTHLY, STRIPE_PRICE_AMOUNT_MONTHLY_CENTS, STRIPE_PRICE_ID_ONETIME,
 * STRIPE_PRICE_AMOUNT_ONETIME_CENTS, STRIPE_CURRENCY (default "eur").
 * @param {Record<string, string | undefined>} env
 * @returns {{ currency: string, plans: Record<'monthly' | 'onetime', { priceId: string, amount: number, mode: 'subscription' | 'payment' }> }}
 */
function getStripeCatalog(env) {
    const read = (name) => (typeof env[name] === 'string' ? String(env[name]).trim() : '');
    const currency = (read('STRIPE_CURRENCY') || 'eur').toLowerCase();
    if (!/^[a-z]{3}$/.test(currency)) throw new Error('STRIPE_CURRENCY invalid');
    /** @param {string} idName @param {string} amountName @param {'subscription' | 'payment'} mode */
    const plan = (idName, amountName, mode) => {
        const priceId = read(idName);
        const amount = Number(read(amountName));
        if (!STRIPE_PRICE_ID_REGEX.test(priceId)) throw new Error(`${idName} missing or invalid`);
        if (!Number.isInteger(amount) || amount <= 0) throw new Error(`${amountName} missing or invalid`);
        return { priceId, amount, mode };
    };
    return {
        currency,
        plans: {
            monthly: plan('STRIPE_PRICE_ID_MONTHLY', 'STRIPE_PRICE_AMOUNT_MONTHLY_CENTS', 'subscription'),
            onetime: plan('STRIPE_PRICE_ID_ONETIME', 'STRIPE_PRICE_AMOUNT_ONETIME_CENTS', 'payment')
        }
    };
}

/**
 * SEC-004: Verifies a paid Checkout Session against the server-side binding written at session creation
 * (checkout_sessions/{sessionId}) and the configured catalog. Metadata is never trusted.
 * @param {any} session Stripe Checkout Session from the verified webhook event
 * @param {any[]} lineItems result of stripe.checkout.sessions.listLineItems(session.id).data
 * @param {any} binding Firestore checkout_sessions doc data (or null)
 * @param {ReturnType<typeof getStripeCatalog>} catalog
 * @returns {{ ok: true, plan: 'monthly' | 'onetime', isSubscription: boolean, uid: string } | { ok: false, reason: string }}
 */
function verifyCheckoutAgainstBinding(session, lineItems, binding, catalog) {
    if (!session || typeof session !== 'object') return { ok: false, reason: 'missing_session' };
    if (!binding || typeof binding !== 'object') return { ok: false, reason: 'unbound_session' };
    if (binding.status === 'fulfilled') return { ok: false, reason: 'already_fulfilled' };
    const uid = typeof binding.uid === 'string' ? binding.uid : '';
    if (!uid || session.client_reference_id !== uid) return { ok: false, reason: 'uid_mismatch' };
    const planKey = binding.plan === 'monthly' || binding.plan === 'onetime' ? binding.plan : null;
    if (!planKey) return { ok: false, reason: 'unknown_plan' };
    const plan = catalog && catalog.plans ? catalog.plans[planKey] : null;
    if (!plan) return { ok: false, reason: 'catalog_missing' };
    if (binding.priceId !== plan.priceId) return { ok: false, reason: 'binding_price_mismatch' };
    if (session.mode !== plan.mode) return { ok: false, reason: 'mode_mismatch' };
    if (session.payment_status !== 'paid') return { ok: false, reason: 'unpaid' };
    const currency = typeof session.currency === 'string' ? session.currency.toLowerCase() : '';
    if (currency !== catalog.currency) return { ok: false, reason: 'currency_mismatch' };
    if (session.amount_total !== plan.amount) return { ok: false, reason: 'amount_mismatch' };
    if (!Array.isArray(lineItems) || lineItems.length !== 1) return { ok: false, reason: 'line_items_count' };
    const item = lineItems[0] || {};
    const priceId = item.price && typeof item.price === 'object' ? item.price.id : item.price;
    if (priceId !== plan.priceId) return { ok: false, reason: 'price_not_allowed' };
    if (item.quantity !== 1) return { ok: false, reason: 'quantity_mismatch' };
    if (item.amount_total !== undefined && item.amount_total !== plan.amount) return { ok: false, reason: 'line_amount_mismatch' };
    const isSubscription = plan.mode === 'subscription';
    if (isSubscription) {
        if (typeof session.subscription !== 'string' || !session.subscription.startsWith('sub_')) return { ok: false, reason: 'missing_subscription' };
        if (typeof session.customer !== 'string' || !session.customer.startsWith('cus_')) return { ok: false, reason: 'missing_customer' };
    }
    return { ok: true, plan: planKey, isSubscription, uid };
}

/**
 * Extracts the subscription id from an invoice across Stripe API versions
 * (legacy `invoice.subscription` and 2025+ `invoice.parent.subscription_details.subscription`).
 * @param {any} invoice
 * @returns {string | null}
 */
function extractInvoiceSubscriptionId(invoice) {
    if (!invoice || typeof invoice !== 'object') return null;
    const pick = (v) => (typeof v === 'string' && v.startsWith('sub_') ? v : (v && typeof v === 'object' && typeof v.id === 'string' && v.id.startsWith('sub_') ? v.id : null));
    return pick(invoice.subscription) ||
        pick(invoice.parent && invoice.parent.subscription_details ? invoice.parent.subscription_details.subscription : null) ||
        null;
}

/**
 * SEC-001: App Check enforcement toggle. Default ON; only an explicit APP_CHECK_ENFORCE=false disables it,
 * and when unset it is OFF only inside the local Functions emulator.
 * @param {Record<string, string | undefined>} env
 * @returns {boolean}
 */
function isAppCheckEnforced(env) {
    const raw = typeof env.APP_CHECK_ENFORCE === 'string' ? env.APP_CHECK_ENFORCE.trim().toLowerCase() : '';
    if (raw === 'false' || raw === '0' || raw === 'off') return false;
    if (raw === 'true' || raw === '1' || raw === 'on') return true;
    return env.FUNCTIONS_EMULATOR !== 'true';
}

/**
 * SEC-006: Re-authentication recency check based on the ID token `auth_time` claim.
 * @param {any} decodedToken
 * @param {number} maxAgeSeconds
 * @param {number} [nowSeconds]
 * @returns {boolean}
 */
function isRecentAuth(decodedToken, maxAgeSeconds, nowSeconds = Math.floor(Date.now() / 1000)) {
    const authTime = decodedToken ? Number(decodedToken.auth_time) : NaN;
    if (!Number.isFinite(authTime) || authTime <= 0) return false;
    if (authTime > nowSeconds + 60) return false; // clock skew guard
    return nowSeconds - authTime <= maxAgeSeconds;
}

/**
 * Resolves the public base URL used for Stripe success/cancel redirects. Must be an allow-listed https origin.
 * @param {Record<string, string | undefined>} env
 * @returns {string}
 */
function resolveAppBaseUrl(env) {
    const raw = (typeof env.APP_BASE_URL === 'string' ? env.APP_BASE_URL.trim() : '') || 'https://cvsmartats.web.app';
    const candidate = raw.replace(/\/+$/, '');
    if (!candidate.startsWith('https://') || !ALLOWED_ORIGINS.has(candidate)) {
        throw new Error('APP_BASE_URL must be an allow-listed https origin');
    }
    return candidate;
}

/**
 * Readiness/health check handler compliant with Modulul 7.
 * @param {any} req
 * @param {any} res
 */
function handleHealthz(req, res) {
    const correlationId = getCorrelationId(req, 'hlth');
    if (typeof res.setHeader === 'function') {
        res.setHeader('Cache-Control', 'private, no-store, max-age=0');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Correlation-ID', correlationId);
    }
    if (req.method && req.method !== 'GET' && req.method !== 'HEAD') {
        return sendProblem(res, 405, 'Method Not Allowed', 'Only GET and HEAD are allowed on /healthz.', '/healthz', correlationId);
    }
    return res.status(200).json({
        status: 'ok',
        service: 'cv-builder-ats',
        timestamp: new Date().toISOString(),
        correlation_id: correlationId
    });
}

module.exports = {
    CORRELATION_ID_REGEX,
    MAX_PHOTO_DATA_URI_LENGTH,
    MAX_PAYLOAD_BYTES,
    ALLOWED_ORIGINS,
    ALLOWED_CV_FONTS,
    ALLOWED_CV_SECTIONS,
    getCorrelationId,
    sendProblem,
    isAllowedOrigin,
    validateBrowserRequestOrigin,
    extractClientIp,
    hashRateLimitKey,
    escapeHtml,
    isPrivateOrInternalUrl,
    hasValidMagicBytes,
    inspectRasterImage,
    sanitizePhotoUrl,
    MAX_PHOTO_DECODED_BYTES,
    MAX_PHOTO_DIMENSION,
    buildChromiumArgs,
    isAllowedRenderRequest,
    safeHttpUrl,
    validateAndSanitizeCvData,
    maskIdentifier,
    evaluateStripeCheckoutSession,
    getStripeCatalog,
    verifyCheckoutAgainstBinding,
    extractInvoiceSubscriptionId,
    isAppCheckEnforced,
    isRecentAuth,
    resolveAppBaseUrl,
    handleHealthz
};
