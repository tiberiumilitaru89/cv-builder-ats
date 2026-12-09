// @ts-check
/**
 * Minimal in-memory Firestore fake (Admin SDK surface used by functions/handlers.js).
 * Supports: collection/doc refs, auto-ids, get/set(merge)/update/create/delete, where('==')+limit queries,
 * runTransaction (reads-before-writes enforced, buffered writes, create-if-absent), batch, recursiveDelete.
 * No network, no emulator.
 */
const crypto = require('node:crypto');

const SERVER_TS = Object.freeze({ __fake: 'serverTimestamp' });
const FakeFieldValue = { serverTimestamp: () => SERVER_TS };

function clone(v) {
    if (v instanceof Date) return new Date(v.getTime());
    if (Array.isArray(v)) return v.map(clone);
    if (v && typeof v === 'object') {
        if (v === SERVER_TS) return new Date();
        const out = {};
        for (const [k, val] of Object.entries(v)) out[k] = clone(val);
        return out;
    }
    return v;
}

class FakeDocSnapshot {
    constructor(ref, data) {
        this.ref = ref;
        this.id = ref.id;
        this.exists = data !== undefined;
        this._data = data;
    }
    data() {
        return this._data === undefined ? undefined : clone(this._data);
    }
}

class FakeQuerySnapshot {
    constructor(docs) {
        this.docs = docs;
        this.size = docs.length;
        this.empty = docs.length === 0;
    }
    forEach(fn) {
        this.docs.forEach(fn);
    }
}

class FakeDocRef {
    constructor(db, path) {
        this._db = db;
        this.path = path;
        this.id = path.split('/').pop();
    }
    collection(name) {
        return new FakeCollection(this._db, `${this.path}/${name}`);
    }
    async get() {
        this._db._maybeFail('get');
        return new FakeDocSnapshot(this, this._db._store.get(this.path));
    }
    async set(data, opts) {
        this._db._maybeFail('write');
        this._db._applyWrite({ op: 'set', ref: this, data, opts });
    }
    async update(data) {
        this._db._maybeFail('write');
        this._db._applyWrite({ op: 'update', ref: this, data });
    }
    async create(data) {
        this._db._maybeFail('write');
        this._db._applyWrite({ op: 'create', ref: this, data });
    }
    async delete() {
        this._db._maybeFail('write');
        this._db._applyWrite({ op: 'delete', ref: this });
    }
}

class FakeQuery {
    constructor(db, collPath, filters = [], max = Infinity) {
        this._db = db;
        this._collPath = collPath;
        this._filters = filters;
        this._limit = max;
    }
    where(field, op, value) {
        if (op !== '==') throw new Error(`FakeFirestore supports only == (got ${op})`);
        return new FakeQuery(this._db, this._collPath, [...this._filters, { field, value }], this._limit);
    }
    limit(n) {
        return new FakeQuery(this._db, this._collPath, this._filters, n);
    }
    async get() {
        this._db._maybeFail('get');
        const prefix = `${this._collPath}/`;
        const docs = [];
        for (const [path, data] of this._db._store.entries()) {
            if (!path.startsWith(prefix) || path.slice(prefix.length).includes('/')) continue;
            if (this._filters.every((f) => data[f.field] === f.value)) {
                docs.push(new FakeDocSnapshot(new FakeDocRef(this._db, path), data));
            }
            if (docs.length >= this._limit) break;
        }
        return new FakeQuerySnapshot(docs);
    }
}

class FakeCollection extends FakeQuery {
    constructor(db, path) {
        super(db, path);
        this.path = path;
    }
    doc(id) {
        return new FakeDocRef(this._db, `${this.path}/${id || crypto.randomUUID().replace(/-/g, '').slice(0, 20)}`);
    }
}

class FakeTransaction {
    constructor(db) {
        this._db = db;
        this._writes = [];
    }
    async get(refOrQuery) {
        if (this._writes.length) throw new Error('Firestore transactions require all reads to be executed before all writes.');
        return refOrQuery.get();
    }
    set(ref, data, opts) { this._writes.push({ op: 'set', ref, data, opts }); return this; }
    update(ref, data) { this._writes.push({ op: 'update', ref, data }); return this; }
    create(ref, data) { this._writes.push({ op: 'create', ref, data }); return this; }
    delete(ref) { this._writes.push({ op: 'delete', ref }); return this; }
}

class FakeFirestore {
    constructor() {
        /** @type {Map<string, any>} */
        this._store = new Map();
        /** @type {null | 'get' | 'write' | 'transaction'} */
        this.failOn = null;
        this.transactionCount = 0;
    }
    _maybeFail(kind) {
        if (this.failOn === kind) throw new Error(`FakeFirestore forced failure on ${kind}`);
    }
    collection(name) {
        return new FakeCollection(this, name);
    }
    doc(path) {
        return new FakeDocRef(this, path);
    }
    _applyWrite(w) {
        const path = w.ref.path;
        const existing = this._store.get(path);
        if (w.op === 'delete') {
            this._store.delete(path);
        } else if (w.op === 'create') {
            if (existing !== undefined) throw new Error(`ALREADY_EXISTS: ${path}`);
            this._store.set(path, clone(w.data));
        } else if (w.op === 'update') {
            if (existing === undefined) throw new Error(`NOT_FOUND: ${path}`);
            this._store.set(path, { ...existing, ...clone(w.data) });
        } else if (w.opts && w.opts.merge) {
            this._store.set(path, { ...(existing || {}), ...clone(w.data) });
        } else {
            this._store.set(path, clone(w.data));
        }
    }
    async runTransaction(fn) {
        this._maybeFail('transaction');
        this.transactionCount += 1;
        const tx = new FakeTransaction(this);
        const result = await fn(tx);
        // Validate creates first so a failing create aborts the whole commit (atomicity).
        for (const w of tx._writes) {
            if (w.op === 'create' && this._store.has(w.ref.path)) throw new Error(`ALREADY_EXISTS: ${w.ref.path}`);
        }
        for (const w of tx._writes) this._applyWrite(w);
        return result;
    }
    batch() {
        const writes = [];
        const db = this;
        return {
            delete(ref) { writes.push({ op: 'delete', ref }); return this; },
            set(ref, data, opts) { writes.push({ op: 'set', ref, data, opts }); return this; },
            async commit() { writes.forEach((w) => db._applyWrite(w)); }
        };
    }
    async recursiveDelete(ref) {
        for (const path of [...this._store.keys()]) {
            if (path === ref.path || path.startsWith(`${ref.path}/`)) this._store.delete(path);
        }
    }
    // ── test helpers ──
    seed(path, data) {
        this._store.set(path, clone(data));
    }
    read(path) {
        const v = this._store.get(path);
        return v === undefined ? undefined : clone(v);
    }
    list(collection) {
        const prefix = `${collection}/`;
        return [...this._store.entries()]
            .filter(([p]) => p.startsWith(prefix) && !p.slice(prefix.length).includes('/'))
            .map(([p, d]) => ({ id: p.slice(prefix.length), ...clone(d) }));
    }
}

module.exports = { FakeFirestore, FakeFieldValue, SERVER_TS };
