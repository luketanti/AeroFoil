// Run via test_library_uploads.py against an isolated Flask server.
const assert = require('node:assert/strict');
const root = process.argv[2];
global.window = global;
global.AeroFoil = {};
global.document = {
    currentScript: {dataset: {root}},
    getElementById: () => ({dataset: {token: 'token', addon: 'fixture'}})
};
const saved = new Map();
global.sessionStorage = {
    getItem: key => saved.get(key),
    setItem: (key, value) => saved.set(key, value),
    removeItem: key => saved.delete(key)
};
let rejected = false, lost = false, running = 0, peak = 0;
const MiB = 1024 * 1024;

// Adapt XMLHttpRequest to Node's HTTP client. Simulate a proxy and an interrupted acknowledgement.
global.XMLHttpRequest = class {
    upload = {};
    headers = {};
    open(method, url) { this.url = url; }
    setRequestHeader(key, value) { this.headers[key] = value; }
    abort() { this.stopped = true; this.onabort(); }
    async send(blob) {
        running++;
        peak = Math.max(peak, running);
        try {
            if (blob.size > MiB) {
                rejected = true;
                this.status = 413;
                return this.onload();
            }
            const result = await fetch(this.url, {method: 'PUT', body: blob, headers: this.headers});
            this.status = result.status;
            this.response = await result.json();
            if (this.stopped) return;
            if (!lost && result.ok) {
                lost = true;
                return this.onerror();
            }
            this.onload();
        } finally {
            running--;
            this.onloadend();
        }
    }
};

async function run() {
    require('../app/static/library-upload.js');
    const data = Buffer.alloc(5 * MiB + 35);
    for (let i = 0; i < data.length; i++) data[i] = i % 251;
    const file = () => new File([data], 'Example.nsp', {lastModified: 1});
    const options = {libraryId: 1, concurrency: 3};
    await assert.rejects(AeroFoil.library.upload(new File([data], 'Example.txt'), options),
        {status: 400, startRejected: true});
    const pause = new AbortController();
    await assert.rejects(AeroFoil.library.upload(file(), {
        ...options, concurrency: 1, signal: pause.signal,
        onProgress: p => { if (p.loaded) pause.abort(); }
    }), {name: 'AbortError'});
    assert.ok(lost && rejected && saved.size === 1);
    data[0] = 123;
    await assert.rejects(AeroFoil.library.upload(file(), options), /contents changed/);
    data[0] = 0;
    const stages = new Set();
    const moves = [];
    const result = await AeroFoil.library.upload(file(), {...options, onProgress: p => {
        stages.add(p.stage);
        if (p.move) moves.push(p.move);
    }});
    assert.ok(moves.some(m => m.loaded === MiB && m.total === data.length && m.bytesPerSecond > 0));
    assert.equal(result.state, 'done');
    assert.ok(peak >= 2 && stages.has('verifying') && stages.has('processing') && stages.has('done'));
    assert.equal(saved.size, 0);
    const cancel = new AbortController();
    await assert.rejects(AeroFoil.library.upload(file(), {
        ...options, signal: cancel.signal, onProgress: () => cancel.abort()
    }), {name: 'AbortError'});
    await AeroFoil.library.cancel(file(), 1);
    assert.equal(saved.size, 0);
    const native = new File([require('node:fs').readFileSync(process.argv[3])], 'Browser.zip');
    const group = AeroFoil.library.groupFiles;
    const part = name => new File(['x'], name);
    assert.throws(() => group([part('A.z01')]), /all volumes/);
    assert.throws(() => group([part('A.part1.rar'), part('A.part3.rar')]), /all volumes/);
    assert.throws(() => group([part('A.rar'), part('A.RAR')]), /Duplicate/);
    assert.equal(group([part('A.r00'), native, part('A.rar')])[0][0].name, 'A.rar');
    const numbered = [new File([native.slice(30)], 'B.zip.002'), new File([native.slice(0, 30)], 'B.zip.001')];
    assert.equal((await AeroFoil.library.upload(numbered, options)).state, 'done');
    const fs = require('node:fs');
    const dir = require('node:path').dirname(process.argv[3]);
    if (fs.existsSync(dir + '/archive.z01')) {
        const parts = ['archive.zip', 'archive.part02.rar', 'archive.z01', 'archive.part01.rar']
            .map(name => new File([fs.readFileSync(dir + '/' + name)], name));
        assert.equal(group(parts).length, 2);
        for (const set of group(parts)) {
            assert.equal((await AeroFoil.library.upload(set, options)).state, 'done');
        }
    }
    const archiveStages = [];
    const imported = await AeroFoil.library.upload(native, {...options, onProgress: p => archiveStages.push(p.stage)});
    assert.equal(imported.state, 'done');
    assert.ok(archiveStages.includes('extracting'));
    assert.equal(saved.size, 0);
    for (const ext of ['zip', 'rar']) {
        const archive = new File([data], 'Example.' + ext);
        let receipt;
        const staged = await AeroFoil.library.uploadArchive(archive, {
            ...options, onStaged: async result => { receipt = result.transferId; }
        });
        assert.ok(receipt && receipt === staged.transferId);
        assert.equal(staged.state, 'staged');
        assert.equal(saved.size, 0);
    }
}
run().catch(error => { console.error(error); process.exitCode = 1; });
