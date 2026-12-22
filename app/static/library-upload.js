// Shared by the Upload page and trusted admin add-on pages.
(() => {
    const root = document.currentScript.dataset.root;
    const token = document.getElementById('addonControls').dataset.token;
    const headers = {'X-Addon-UI-Token': token};
    const MiB = 1024 * 1024;
    const min = MiB / 4;
    const max = 64 * MiB;
    const active = new Set();
    const remembered = new Map();
    const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
    const archiveOwner = file => /\.(zip|rar)$/i.test(file.name)
        ? document.getElementById('addonPage')?.dataset.addon : undefined;
    const keyFor = (file, id, owner) => JSON.stringify(['aerofoil-transfer', root, Number(id),
        file.name, file.size, file.lastModified, ...[owner].filter(Boolean)]);

    function remember(key, id, file) {
        if (id) remembered.set(key, {id, file});
        else remembered.delete(key);
        try {
            if (id) sessionStorage.setItem(key, id);
            else sessionStorage.removeItem(key);
        } catch { /* In-memory resume still works. */ }
    }

    function lookup(key) {
        if (remembered.has(key)) return remembered.get(key);
        try { return {id: sessionStorage.getItem(key)}; }
        catch { return {}; }
    }

    function failure(status, message) {
        return Object.assign(new Error(message || 'Transfer failed (HTTP ' + status + ').'), {status});
    }

    async function retry(operation, signal) {
        for (let attempt = 0; ; attempt++) {
            signal?.throwIfAborted();
            try {
                return await operation();
            } catch (error) {
                if (error.name === 'AbortError' || attempt >= 5 ||
                    ![0, 408, 423, 429, 500, 502, 503, 504].includes(error.status)) throw error;
                await delay(250 * 2 ** attempt);
            }
        }
    }

    async function control(path, method = 'GET', body) {
        const response = await fetch(root + path, {
            method, mode: 'same-origin', cache: 'no-store',
            headers: {...headers, 'Content-Type': 'application/json'},
            body: body && JSON.stringify(body)
        }).catch(() => { throw failure(0, 'Connection lost.'); });
        const data = await response.json().catch(() => null);
        if (!response.ok || !data) throw failure(response.status, data?.error || 'Transfer unavailable. Check your login and proxy.');
        return data;
    }

    function send(id, start, blob, progress, signal) {
        return new Promise((resolve, reject) => {
            signal.throwIfAborted();
            const xhr = new XMLHttpRequest();
            xhr.open('PUT', root + '/' + id + '/' + start);
            xhr.setRequestHeader('X-Addon-UI-Token', token);
            xhr.setRequestHeader('Content-Type', 'application/octet-stream');
            xhr.responseType = 'json';
            xhr.upload.onprogress = event => progress(event.loaded);
            xhr.onload = () => {
                if (xhr.status === 200 && xhr.response?.received === blob.size) resolve();
                else reject(failure(xhr.status, xhr.response?.error));
            };
            xhr.onerror = () => reject(failure(0, 'Connection lost.'));
            xhr.onabort = () => reject(new DOMException('Upload paused.', 'AbortError'));
            const stop = () => xhr.abort();
            signal.addEventListener('abort', stop, {once: true});
            xhr.onloadend = () => signal.removeEventListener('abort', stop);
            xhr.send(blob);
        });
    }

    async function cancel(file, libraryId) {
        let key = keyFor(file, libraryId, archiveOwner(file));
        if (!lookup(key).id) key = keyFor(file, libraryId);
        const {id} = lookup(key);
        if (!id) return;
        try {
            await retry(() => control('/' + id, 'DELETE'));
        } catch (error) {
            if (error.status !== 404) throw error;
        }
        remember(key);
    }

    async function upload(file, options = {}, archiveAddon) {
        const {signal, onProgress, chunkSize} = options;
        const libraryId = Number(options.libraryId);
        const concurrency = options.concurrency ?? Math.min(6, navigator.hardwareConcurrency || 4);
        if (!file?.name || !file.size || !Number.isSafeInteger(libraryId) || libraryId <= 0 ||
            !Number.isInteger(concurrency) || concurrency < 1 || concurrency > 32 ||
            (chunkSize !== undefined && (!Number.isInteger(chunkSize) || chunkSize % min || chunkSize < min || chunkSize > max))) {
            throw new Error('Invalid file, library or upload options.');
        }
        const extractArchive = !archiveAddon && /\.(zip|rar)$/i.test(file.name);
        const key = keyFor(file, libraryId, archiveAddon);
        if (active.has(key)) throw new Error('This file is already uploading.');
        active.add(key);
        const controller = new AbortController();
        const stop = () => controller.abort();
        signal?.addEventListener('abort', stop, {once: true});
        const running = new Map();
        let confirmed = 0, initial = 0, started = performance.now();
        function report(stage, message = '') {
            if (!onProgress) return;
            let loaded = confirmed;
            for (const bytes of running.values()) loaded += bytes;
            const elapsed = (performance.now() - started) / 1000;
            const speed = elapsed > 0 ? Math.max(0, loaded - initial) / elapsed : 0;
            onProgress({stage, message, loaded, total: file.size, percent: loaded * 100 / file.size,
                bytesPerSecond: speed, eta: speed ? (file.size - loaded) / speed : null});
        }
        try {
            signal?.throwIfAborted();
            const prior = lookup(key);
            let session;
            if (prior.id) {
                try {
                    session = await retry(() => control('/' + prior.id), signal);
                } catch (error) {
                    if (error.status !== 404) throw error;
                    remember(key);
                }
            }
            if (!session) {
                try {
                    session = await control('', 'POST', {name: file.name, size: file.size, libraryId, archiveAddon, extractArchive});
                } catch (error) {
                    if (error.status === 400 || error.status === 507) error.startRejected = true;
                    throw error;
                }
                remember(key, session.id, file);
            }
            const {id, blocks} = session;
            if (session.size !== file.size || (session.libraryId && session.libraryId !== libraryId)) {
                throw new Error('File or destination does not match the previous transfer.');
            }
            if (session.state === 'open' || session.state === 'staged') {
                const gaps = [];
                let cursor = 0;
                for (const [start, end, digest] of blocks) {
                    signal?.throwIfAborted();
                    if (!digest) throw new Error('A previous block is still pending. Resume again shortly.');
                    if (prior.file !== file) {
                        report('verifying');
                        if (!window.crypto?.subtle) throw new Error('Use HTTPS to verify a reselected file or cancel and restart.');
                        const hash = await crypto.subtle.digest('SHA-256', await file.slice(start, end).arrayBuffer());
                        const hex = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
                        if (digest !== hex) throw new Error('File contents changed. Cancel and restart.');
                    }
                    if (start > cursor) gaps.push([cursor, start]);
                    confirmed += end - start;
                    cursor = end;
                }
                remember(key, id, file);
                if (cursor < file.size) gaps.push([cursor, file.size]);
                initial = confirmed;
                started = performance.now();
                report('uploading');
                let ceiling = max, size = chunkSize ?? 4 * MiB;
                async function worker() {
                    while (gaps.length) {
                        controller.signal.throwIfAborted();
                        const gap = gaps[0];
                        const start = gap[0];
                        let end = Math.min(start + size, gap[1]);
                        if (gap[1] !== file.size && end < gap[1] && gap[1] - end < min) end = gap[1] - min;
                        gap[0] = end;
                        if (end === gap[1]) gaps.shift();
                        const begin = performance.now();
                        const progress = bytes => { running.set(start, bytes); report('uploading'); };
                        try {
                            await retry(() => send(id, start, file.slice(start, end), progress, controller.signal),
                                        controller.signal);
                        } catch (error) {
                            if (error.status !== 413 || end - start <= min) throw error;
                            ceiling = Math.min(ceiling, Math.max(min, Math.floor((end - start) / (2 * min)) * min));
                            size = ceiling;
                            gaps.unshift([start, end]);
                            continue;
                        } finally {
                            running.delete(start);
                        }
                        confirmed += end - start;
                        report('uploading');
                        // Target roughly one second per request without pacing the connection.
                        if (!chunkSize && end - start === size) {
                            const ms = performance.now() - begin;
                            if (ms < 500) size = Math.min(ceiling, size * 2);
                            if (ms > 2000) size = Math.max(min, Math.floor(size / (2 * min)) * min);
                        }
                    }
                }
                const workers = Array.from({length: concurrency}, worker);
                try {
                    await Promise.all(workers);
                } catch (error) {
                    stop();
                    await Promise.allSettled(workers);
                    throw error;
                }
                signal?.throwIfAborted();
            }
            confirmed = file.size;
            report(extractArchive ? 'extracting' : 'processing');
            let result = await retry(() => control('/' + id + '/finish', 'POST'));
            let processingStarted;
            while (['extracting', 'cancelling', 'processing'].includes(result.state)) {
                report(result.state, result.message);
                if (result.state === 'extracting' && signal?.aborted) {
                    try {
                        await retry(() => control('/' + id, 'DELETE'));
                    } catch (error) {
                        // Publication may have won the race with cancellation.
                        if (error.status !== 409) throw error;
                        result = await retry(() => control('/' + id));
                        continue;
                    }
                    remember(key);
                    signal.throwIfAborted();
                }
                if (result.state === 'processing') {
                    processingStarted ??= performance.now();
                    if (performance.now() - processingStarted > 300000) {
                        throw new Error('Resume to check library processing.');
                    }
                }
                await delay(1000);
                result = await retry(() => control('/' + id));
            }
            if (result.state === 'failed' || result.state === 'cancelled') {
                remember(key);
                throw Object.assign(new Error(result.message), {archiveFailed: true});
            }
            if (archiveAddon) {
                if (!['staged', 'claimed'].includes(result.state)) throw new Error('Archive was not staged.');
                result.transferId = id;
                await options.onStaged(result);
            }
            remember(key);
            report(result.state);
            return result;
        } finally {
            signal?.removeEventListener('abort', stop);
            active.delete(key);
        }
    }

    function uploadArchive(file, options) {
        const owner = archiveOwner(file);
        if (!owner || typeof options?.onStaged !== 'function') {
            throw new Error('Archive upload requires an add-on page, ZIP or RAR and onStaged callback.');
        }
        return upload(file, options, owner);
    }

    window.AeroFoil.library = {upload: (file, options) => upload(file, options), uploadArchive, cancel};
})();
