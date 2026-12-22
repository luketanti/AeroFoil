(() => {
    const find = selector => document.querySelector('#transferExample ' + selector);
    const library = find('[data-library]');
    const input = find('#transferFile');
    const ready = find('#transferReady');
    const start = find('[data-start]');
    const pause = find('[data-pause]');
    const cancel = find('[data-cancel]');
    const publish = find('[data-import]');
    const status = find('[role=status]');
    const progress = find('progress');
    let controller;
    let paused = false;
    let discard = false;

    function controls(busy = false) {
        library.disabled = input.disabled = busy || paused;
        publish.disabled = busy || paused || !ready.value || !library.value;
        start.disabled = busy || !input.files.length || !library.value;
        start.textContent = paused ? 'Resume' : 'Upload';
        pause.disabled = !controller;
        cancel.disabled = !controller && !paused;
    }

    async function refresh() {
        const previous = library.value;
        const data = await AeroFoil.api('options', {});
        library.replaceChildren(...data.libraries.map(row => new Option(row.path, row.id)));
        if (previous && data.libraries.some(row => String(row.id) === previous)) library.value = previous;
        ready.replaceChildren(...data.files.map(name => new Option(name, name)));
        if (!library.value) status.textContent = 'Configure a library first.';
        controls();
    }

    async function cancelFile() {
        discard = true;
        if (controller) return controller.abort();
        try {
            controls(true);
            await AeroFoil.library.cancel(AeroFoil.library.groupFiles ? input.files : input.files[0], library.value);
            paused = false;
            progress.value = 0;
            status.textContent = 'Cancelled.';
        } catch (error) {
            status.textContent = error.message;
        } finally {
            controls();
        }
    }

    pause.onclick = () => controller?.abort();
    cancel.onclick = cancelFile;
    input.onchange = () => controls();
    start.onclick = async () => {
        discard = paused = false;
        controller = new AbortController();
        controls(true);
        try {
            if (!AeroFoil.library.groupFiles && input.files.length !== 1) {
                status.textContent = 'Choose one upload set on a host with multipart support.';
                return;
            }
            const selection = AeroFoil.library.groupFiles ? input.files : input.files[0];
            const result = await AeroFoil.library.upload(selection, {
                libraryId: library.value,
                signal: controller.signal,
                onProgress({stage, message, percent, bytesPerSecond, eta}) {
                    progress.value = percent;
                    pause.disabled = ['extracting', 'cancelling', 'processing'].includes(stage);
                    cancel.disabled = ['cancelling', 'processing'].includes(stage);
                    status.textContent = stage === 'uploading'
                        ? percent.toFixed(1) + '% at ' + (bytesPerSecond / 1048576).toFixed(1) + ' MiB/s' +
                          (eta == null ? '' : ' - ' + Math.ceil(eta) + 's left')
                        : message || stage;
                }
            });
            input.value = '';
            status.textContent = result.message || 'Saved ' + result.name;
        } catch (error) {
            paused = !error.startRejected && !error.archiveFailed && !error.selectionInvalid;
            status.textContent = error.name === 'AbortError' ? 'Paused.' : error.message;
        } finally {
            controller = null;
            controls();
            if (discard && paused) await cancelFile();
        }
    };
    publish.onclick = async () => {
        controls(true);
        status.textContent = 'Importing...';
        try {
            const result = await AeroFoil.api('publish', {name: ready.value, libraryId: Number(library.value)});
            status.textContent = result.error || 'Imported ' + result.name;
            await refresh();
        } catch (error) {
            status.textContent = error.message;
        } finally {
            controls();
        }
    };
    if (!AeroFoil.library?.upload) status.textContent = 'Update AeroFoil to use shared library transfers.';
    else refresh().catch(error => { status.textContent = error.message; });
})();
