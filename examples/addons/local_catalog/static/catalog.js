(() => {
    const panel = document.querySelector('#addonPage .catalog-search');
    const list = panel.querySelector('.list-group');
    panel.querySelector('form').onsubmit = async event => {
        event.preventDefault();
        list.textContent = 'Searching...';
        try {
            const results = await AeroFoil.api('find', {query: panel.querySelector('input').value});
            list.textContent = results.length ? '' : 'No matches.';
            for (const result of results) {
                const row = document.createElement('div');
                row.className = 'list-group-item d-flex gap-2 align-items-center';
                row.textContent = result.title;
                const button = document.createElement('button');
                button.className = 'btn btn-sm btn-outline-primary ms-auto';
                button.textContent = 'Queue';
                button.onclick = async () => {
                    if (!confirm('Queue ' + result.title + '?')) return;
                    button.disabled = true;
                    try {
                        AeroFoil.toast(await AeroFoil.api('queue', result));
                    } catch (error) {
                        AeroFoil.toast(error.message, true);
                    } finally {
                        button.disabled = false;
                    }
                };
                row.append(button);
                list.append(row);
            }
        } catch (error) {
            list.textContent = error.message;
        }
    };
    const form = document.getElementById('catalogTransfer');
    if (!form || !AeroFoil.library?.upload) return;
    const library = form.querySelector('select');
    const input = form.querySelector('input');
    const status = form.querySelector('[role=status]');
    AeroFoil.api('libraries', {}).then(rows => {
        for (const row of rows) library.add(new Option(row.path, row.id));
        form.hidden = !rows.length;
    }).catch(error => AeroFoil.toast(error.message, true));
    form.onsubmit = async event => {
        event.preventDefault();
        const button = form.querySelector('button');
        input.disabled = library.disabled = button.disabled = true;
        try {
            const result = await AeroFoil.library.upload(input.files[0], {
                libraryId: library.value,
                onProgress: p => { status.textContent = p.stage + ' ' + p.percent.toFixed(1) + '%'; }
            });
            status.textContent = result.message || 'Saved ' + result.name;
            input.value = '';
        } catch (error) {
            status.textContent = error.message;
        } finally {
            input.disabled = library.disabled = button.disabled = false;
        }
    };
})();
