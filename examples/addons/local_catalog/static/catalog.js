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
})();
