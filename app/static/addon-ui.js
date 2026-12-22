(() => {
    const config = document.getElementById('addonControls');
    const entries = JSON.parse(config.textContent);
    const controls = kind => entries.filter(item => item.kind === kind);
    function element(tag, classes, text) {
        const node = document.createElement(tag);
        node.className = classes;
        if (text != null) node.textContent = text;
        return node;
    }

    function toast(message, error = false) {
        let stack = document.getElementById('addonToasts');
        if (!stack) {
            stack = element('div', 'toast-container position-fixed bottom-0 end-0 p-3');
            stack.id = 'addonToasts';
            stack.setAttribute('aria-live', 'polite');
            document.body.append(stack);
        }
        const note = element('div', 'toast ' + (error ? 'text-bg-danger' : 'text-bg-primary'));
        note.append(element('div', 'toast-body text-break', message));
        stack.append(note);
        note.addEventListener('hidden.bs.toast', () => note.remove());
        bootstrap.Toast.getOrCreateInstance(note).show();
    }

    async function call(url, payload = {}) {
        const response = await fetch(url, {
            method: 'POST', mode: 'same-origin',
            headers: {'Content-Type': 'application/json', 'X-Addon-UI-Token': config.dataset.token},
            body: JSON.stringify(payload)
        });
        if (!response.ok) throw new Error(response.status === 403 ? 'Access denied.' :
            response.status === 404 ? 'This add-on or item is no longer available.' : 'Add-on request failed.');
        return (await response.json()).result;
    }

    function show(target, result) {
        const message = result?.message ?? result ?? 'Done';
        const text = typeof message === 'object' ? JSON.stringify(message) : String(message);
        if (!target) return toast(text);
        target.replaceChildren(element('div', 'text-break', text));
        if (Number.isFinite(result?.progress)) {
            const bar = element('progress', 'w-100 mt-2');
            bar.max = 100;
            bar.value = result.progress;
            bar.setAttribute('aria-label', text);
            target.append(bar);
        }
    }

    async function run(item, payload, button, target) {
        if (button) button.disabled = true;
        const spinner = element('span', 'spinner-border spinner-border-sm me-1');
        spinner.setAttribute('role', 'status');
        spinner.setAttribute('aria-label', 'Loading');
        (target || button).prepend(spinner);
        try {
            const result = await call(item.url, payload);
            show(target, result);
            if (button && result?.refresh_library === true) {
                window.dispatchEvent(new Event('aerofoil:refresh-library'));
            }
        } catch (error) {
            if (target) target.textContent = error.message;
            else toast(error.message, true);
        } finally {
            spinner.remove();
            if (button) button.disabled = false;
        }
    }

    function actions(parent, kind, payload, classes = 'btn btn-sm btn-outline-secondary ms-1', placement) {
        for (const item of controls(kind)) {
            if (placement && item.placement !== placement) continue;
            const button = element('button', classes, item.label);
            button.type = 'button';
            button.onclick = event => {
                event.stopPropagation();
                closeMenu();
                run(item, payload, button);
            };
            parent.append(button);
        }
    }

    let menu;
    function closeMenu() {
        menu?.remove();
        menu = null;
    }
    function bindTitle(node, title_id) {
        if (!title_id || !controls('title').length) return;
        node.addEventListener('contextmenu', event => {
            event.preventDefault();
            closeMenu();
            menu = element('div', 'dropdown-menu show position-fixed shadow');
            actions(menu, 'title', {title_id}, 'dropdown-item');
            document.body.append(menu);
            menu.style.left = Math.max(0, Math.min(event.clientX, innerWidth - menu.offsetWidth)) + 'px';
            menu.style.top = Math.max(0, Math.min(event.clientY, innerHeight - menu.offsetHeight)) + 'px';
            menu.firstElementChild.focus();
        });
    }
    document.addEventListener('click', closeMenu);
    document.addEventListener('keydown', event => { if (event.key === 'Escape') closeMenu(); });
    window.addEventListener('scroll', closeMenu, true);

    function details(title_id) {
        const target = document.getElementById('detailsVersions');
        if (controls('title').length) {
            const buttons = element('div', 'd-flex flex-wrap gap-1 my-2');
            actions(buttons, 'title', {title_id});
            target.prepend(buttons);
        }
        const tabs = document.getElementById('detailsListTabs');
        if (!tabs) return;
        controls('tab').forEach((item, index) => {
            const li = element('li', 'nav-item');
            const button = element('button', 'nav-link', item.label);
            const pane = element('div', 'tab-pane fade details-tab-pane p-2');
            pane.id = 'addon-pane-' + index;
            pane.setAttribute('role', 'tabpanel');
            button.type = 'button';
            button.setAttribute('role', 'tab');
            button.dataset.bsToggle = 'tab';
            button.dataset.bsTarget = '#' + pane.id;
            button.addEventListener('shown.bs.tab', () => run(item, {title_id}, null, pane));
            li.append(button);
            tabs.append(li);
            document.getElementById('detailsTabContent').append(pane);
        });
    }

    async function upload(id, uploadId, index, block, signal) {
        const base = document.getElementById('addonPage').dataset.api;
        const url = new URL(base + '../upload/' + encodeURIComponent(id), document.baseURI);
        const response = await fetch(url, {
            method: 'POST', mode: 'same-origin', signal, body: block,
            headers: {'Content-Type': 'application/octet-stream', 'X-Addon-UI-Token': config.dataset.token,
                      'X-Upload-ID': uploadId, 'X-Upload-Index': String(index)}
        });
        if (!response.ok) {
            if (response.status === 413) return {error: 'Upload block exceeds the server or proxy size limit.'};
            if (response.status === 403) return {error: 'Access denied. Refresh and sign in again.'};
            throw new Error('Upload failed (HTTP ' + response.status + ').');
        }
        return (await response.json()).result;
    }

    window.AeroFoil = {upload, toast, bindTitle, details, actions, has: kind => controls(kind).length > 0,
        api: (id, payload) => call(document.getElementById('addonPage').dataset.api + encodeURIComponent(id), payload)};
    document.addEventListener('DOMContentLoaded', () => {
        const toolbar = document.getElementById('libraryFiltersRow');
        if (toolbar && controls('library').length) {
            const group = element('div', 'col-auto');
            actions(group, 'library', {});
            toolbar.append(group);
        }
        function renderSlot(host, placement) {
            const items = controls('widget').filter(item => item.placement === placement);
            const buttons = element('div', 'd-flex flex-wrap gap-2 mb-3');
            actions(buttons, 'action', {}, undefined, placement);
            if (buttons.childElementCount) host.append(buttons);
            if (!items.length) return;
            const widgets = element('div', 'row g-2 mb-3');
            host.append(widgets);
            for (const item of items) {
                const col = element('div', 'col-sm-6 col-xl-4');
                const card = element('div', 'card card-body h-100');
                const body = element('div', 'mt-2');
                card.append(element('h3', 'h6 mb-0', item.label), body);
                col.append(card);
                widgets.append(col);
                run(item, {}, null, body);
            }
        }
        if (toolbar) {
            const host = element('div', '');
            toolbar.before(host);
            renderSlot(host, 'library');
        }
        document.querySelectorAll('[data-addon-slot]').forEach(host => renderSlot(host, host.dataset.addonSlot));
        document.querySelectorAll('#addonPage [data-endpoint]').forEach(button => {
            button.onclick = () => run({url: button.dataset.endpoint}, {}, button, button.nextElementSibling);
        });
    });
})();
