// Only retain a complete, server-authorized result in this page's memory.
window.libraryFilter = (() => {
    let snapshot = null;
    let revision = 0;
    let renewing = false;
    const lifetime = 30000;

    function reset() {
        snapshot = null;
        renewing = false;
        revision++;
    }

    function begin(query, allowLocal) {
        const params = new URLSearchParams(query);
        // Renew a previously complete search source once, even if typing aborts the first request.
        const expired = snapshot && !ready() && !snapshot.params.has('search');
        const renew = allowLocal && params.get('owned') !== 'unowned' && (expired || renewing) && params.has('search') &&
            params.get('page') === '1' && !params.has('format') && !params.has('addon_filter') &&
            normalizeSearch(params.get('search')) !== null;
        reset();
        if (renew) {
            renewing = true;
            params.delete('search');
        }
        return {query: renew ? params.toString() : query, revision};
    }

    function remember(query, data, requestRevision = revision) {
        if (requestRevision !== revision) return;
        renewing = false;
        snapshot = null;
        const params = new URLSearchParams(query);
        const index = data.local_index;
        if (!index?.titles || data.page !== 1 || !Array.isArray(data.games) ||
            data.total !== data.games.length || params.has('addon_filter') || params.has('format')) return;

        const games = data.games;
        const sort = params.get('sort');
        const alphabetical = sort === 'newest' ? null :
            (sort === 'title_desc' ? games.slice().reverse() : games);
        const newest = sort === 'newest' ? games : index.newest?.map(i => games[i]);
        const unknownOwnership = new Set((index.unknown_ownership || []).map(i => games[i]));
        snapshot = {params, alphabetical, newest, unknownOwnership, titles: index.titles,
            expires: performance.now() + lifetime};
    }

    function normalizeSearch(text) {
        const folded = text.replace(/[™℠®]/g, '').normalize('NFKC').normalize('NFKD')
            .replace(/\p{Mn}/gu, '').toLowerCase().replace(/ß/g, 'ss').replace(/ς/g, 'σ');
        // Python casefold differs from JS lowercasing for some scripts. Defer those queries.
        if (/[^\x00-\x7f\p{Lo}\p{N}\p{P}\p{Z}\p{S}]/u.test(folded)) return null;
        return folded.replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
    }

    function ready() {
        return snapshot !== null && performance.now() < snapshot.expires;
    }

    function select(query) {
        if (!ready()) return null;
        const p = new URLSearchParams(query);
        if (p.get('owned') === 'unowned' || p.get('page') !== '1' || p.has('addon_filter') || p.has('format')) return null;
        // A saved filter may have narrowed the original request. Never broaden past it.
        const source = snapshot.params;
        for (const key of ['types', 'owned', 'search', 'genre', 'recognized']) {
            if (source.has(key) && source.get(key) !== p.get(key)) return null;
        }
        const updates = p.get('updates');
        const completion = p.get('completion');
        if ((source.has('updates') || source.has('completion')) &&
            (source.get('updates') !== updates || source.get('completion') !== completion)) return null;

        const sort = p.get('sort');
        const rows = sort === 'newest' ? snapshot.newest : snapshot.alphabetical;
        if (!rows || rows.length > Number(p.get('per_page'))) return null;
        const search = normalizeSearch(p.get('search') || '');
        if (search === null) return null;
        const terms = search.split(' ');
        const compact = terms.join('');
        const type = p.get('types');
        const owned = p.get('owned');
        const genre = p.get('genre')?.toLowerCase();
        const recognition = p.get('recognized');
        const result = rows.filter(game => {
            if (type && game.app_type !== type) return false;
            if (owned && (snapshot.unknownOwnership.has(game) || game.owned !== (owned === 'owned'))) return false;
            const missingDlc = game.app_type === 'BASE' && !game.has_all_dlcs;
            if (updates === 'outdated' && completion === 'missing_dlc') {
                if (game.has_latest_version && !missingDlc) return false;
            } else {
                if (updates && game.has_latest_version !== (updates === 'up_to_date')) return false;
                if (completion && (game.app_type !== 'BASE' || missingDlc !== (completion === 'missing_dlc'))) return false;
            }
            if (!search && !genre && !recognition) return true;
            const fields = snapshot.titles[game.title_id];
            if (genre && !fields?.[1].includes(genre)) return false;
            if (recognition && (!fields || fields[2] !== (recognition === 'unrecognized'))) return false;
            if (!search) return true;
            const name = fields?.[0] || '';
            return String(game.app_id || '').toLowerCase().includes(search) ||
                String(game.title_id || '').toLowerCase().includes(search) ||
                name.replaceAll(' ', '').includes(compact) || terms.every(term => name.includes(term));
        });
        return sort === 'title_desc' ? result.reverse() : result;
    }

    function canSearch() {
        return ready() && !snapshot.params.has('search');
    }

    return {begin, remember, select, canSearch, reset};
})();
