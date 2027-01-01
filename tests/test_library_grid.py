from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which('node'), 'Node.js is required for browser logic tests')
class LibraryGridTests(unittest.TestCase):
    def test_grid_interactions_and_resize(self):
        template = Path(__file__).resolve().parents[1] / 'app/templates/index.html'
        harness = r"""
const assert = require('node:assert/strict');
const source = require('node:fs').readFileSync(process.argv[1], 'utf8');
let gridRender = null, pendingInitial = '', backdropTimer;
const listeners = {};
const grid = {
    classList: new Set(['row-cols-3']),
    addEventListener(type, handler, capture) {
        assert.equal(capture, true);
        listeners[type] = handler;
    },
    replaceChildren() { this.cleared = true; }
};
grid.classList.remove = (...names) => names.forEach(name => grid.classList.delete(name));
const document = {getElementById: id => id === 'gameGrid' ? grid : {replaceChildren() {}}};
let created = 0, disposed = 0;
const Tooltip = {
    getOrCreateInstance(node) {
        if (!node.widget) {
            created++;
            node.widget = {dispose() { disposed++; }};
        }
        return node.widget;
    }
};
const bootstrap = {Tooltip};
let cardSize = 1;
const section = (start, end) => source.slice(source.indexOf(start), source.indexOf(end));
eval(section('const gridWidgets', 'function setLibraryArtworkBackdrop') +
     section('function getColumnsForCardSize', 'function getDisplayVersion') +
     section('function adjustCardSizes', 'function adjustIconSizes') + `
    adjustCardSizes();
    assert.deepEqual([...grid.classList], ['row-cols-6']);
    assert.equal(created, 0);
    const target = {dataset: {bsToggle: 'tooltip'}, closest() { return this; }};
    listeners.mouseover({target});
    listeners.focusin({target});
    assert.equal(created, 1);
    pendingInitial = 'Z';
    clearLibraryGrid();
    assert.equal(pendingInitial, 'Z');
    clearLibraryGrid();
    assert.equal(disposed, 1);
    assert.ok(grid.cleared);
    for (const kind of ['icon', 'banner']) {
        const image = {tagName: 'IMG', dataset: {}, classList: {contains: () => kind === 'icon'}};
        listeners.error({target: image});
        assert.equal(image.src, '/static/placeholder-' + kind + '.svg');
        image.src = '';
        listeners.error({target: image});
        assert.equal(image.src, '');
    }
`);
"""
        subprocess.run(['node', '-e', harness, str(template)], check=True)

    def test_progressive_render_cancellation_and_find(self):
        template = Path(__file__).resolve().parents[1] / 'app/templates/index.html'
        harness = r"""
const assert = require('node:assert/strict');
const source = require('node:fs').readFileSync(process.argv[1], 'utf8');
const frames = new Map();
let id = 0;
const requestAnimationFrame = fn => { frames.set(++id, fn); return id; };
const cancelAnimationFrame = key => frames.delete(key);
const performance = {now: () => 0};
const games = Array.from({length: 1000}, (_, i) => ({id: i}));
const rendered = [];
function append(next) {
    for (let game = next(); game; game = next()) rendered.push(game);
}
const start = eval('(' + source.slice(source.indexOf('function startGridRender'),
    source.indexOf('// Native Find')) + ')');
const first = start(games, append);
assert.equal(rendered.length, 36);
first.cancel();
assert.equal(frames.size, 0);
rendered.length = 0;
const second = start(games, append);
const [key, frame] = frames.entries().next().value;
frames.delete(key);
frame();
assert.equal(rendered.length, 156);
second.finish();
second.finish();
assert.equal(frames.size, 0);
assert.deepEqual(rendered, games);

// Simulate a jump to a letter that only exists in a later batch.
const startGridRender = start, filteredGames = games;
let gridRender, pendingInitial = '', jumped = [];
const getLibraryDisplayTitle = game => game.id < 900 ? 'Example Title' : 'Z Example';
const splitGenres = () => [], getGameGenre = () => '';
const handlers = {};
const on = (name, fn) => handlers[name] = fn;
const window = {addEventListener: on}, libraryImages = {observe() {}};
const blocks = [];
const pending = {
    appendChild(block) { blocks.push(block); block.remove = () => blocks.shift(); },
    get firstChild() { return blocks[0]; },
};
const item = () => ({
    dataset: {}, querySelector: () => ({dataset: {}}),
    scrollIntoView() { jumped.push(this.id); }
});
const document = {
    addEventListener: on, hasFocus: () => false,
    getElementById: () => pending,
    querySelector: () => null,
    createElement: () => ({content: {firstElementChild: {cloneNode: item}}}),
    createDocumentFragment: () => ({appendChild() {}}),
};
eval(source.slice(source.indexOf('// Native Find'), source.indexOf('function renderCardView')) +
     source.slice(source.indexOf('function getLibraryTitleInitial'), source.indexOf('function loadFiltersFromStorage')) + `
    scrollToLibraryInitial('Z');
    renderLibraryItems({appendChild() {}}, '', (node, game) => node.id = game.id);
    assert.deepEqual(jumped, []);
    assert.ok(blocks.some(block => block.textContent.includes('Z Example')));
    assert.equal(blocks.map(b => b.textContent).join('\\n').split('\\n').length, 964);
    handlers.keydown({key: 'End', target: {closest: () => true}});
    handlers.keydown({key: 'End', target: {isContentEditable: true}});
    assert.deepEqual(jumped, []);
    handlers.keydown({key: 'End', target: {}});
    assert.deepEqual(jumped, [900]);
    assert.equal(blocks.length, 0);
    renderLibraryItems({appendChild() {}}, '', (node, game) => node.id = game.id);
    handlers.blur();
    [...frames.values()].at(-1)();
    assert.equal(blocks.length, 0);
`);
"""
        subprocess.run(['node', '-e', harness, str(template)], check=True)
