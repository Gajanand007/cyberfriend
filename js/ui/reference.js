(function (root) {
  const CF = root.CF, UI = CF.ui, { h, set } = UI;
  UI.sheet = (heads, rows, plain) => {
    const body = h('tbody'), draw = (q) => { const r = rows.filter(x => !q || x.join(' ').toLowerCase().includes(q.toLowerCase())); set(body, r.length ? r.map(x => h('tr', {}, x.map((c, i) => i && !plain ? h('td', {}, h('pre', {}, c)) : h(i ? 'td' : 'th', {}, c)))) : h('tr', {}, h('td', { colspan: heads.length }, 'Nothing matches.'))); }; draw('');
    return h('div', { class: 'stack' }, h('input', { type: 'search', placeholder: 'Search this sheet', 'aria-label': 'Search this sheet', oninput: e => draw(e.target.value) }), h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, heads.map(x => h('th', {}, x)))), body)));
  };
  UI.pages.cheats = (main, sub) => {
    const F = Object.values(CF.fields.CATS).flatMap(c => c.rows.map(r => [c.label, r[0], r[1], r[2] || 'none', r[3] || 'none']));
    const T = { queries: ['Query languages', () => UI.sheet(['Task', 'SPL (Splunk)', 'KQL (Microsoft)', 'EQL (Elastic)', 'Sigma'], CF.CHEAT_QUERY)], fields: ['Field names', () => UI.sheet(['Log', 'Sigma', 'Splunk', 'Microsoft', 'Elastic'], F)] }; if (!T[sub]) sub = 'queries';
    set(main, UI.head('Cheat sheet', 'The same thing side by side, so one language helps you learn the next.'), UI.tabs(Object.entries(T).map(([k, v]) => [k, v[0]]), sub, k => { location.hash = '#cheats/' + k; }, 'Sheets'), h('section', { class: 'panel' }, T[sub][1]()));
  };
  UI.pages.library = (main) => {
    let q = ''; const box = h('div', { class: 'stack', style: 'gap:14px' }), names = { ...CF.SCRIPT_LANGS, ...Object.fromEntries(Object.entries(CF.LANGS).map(([k, l]) => [k, l.name])), note: 'Note' };
    const draw = () => {
      const lib = UI.store.get('library', []), r = lib.filter(x => !q || (x.name + ' ' + x.text + ' ' + x.lang).toLowerCase().includes(q.toLowerCase()));
      set(box, r.length ? r.map(x => { const act = h('span', { class: 'row' }), idle = () => set(act, h('button', { onclick: () => { if (x.kind === 'note') { UI.openNote(x.note); location.hash = '#investigate/notes'; } else if (x.kind === 'script') { UI.openScript(x.text, x.lang); location.hash = '#scripts/explain'; } else { UI.openRule(x.text, x.lang); location.hash = '#convert'; } } }, 'Open'), h('button', { class: 'quiet', onclick: () => set(act, h('span', { class: 'small' }, 'Delete it? '), h('button', { onclick: () => { UI.store.set('library', UI.store.get('library', []).filter(y => y.id !== x.id)); UI.nav(); draw(); } }, 'Yes, delete'), h('button', { class: 'quiet', onclick: idle }, 'Keep')) }, 'Delete')); idle(); return h('section', { class: 'panel' }, h('div', { class: 'row between' }, h('div', { class: 'row' }, h('h2', {}, x.name), h('span', { class: 'pill' }, names[x.lang] || x.lang), h('span', { class: 'small dim' }, new Date(x.at).toLocaleDateString())), act), UI.code(x.text)); })
        : h('section', { class: 'panel' }, h('p', {}, lib.length ? 'Nothing matches your search.' : 'Nothing saved yet. Use "Save to library" on the Convert or Scripts page, or in Incident note.')));
    };
    const EXTRA = ['note', 'ticks', 'sources', 'domains', 'malware'], empty = (v) => !v || (typeof v === 'object' && !Object.values(v).some(x => Array.isArray(x) ? x.length : x));
    const pack = () => JSON.stringify({ app: 'cyberfriend', library: UI.store.get('library', []), done: UI.store.get('done', {}), ...Object.fromEntries(EXTRA.map(k => [k, UI.store.get(k, undefined)])) }, null, 2);
    const exp = async () => {
      if (root.cyberfriendDesktop) return UI.toast(await root.cyberfriendDesktop.saveBackup(pack()) ? 'Saved in your Downloads folder' : 'The backup could not be saved in your Downloads folder.');
      const u = URL.createObjectURL(new Blob([pack()], { type: 'application/json' })); h('a', { href: u, download: 'cyberfriend-backup.json' }).click(); setTimeout(() => URL.revokeObjectURL(u), 1000);
    };
    const imp = async (f) => { try { const d = JSON.parse(await f.text()); if (d.app !== 'cyberfriend' || !Array.isArray(d.library)) throw 0; const old = UI.store.get('library', []), ids = new Set(old.map(x => x.id)), add = d.library.filter(x => x && typeof x.text === 'string' && typeof x.name === 'string' && !ids.has(x.id)); UI.store.set('library', [...old, ...add]); UI.store.set('done', { ...(d.done || {}), ...UI.store.get('done', {}) }); const more = EXTRA.filter(k => typeof d[k] === (k === 'domains' ? 'string' : 'object') && !Array.isArray(d[k]) && !empty(d[k]) && empty(UI.store.get(k, null))); more.forEach(k => UI.store.set(k, d[k])); if (more.length) { UI.reloadCase(); UI.reloadMalware(); }
      const n = Object.keys(d.done || {}).length; UI.toast(`Loaded: ${add.length} new library item${add.length === 1 ? '' : 's'}, ${n} solved challenge${n === 1 ? '' : 's'}`); UI.nav(); draw(); } catch (e) { UI.toast('That is not a Cyberfriend backup file.'); } };
    const file = h('input', { type: 'file', accept: '.json,application/json', hidden: true, onchange: e => { if (e.target.files[0]) imp(e.target.files[0]); e.target.value = ''; } });
    set(main, UI.head('Library', 'Your saved rules, scripts and notes. They are kept on this computer, so make a backup now and then. The backup also holds your practice progress, incident note and log names.'), h('div', { class: 'row' }, h('input', { type: 'search', placeholder: 'Search your library', 'aria-label': 'Search your library', oninput: e => { q = e.target.value; draw(); } }), h('button', { onclick: exp }, 'Download a backup'), h('button', { onclick: () => file.click() }, 'Load a backup'), file), box); draw();
  };
})(globalThis);
