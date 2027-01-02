/* Small helpers. Text always goes in as text, never as HTML, so a pasted rule cannot run anything here. */
(function (root) {
  const CF = root.CF, UI = CF.ui = { pages: {} };
  const h = UI.h = (tag, props, ...kids) => {
    const el = document.createElement(tag);
    Object.entries(props || {}).forEach(([k, v]) => {
      if (v === null || v === undefined || v === false) return;
      if (k.startsWith('on')) el.addEventListener(k.slice(2), v); else if (k === 'class') el.className = v; else if (k === 'value') el.value = v; else if (k === 'checked' || k === 'disabled' || k === 'selected') el[k] = v; else el.setAttribute(k, v === true ? '' : v);
    });
    el.append(...kids.flat(9).filter(x => x !== null && x !== undefined && x !== false).map(x => x.nodeType ? x : document.createTextNode(String(x))));
    if (tag === 'select' && props && props.value !== undefined) el.value = props.value;
    return el;
  };
  UI.set = (el, ...kids) => { el.replaceChildren(...kids.flat(9).filter(x => x !== null && x !== undefined && x !== false).map(x => x.nodeType ? x : document.createTextNode(String(x)))); return el; };
  UI.store = {
    get(k, d) { try { const v = localStorage.getItem('cf.' + k); return v === null ? d : JSON.parse(v); } catch (e) { return d; } },
    set(k, v) { try { localStorage.setItem('cf.' + k, JSON.stringify(v)); return true; } catch (e) { UI.toast('The app cannot save on this computer.'); return false; } }
  };
  let tt; UI.toast = (t) => { const el = document.getElementById('toast'); el.textContent = t; el.classList.add('on'); clearTimeout(tt); tt = setTimeout(() => el.classList.remove('on'), 2200); };
  UI.copy = async (t) => {
    try { await navigator.clipboard.writeText(t); } catch (e) { const a = h('textarea', { style: 'position:fixed;opacity:0' }); a.value = t; document.body.append(a); a.select(); const ok = document.execCommand('copy'); a.remove(); if (!ok) return UI.toast('Copy failed. Select the text and press Ctrl+C.'); }
    UI.toast('Copied');
  };
  UI.code = (t) => h('div', { class: 'codebox' }, h('pre', {}, t), h('button', { class: 'copy', type: 'button', onclick: () => UI.copy(t) }, 'Copy'));
  UI.head = (t, p) => h('div', { class: 'head' }, h('h1', {}, t), p && h('p', {}, p));
  UI.field = (label, el) => h('label', { class: 'field' }, label, el);
  UI.select = (opts, value, onchange) => h('select', { value, onchange: e => onchange && onchange(e.target.value) }, opts.map(([v, t]) => h('option', { value: v, selected: v === value }, t)));
  UI.msg = (kind, title, text) => h('div', { class: 'msg ' + kind }, title && h('strong', {}, title), text && h('p', {}, text));
  UI.verdict = (kind, title, text) => UI.msg(kind + ' verdict', title, text);
  UI.debounce = (fn, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms || 250); }; };
  /* tab strip with arrow keys */
  UI.tabs = (items, cur, pick, label) => {
    const el = h('div', { class: 'tabs', role: 'tablist', 'aria-label': label });
    items.forEach(([id, name]) => el.append(h('button', { type: 'button', role: 'tab', 'aria-selected': String(id === cur), tabindex: id === cur ? '0' : '-1', onclick: () => pick(id), 'data-id': id }, name)));
    el.addEventListener('keydown', e => { const d = { ArrowRight: 1, ArrowLeft: -1 }[e.key]; if (!d) return; const i = items.findIndex(x => x[0] === document.activeElement.dataset.id), n = items[(i + d + items.length) % items.length][0]; pick(n); setTimeout(() => { const b = document.querySelector(`[role=tab][data-id="${n}"]`); if (b) b.focus(); }); });
    return el;
  };
  UI.editor = (value, oninput, props) => {
    const el = h('textarea', { spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off', rows: 14, class: 'nowrap', ...props, value, oninput: e => oninput(e.target.value) });
    return el;
  };
  UI.lines = (rows) => h('div', { class: 'lines' }, rows.map(r => h('div', { class: 'line ' + (r.sev || '') }, h('code', {}, r.n && h('span', { class: 'n' }, r.n + ' '), r.code), h('div', {}, r.text.length ? r.text.map(t => h('p', {}, t)) : h('p', { class: 'dim' }, 'No note for this line yet.')))));
  UI.tree = (n) => h('ul', { class: 'tree' }, node(n));
  function node(n) { return h('li', {}, n.head || n.text, n.mean && h('span', { class: 'dim' }, n.mean.charAt(0).toUpperCase() + n.mean.slice(1)), n.kids && h('ul', { class: 'tree' }, n.kids.map(node))); }
  const COLS = { process: ['User', 'ParentImage', 'Image', 'CommandLine'], logon: ['EventID', 'TargetUserName', 'IpAddress', 'LogonType'], linux: ['User', 'SourceIp', 'Message'], web: ['c-ip', 'cs-method', 'cs-uri-stem', 'cs-uri-query', 'sc-status', 'cs-user-agent'] };
  UI.events = (key, events, hits, showNote) => {
    const cols = COLS[key] || [...new Set(events.flatMap(e => Object.keys(e)))].filter(k => k[0] !== '_').slice(0, 8), set = new Set((hits || []).map(e => e._id));
    return h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', { class: 'tight' }, 'Event'), h('th', { class: 'tight' }, 'Time'), cols.map(c => h('th', {}, c)), showNote && h('th', {}, 'What it is'))),
      h('tbody', {}, events.map(e => h('tr', { class: set.has(e._id) ? 'hit' : '' }, h('td', { class: 'tight mono' }, e._id, set.has(e._id) && ' match'), h('td', { class: 'tight mono' }, String(e._time || '').slice(11, 19)), cols.map(c => h('td', { class: 'mono' + (/CommandLine|Message|query/.test(c) ? ' long' : /Image|User$/.test(c) ? ' path' : '') }, e[c] === undefined ? '' : typeof e[c] === 'object' ? JSON.stringify(e[c]) : e[c])), showNote && h('td', { class: 'long' }, e._note || ''))))));
  };
  UI.save = (item) => { const lib = UI.store.get('library', []); lib.unshift({ id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6), at: new Date().toISOString(), ...item }); if (UI.store.set('library', lib)) { UI.toast('Saved to your library'); UI.nav(); } };
  UI.saveBox = (get) => { // a name box that appears when needed
    const box = h('span', { class: 'row' }), open = () => { const it = get(); if (!it || !it.text.trim()) return UI.toast('There is nothing to save yet.'); const inp = h('input', { type: 'text', value: it.name || '', 'aria-label': 'Name for the library', placeholder: 'Name' }); const go = () => { UI.save({ ...it, name: inp.value.trim() || 'Untitled' }); shut(); }; inp.addEventListener('keydown', e => { if (e.key === 'Enter') go(); if (e.key === 'Escape') shut(); }); UI.set(box, inp, h('button', { class: 'main', onclick: go }, 'Save'), h('button', { class: 'quiet', onclick: shut }, 'Cancel')); inp.focus(); inp.select(); };
    const shut = () => UI.set(box, h('button', { onclick: open }, 'Save to library')); shut(); return box;
  };
})(globalThis);
