(function (root) {
  const CF = root.CF, UI = CF.ui, { h, set } = UI;
  const st = { text: CF.SCRIPT_EXAMPLES[0].text, lang: 'auto', task: 'failed', a: 'powershell', b: 'python', vals: {} };
  const fst = { text: '' };
  UI.openScript = (text, lang) => { Object.assign(st, { text, lang: lang || 'auto' }); };
  UI.openFormat = (text) => { fst.text = text; };

  function explain(box) {
    const out = h('div', { class: 'stack', style: 'gap:18px' }), info = h('span', { class: 'small dim' });
    const run = () => {
      const t = st.text, lang = st.lang === 'auto' ? CF.detectScript(t) : st.lang; info.textContent = lang ? 'Reading this as ' + CF.SCRIPT_LANGS[lang] : '';
      if (!t.trim()) return set(out); if (!lang) return set(out, UI.msg('warn', 'The language could not be detected.', 'Choose it from the list.'));
      const r = CF.explainScript(lang, t), hi = r.risks.filter(x => x.sev === 'high').length, enc = /-e(?:nc|ncodedcommand|c)?\s+["']?[A-Za-z0-9+/=]{16,}|b64decode|frombase64string|base64\s+-d/i.test(t);
      set(out, h('section', { class: 'panel' }, h('h2', {}, 'Things to check'), r.risks.length ? [UI.msg(hi ? 'bad' : 'warn', hi ? `${hi} serious ${hi === 1 ? 'sign' : 'signs'} found. Do not run this until you understand every line.` : 'Some lines need a second look.'), h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, ['Level', 'Line', 'What', 'Why it matters', 'ATT&CK'].map(x => h('th', {}, x)))), h('tbody', {}, r.risks.map(x => h('tr', {}, h('td', { class: 'tight' }, h('span', { class: 'pill ' + x.sev }, x.sev)), h('td', { class: 'tight' }, x.line), h('td', {}, x.title), h('td', { class: 'long' }, x.why), h('td', { class: 'tight' }, h('a', { href: 'https://attack.mitre.org/techniques/' + x.id.replace('.', '/') + '/', target: '_blank', rel: 'noopener noreferrer' }, x.id))))))), enc && h('div', { class: 'row' }, h('button', { onclick: () => UI.toDecoder(t) }, 'Open the encoded part in the decoder'))] : UI.msg('info', 'No known warning signs were found.', 'This checks for common patterns only. It cannot prove that a script is safe.')), h('section', { class: 'panel' }, h('h2', {}, 'Line by line'), UI.lines(r.lines)));
    };
    const pick = UI.select([['auto', 'Detect language'], ...Object.entries(CF.SCRIPT_LANGS)], st.lang, v => { st.lang = v; run(); }); pick.setAttribute('aria-label', 'Language');
    const ex = UI.select([['', 'Load an example'], ...CF.SCRIPT_EXAMPLES.map((e, i) => [String(i), e.name])], '', v => { if (v === '') return; st.text = ed.value = CF.SCRIPT_EXAMPLES[v].text; st.lang = pick.value = 'auto'; ex.value = ''; run(); }); ex.setAttribute('aria-label', 'Examples');
    const ed = UI.editor(st.text, v => { st.text = v; later(); }, { rows: 12, 'aria-label': 'Your script' }), later = UI.debounce(run, 250);
    set(box, h('section', { class: 'panel' }, h('div', { class: 'row' }, pick, ex, UI.saveBox(() => ({ name: 'My script', kind: 'script', lang: st.lang === 'auto' ? CF.detectScript(st.text) || 'bash' : st.lang, text: st.text }))), ed, h('div', { class: 'row' }, info), h('p', { class: 'small dim' }, 'The script is only read. It is never run.')), out); run();
  }

  function build(box) {
    const k = CF.TASKS.find(t => t.id === st.task), vals = st.vals[k.id] = st.vals[k.id] || { ...k.params }, langs = Object.keys(k.code), out = h('div', { class: 'two' });
    if (!langs.includes(st.a)) st.a = langs[0]; if (!langs.includes(st.b) || st.b === st.a) st.b = langs.find(l => l !== st.a);
    const NAMES = { HOURS: 'Hours to look back', FILE: 'Log file', TOP: 'How many to show', FOLDER: 'Folder', HASH: 'Hash', LIST: 'List of indicators', FIELD: 'Field name', VALUE: 'Value' };
    // numbers stay numbers, and quotes cannot break out of the string they sit in
    const fill = (l) => k.code[l].replace(/\{\{(\w+)\}\}/g, (m, p) => { const v = String(vals[p] || '').trim() || k.params[p]; if (/^(HOURS|TOP)$/.test(p)) return /^\d+$/.test(v) ? v : k.params[p]; return l === 'python' ? v.replace(/\\/g, '\\\\').replace(/"/g, '\\"') : l === 'powershell' ? v.replace(/'/g, "''") : l === 'perl' ? v.replace(/\\/g, '\\\\').replace(/'/g, "\\'") : v.replace(/'/g, "'\\''"); });
    const side = (key) => { const l = st[key], code = fill(l); return h('section', { class: 'panel' }, h('div', { class: 'row between' }, UI.select(langs.map(x => [x, CF.SCRIPT_LANGS[x]]), l, v => { const o = key === 'a' ? 'b' : 'a'; if (st[o] === v) st[o] = l; st[key] = v; draw(); }), h('span', { class: 'row' }, UI.saveBox(() => ({ name: k.name, kind: 'script', lang: l, text: code })), h('button', { class: 'quiet', onclick: () => { UI.openScript(code, l); location.hash = '#scripts/explain'; } }, 'Explain it'))), UI.code(code)); };
    const draw = () => set(out, side('a'), side('b'));
    set(box, h('section', { class: 'panel' }, h('div', { class: 'row' }, UI.field('Task', UI.select(CF.TASKS.map(t => [t.id, t.name]), st.task, v => { st.task = v; build(box); })), Object.keys(k.params).map(p => UI.field(NAMES[p], h('input', { type: 'text', value: vals[p], oninput: e => { vals[p] = e.target.value; draw(); } })))), h('p', {}, k.what), k.note && h('p', { class: 'small dim' }, k.note)), out); draw();
  }
  function compare(box) { set(box, h('section', { class: 'panel' }, h('p', {}, 'The same small job in three languages. If you know one, you can learn the others from it.'), UI.sheet(['Job', 'PowerShell', 'Python', 'Bash'], CF.CHEAT_SCRIPT))); }

  UI.pages.scripts = (main, sub) => {
    const T = { explain: ['Explain a script', explain], build: ['Build a script', build], compare: ['Compare languages', compare] }; if (!T[sub]) sub = 'explain';
    const box = h('div', { class: 'stack', style: 'gap:18px' });
    set(main, UI.head('Scripts', 'Read, check and build PowerShell, Python, Bash and Perl. Batch files can be read too.'), UI.tabs(Object.entries(T).map(([k, v]) => [k, v[0]]), sub, k => { location.hash = '#scripts/' + k; }, 'Script tools'), box); T[sub][1](box);
  };

  UI.formatResult = (c) => !c ? h('p', { class: 'dim' }, 'Paste a file to check it.') : [h('div', { class: 'row' }, h('h2', {}, c.kind)), c.ok ? UI.msg('ok', c.issues.length ? 'It is valid, with a few suggestions.' : 'No mistakes were found.') : UI.msg('bad', (n => n === 1 ? '1 mistake to fix' : `${n} mistakes to fix`)(c.issues.filter(i => i.sev === 'error').length)), c.issues.length > 0 && h('ul', { class: 'notes' }, c.issues.map(i => h('li', {}, h('span', { class: 'pill ' + i.sev }, i.line ? 'Line ' + i.line : { error: 'Error', warn: 'Check', info: 'Tip' }[i.sev]), h('span', {}, i.text, i.fix && h('span', { class: 'dim' }, ' ' + i.fix)))))];
  const FEX = [['Sigma rule', () => CF.EXAMPLES[0].text], ...CF.PRACTICE.filter(p => p.kind === 'fix').map(p => [p.title.replace('Repair a', 'Broken') , () => p.text])];
  UI.pages.formats = (main) => {
    const out = h('section', { class: 'panel' }), run = () => set(out, UI.formatResult(CF.checkFormat(fst.text)));
    if (!fst.text) fst.text = FEX[2][1]();
    const ed = UI.editor(fst.text, v => { fst.text = v; later(); }, { rows: 20, 'aria-label': 'YAML or XML' }), later = UI.debounce(run, 250), ex = UI.select([['', 'Load an example'], ...FEX.map((e, i) => [String(i), e[0]])], '', v => { if (v === '') return; fst.text = ed.value = FEX[v][1](); ex.value = ''; run(); }); ex.setAttribute('aria-label', 'Examples');
    set(main, UI.head('YAML and XML checker', 'Finds mistakes and says how to fix them. It knows Sigma rules, Wazuh rules and Sysmon configs.'), h('div', { class: 'two' }, h('section', { class: 'panel' }, h('div', { class: 'row' }, ex), ed), out)); run();
  };
})(globalThis);
