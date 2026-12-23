(function (root) {
  const CF = root.CF, UI = CF.ui, { h, set } = UI;
  const st = { text: CF.EXAMPLES.find(e => e.lang === CF.HOME).text, lang: 'auto', out: 'spl', view: 'notes', data: null, custom: '' };
  UI.openRule = (text, lang) => { Object.assign(st, { text, lang: lang || 'auto', data: null }); };

  function parseCustom(text, lang, cat) {
    text = text.trim(); if (!text) return [];
    let a; try { a = JSON.parse(text); a = Array.isArray(a) ? a : [a]; } catch (e) { a = text.split('\n').filter(l => l.trim()).map((l, i) => { try { return JSON.parse(l); } catch (x) { throw new Error(`Line ${i + 1} is not valid JSON.`); } }); }
    const flat = (o, p, out) => { Object.entries(o).forEach(([k, v]) => { if (v && typeof v === 'object' && !Array.isArray(v)) flat(v, p + k + '.', out); else out[p + k] = v; }); return out; };
    return a.map((o, i) => { const f = flat(o, '', {}), e = {}; Object.entries(f).forEach(([k, v]) => { const m = ['spl', 'kql', 'eql'].map(l => CF.fields.fromLang(l, cat, k)).find(x => x.ok && !x.short); e[k] = v; if (m) e[m.f] = v; }); e._id = 'E' + (i + 1); e._time = f['@timestamp'] || f._time || f.TimeGenerated || f.Timestamp || ''; return e; });
  }

  UI.pages.convert = (main) => {
    const srcTabs = h('div'), outBox = h('div', { class: 'stack' }), more = h('div', { class: 'panel' }), info = h('div', { class: 'small dim' });
    let rule = null, lang = null;
    const ed = UI.editor(st.text, v => { st.text = v; later(); }, { rows: 20, 'aria-label': 'Your rule or query' });
    const pickLang = UI.select([['auto', 'Detect language'], ...Object.entries(CF.LANGS).map(([k, l]) => [k, l.name])], st.lang, v => { st.lang = v; run(); });
    const ex = UI.select([['', 'Load an example'], ...CF.EXAMPLES.map((e, i) => [String(i), `${e.name} (${CF.LANGS[e.lang].name})`, e.lang]).sort((a, b) => (b[2] === CF.HOME) - (a[2] === CF.HOME))], '', v => { if (v === '') return; st.text = ed.value = CF.EXAMPLES[v].text; st.lang = pickLang.value = 'auto'; st.data = null; ex.value = ''; run(); });
    pickLang.setAttribute('aria-label', 'Language'); ex.setAttribute('aria-label', 'Examples');

    function run() {
      rule = null; lang = st.lang === 'auto' ? CF.detectLang(st.text) : st.lang; info.textContent = '';
      if (!st.text.trim()) { set(outBox, h('p', { class: 'dim' }, 'Paste a rule on the left, or load an example.')); set(more); more.hidden = true; return; }
      if (!lang) { set(outBox, UI.msg('warn', 'The language could not be detected.', 'Choose it from the list above the box.')); more.hidden = true; return; }
      if (st.out === lang) st.out = [CF.HOME, ...Object.keys(CF.LANGS)].find(k => k !== lang);
      let err = null;
      try { rule = CF.parseRule(lang, st.text); } catch (e) { err = e; if (!(e instanceof CF.model.RuleError)) console.error(e); }
      info.textContent = `Reading this as ${CF.LANGS[lang].name}${rule && rule.category ? ', ' + CF.fields.CATS[rule.category].label.toLowerCase() : ''}`;
      if (err) { set(outBox, UI.msg('bad', err instanceof CF.model.RuleError ? err.message : 'This rule could not be read.', err.hint || 'Check the brackets and quotes.')); st.view = 'explain'; }
      else drawOut();
      more.hidden = false; drawMore();
    }
    let notes = [];
    function drawOut() {
      const items = Object.entries(CF.LANGS).filter(([k]) => k !== lang).map(([k, l]) => [k, l.name]); let r, e;
      try { r = CF.convert(rule, st.out); } catch (x) { e = x; }
      notes = [...rule.notes, ...(r ? r.notes : [])];
      set(outBox, UI.tabs(items, st.out, v => { st.out = v; drawOut(); drawMore(); }, 'Convert to'), h('p', { class: 'small dim' }, 'For ' + CF.LANGS[st.out].by), e ? UI.msg('bad', e.message, e.hint) : [UI.code(r.text), h('div', { class: 'row' }, UI.saveBox(() => ({ name: rule.title || CF.LANGS[st.out].name + ' rule', kind: 'rule', lang: st.out, text: r.text })), h('button', { class: 'quiet', onclick: () => { ed.value = st.text = r.text; st.lang = pickLang.value = st.out; run(); } }, 'Use this as the input'))]);
    }
    function drawMore() {
      if (!rule) notes = [];
      const w = notes.filter(n => n.level === 'warn').length, body = h('div', { class: 'stack' });
      set(more, UI.tabs([['notes', `Check before using${w ? ` (${w})` : ''}`], ['explain', 'Explanation'], ['test', 'Test on sample logs'], ['attack', 'ATT&CK']], st.view, v => { st.view = v; drawMore(); }, 'About this rule'), body);
      if (!rule && st.view !== 'explain') return set(body, h('p', { class: 'dim' }, 'Fix the rule first.'));
      if (st.view === 'notes') return set(body, notes.length ? h('ul', { class: 'notes' }, [...notes].sort((a, b) => (a.level === 'warn' ? 0 : 1) - (b.level === 'warn' ? 0 : 1)).map(n => h('li', {}, h('span', { class: 'pill ' + (n.level === 'warn' ? 'warn' : '') }, n.level === 'warn' ? 'Check' : 'Note'), h('span', {}, n.text)))) : h('p', {}, 'Nothing was lost in this conversion.'), h('p', { class: 'small dim' }, 'Field names differ between companies. Always run a converted rule on real logs before you rely on it.'));
      if (st.view === 'explain') { const x = CF.explainRule(lang, st.text, rule); return set(body, x.logic && [h('h2', {}, 'In plain English'), h('p', {}, `Look in ${x.where ? 'the ' + x.where.toLowerCase().replace('windows', 'Windows').replace('linux', 'Linux').replace('powershell', 'PowerShell').replace('dns', 'DNS').replace('dll', 'DLL') + (/log/i.test(x.where) ? '' : ' events') : 'the logs'} for this:`), UI.tree(x.logic), x.agg && h('p', {}, x.agg)], h('h2', {}, 'Step by step'), UI.lines(x.steps.map(s => ({ code: s.code, text: s.text ? [s.text] : [] })))); }
      if (st.view === 'attack') { const a = CF.attack(rule); return set(body, a.length ? h('ul', { class: 'notes' }, a.map(t => h('li', {}, h('span', { class: 'pill ' + (t.sure ? 'ok' : '') }, t.sure ? 'Tagged' : 'Likely'), h('span', {}, h('a', { href: t.url, target: '_blank', rel: 'noopener noreferrer' }, t.id), ' ' + t.name)))) : h('p', {}, 'No technique was recognised. Look for one at attack.mitre.org.'), h('p', { class: 'small dim' }, '"Likely" is a guess from words in the rule. Read the technique page before you add the tag.')); }
      // test
      const keys = Object.entries(CF.DATASETS), auto = (keys.find(([, d]) => d.category === rule.category) || [null])[0], key = st.data || auto || 'custom', res = h('div', { class: 'stack' });
      const show = () => {
        let ev; try { ev = key === 'custom' ? parseCustom(st.custom, lang, rule.category) : CF.DATASETS[key].events; } catch (e) { return set(res, UI.msg('bad', e.message, 'Paste a JSON list, or one JSON object on each line.')); }
        if (!ev.length) return set(res, h('p', { class: 'dim' }, 'Paste a few events to test.'));
        let r; try { r = CF.runRule(rule, ev); } catch (e) { return set(res, UI.msg('bad', 'The regex in this rule could not be tested here.', e.message)); }
        set(res, UI.msg(r.fired ? 'warn' : 'info', r.fired ? `The rule fires. It matches ${r.hits.length} of ${ev.length} events.` : `The rule does not fire on these ${ev.length} events.`, r.groups && r.groups.length ? 'Counted: ' + r.groups.map(g => `${g.key} = ${g.n}`).join(', ') : key !== 'custom' && CF.DATASETS[key].category !== rule.category ? 'These logs are a different kind from the ones this rule looks at.' : ''), UI.events(key, ev, r.hits, key !== 'custom'));
      };
      set(body, h('div', { class: 'row' }, UI.field('Sample logs', UI.select([...keys.map(([k, d]) => [k, d.name]), ['custom', 'My own events (JSON)']], key, v => { st.data = v; drawMore(); }))), key === 'custom' && UI.editor(st.custom, v => { st.custom = v; show(); }, { rows: 6, 'aria-label': 'Your events as JSON', placeholder: '{"Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd.exe /c whoami"}' }), res); show();
    }
    const later = UI.debounce(run, 300);
    set(main, UI.head('Convert and explain', 'Paste a Sigma, SPL, KQL or EQL rule. You get the other three languages, an explanation and a test.'),
      h('div', { class: 'two' }, h('section', { class: 'panel' }, h('div', { class: 'row' }, pickLang, ex), ed, h('div', { class: 'row between' }, info, h('button', { class: 'quiet', onclick: () => { ed.value = st.text = ''; run(); ed.focus(); } }, 'Clear'))), h('section', { class: 'panel' }, outBox)), more);
    run();
  };
})(globalThis);
