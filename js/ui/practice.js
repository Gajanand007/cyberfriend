(function (root) {
  const CF = root.CF, UI = CF.ui, { h, set } = UI;
  const LV = ['', 'Easy', 'Medium', 'Hard'], done = () => UI.store.get('done', {}); let topic = 'All'; const drafts = {};
  const TOPICS = [...new Set(['All', 'Python', 'Bash', 'PowerShell', ...CF.PRACTICE.map(p => p.topic)])];
  UI.practiceCount = () => { const d = done(); return `${CF.PRACTICE.filter(p => d[p.id]).length}/${CF.PRACTICE.length}`; };
  const win = (p) => { const d = done(); if (!d[p.id]) { d[p.id] = new Date().toISOString(); UI.store.set('done', d); UI.nav(); } };

  function list(main) {
    const d = done(), n = CF.PRACTICE.filter(p => d[p.id]).length, shown = CF.PRACTICE.filter(p => topic === 'All' || p.topic === topic).sort((a, b) => a.level - b.level), left = shown.filter(p => !d[p.id]);
    const reset = h('span'); const ask = () => set(reset, h('span', { class: 'small' }, 'Clear all progress? '), h('button', { onclick: () => { UI.store.set('done', {}); UI.nav(); list(main); } }, 'Yes, clear it'), h('button', { class: 'quiet', onclick: idle }, 'Keep it')), idle = () => set(reset, n > 0 && h('button', { class: 'quiet', onclick: ask }, 'Start over')); idle();
    set(main, UI.head('Practice', 'Short challenges for a security analyst. Your code and queries are really run, on sample data, so any correct way of writing them counts.'), h('section', { class: 'panel' }, h('div', { class: 'row between' }, h('h2', {}, `${n} of ${CF.PRACTICE.length} solved`), h('div', { class: 'row' }, left.length > 0 && h('button', { class: 'main', onclick: () => { location.hash = '#practice/' + left[0].id; } }, n ? 'Continue' : 'Start'), reset)), h('div', { class: 'bar', role: 'progressbar', 'aria-valuenow': n, 'aria-valuemin': 0, 'aria-valuemax': CF.PRACTICE.length, 'aria-label': 'Solved' }, h('i', { style: `width:${n / CF.PRACTICE.length * 100}%` }))),
      UI.tabs(TOPICS.map(t => { const l = CF.PRACTICE.filter(p => t === 'All' || p.topic === t); return [t, `${t} ${l.filter(p => d[p.id]).length}/${l.length}`]; }), topic, t => { topic = t; list(main); }, 'Topics'), h('div', { class: 'cards' }, shown.map(p => h('button', { onclick: () => { location.hash = '#practice/' + p.id; } }, h('span', { class: 'tick', 'aria-label': d[p.id] ? 'Solved' : 'Not solved yet' }, d[p.id] ? '\u2713' : ''), h('span', {}, p.title), h('span', { class: 'small dim' }, `${p.topic}, ${LV[p.level].toLowerCase()}`)))));
  }

  function one(main, p) {
    const fb = h('div', { class: 'stack', 'aria-live': 'polite' }), body = h('div', { class: 'stack' }), dr = drafts[p.id] = drafts[p.id] || {};
    const order = CF.PRACTICE.filter(x => topic === 'All' || x.topic === topic).sort((a, b) => a.level - b.level), nx = order[order.indexOf(p) + 1];
    const next = () => h('div', { class: 'row' }, nx ? h('button', { class: 'main', onclick: () => { location.hash = '#practice/' + nx.id; } }, 'Next challenge') : h('button', { class: 'main', onclick: () => { location.hash = '#practice'; } }, 'Back to the list'));
    const right = (extra) => { win(p); set(fb, UI.msg('ok', 'Correct.', p.why), extra, next()); };
    const help = (show) => { const box = h('div', { class: 'stack' }); return [h('div', { class: 'row' }, p.hint && h('button', { class: 'quiet', onclick: () => set(box, UI.msg('info', 'Hint', p.hint)) }, 'Hint'), show && h('button', { class: 'quiet', onclick: () => set(box, show(), h('p', {}, p.why)) }, 'Show the answer')), box]; };
    const K = {
      code() {
        const names = { python: 'Python', bash: 'Bash', powershell: 'PowerShell' }, term = h('div', { class: 'stack' }), view = h('div', { class: 'stack' }), W = CF.LAB[0]; let turn = 0, solved = false, loud = null;
        const text = (f) => f[0] === '/' ? W.linux[f] : W.linux['/home/analyst/' + f];
        const all = Object.keys(W.linux).filter(f => f.startsWith('/home/') && !/hidden/.test(f)).map(f => f.slice(14)), show = (f) => set(view, h('h3', {}, f), UI.code(text(f).replace(/\n$/, '')));
        const filePick = UI.select([['', 'Look at another file'], ...all.filter(f => !p.files.includes(f)).map(f => [f, f])], '', v => { if (v) show(v); }); filePick.setAttribute('aria-label', 'Look at another file');
        const output = (t) => set(term, t ? [h('h3', {}, 'Output'), h('pre', { class: 'term' }, t.length > 6000 ? t.slice(0, 6000) + '\n...' : t)] : null);
        /* quiet: checking while the person types, so only a right answer is announced */
        const check = async (quiet) => {
          const code = ed.value; if (quiet && (solved || loud === code)) return; const me = ++turn; if (!quiet) loud = code; if (!quiet) set(fb, h('p', { class: 'dim' }, p.lang === 'python' && !check.ran ? 'Starting Python. The first time takes a few seconds.' : 'Checking...'));
          let r; try { r = await CF.gradeCode(p, code); check.ran = true; } catch (e) { r = { state: 'broken', text: e.message, out: '' }; } if (me !== turn) return;
          if (r.state === 'right') { solved = true; output(r.out); win(p); return set(fb, UI.msg('ok', 'Right.', p.why), h('details', {}, h('summary', {}, 'Other ways to write it'), h('div', { class: 'stack' }, [p.solution, ...p.alt].filter(c => c.trim() !== code.trim()).slice(0, 3).map(UI.code))), next()); }
          if (quiet) return; solved = false; output(r.out);
          set(fb, r.state === 'wrong' ? UI.msg('bad', 'Wrong.', r.text) : r.state === 'unknown' ? UI.msg('warn', 'This could not be checked.', r.text) : r.state === 'broken' ? UI.msg('bad', 'The practice window had a problem.', r.text) : UI.msg('bad', 'Wrong. It stopped with an error.', r.text), p.hint && h('div', { class: 'row' }, h('button', { onclick: (e) => { e.target.replaceWith(UI.msg('info', 'Hint', p.hint)); } }, 'Show a hint')));
        };
        const typed = UI.debounce(() => check(true), 900);
        const ed = UI.editor(dr.t || '', v => { dr.t = v; solved = false; loud = null; turn++; if (v.trim()) typed(); }, { rows: p.rows || (p.solution.split('\n').length > 3 ? 7 : 4), 'aria-label': 'Your answer', placeholder: 'Type or paste your answer here' });
        ed.addEventListener('paste', () => setTimeout(() => check(false), 0));
        ed.addEventListener('keydown', e => {
          if (e.key === 'Enter' && (e.ctrlKey || e.metaKey || (p.lang !== 'python' && !e.shiftKey && !ed.value.includes('\n') && p.solution.indexOf('\n') < 0))) { e.preventDefault(); check(false); }
          else if (e.key === 'Enter' && !e.shiftKey) { const s = ed.selectionStart, line = ed.value.slice(0, s).split('\n').pop(), ind = /^\s*/.exec(line)[0] + (/[:{]\s*$/.test(line) ? '    ' : ''); if (ind) { e.preventDefault(); ed.setRangeText('\n' + ind, s, ed.selectionEnd, 'end'); dr.t = ed.value; } }
        });
        if (p.lang !== 'powershell') CF.warmUp(p.lang).catch(() => {});
        if (p.files.length) show(p.files[0]);
        return [ed, h('div', { class: 'row' }, h('button', { class: 'main', onclick: () => check(false) }, 'Check'), h('span', { class: 'small dim' }, 'It also checks as soon as you paste. Ctrl+Enter works too.')), help(() => UI.code(p.solution)), fb, term,
          h('h2', {}, 'Files you can use'), h('div', { class: 'row' }, p.files.map(f => h('button', { onclick: () => show(f) }, f)), filePick), view,
          h('p', { class: 'small dim' }, p.lang === 'powershell' ? 'This is a small copy of PowerShell with a pretend Windows computer. It is 20 December 2026, 12:00 there. Nothing touches your own computer.' : `This runs ${names[p.lang]} inside a closed box, with pretend files. Nothing touches your own computer.`)];
      },
      query() {
        const ds = CF.DATASETS[p.data]; dr.lang = dr.lang || (p.langs.includes(CF.HOME) ? CF.HOME : p.langs[0]); dr.t = dr.t || {}; const table = h('div'), start = { spl: 'index=win ', kql: CF.fields.CATS[ds.category].kql + '\n| where ', eql: CF.fields.CATS[ds.category].eql + ' where ', sigma: `title: My rule\nlogsource:\n${ds.category === 'security' ? '    product: windows\n    service: security' : ds.category === 'linux_auth' ? '    product: linux\n    service: auth' : ds.category === 'webserver' ? '    category: webserver' : '    category: process_creation\n    product: windows'}\ndetection:\n    selection:\n        \n    condition: selection\n` };
        const ed = UI.editor(dr.t[dr.lang] ?? start[dr.lang], v => { dr.t[dr.lang] = v; }, { rows: 8, 'aria-label': 'Your query' }), fields = h('p', { class: 'small dim' });
        const names = () => { const map = CF.fields.CATS[ds.category].rows.filter(r => r[0] in ds.events[0]); fields.textContent = `Field names in ${CF.LANGS[dr.lang].name}: ` + map.map(r => CF.fields.toLang(dr.lang, ds.category, r[0]).name).join(', '); }; names();
        const check = () => {
          let r, res; try { r = CF.parseRule(dr.lang, ed.value); if (!r.category) r.category = ds.category; res = CF.runRule(r, ds.events); } catch (e) { return set(fb, UI.msg('bad', e instanceof CF.model.RuleError ? e.message : 'The query could not be read.', e.hint)); }
          const want = ds.events.filter(p.expect), miss = want.filter(e => !res.hits.includes(e)), extra = res.hits.filter(e => !want.includes(e)); set(table, UI.events(p.data, ds.events, res.hits));
          if (r.category !== ds.category) return set(fb, UI.msg('warn', `This query looks at ${CF.fields.CATS[r.category].label}, but the task uses ${ds.name}.`, 'Check the table, source or category.'));
          if (!miss.length && !extra.length) { if (p.needAgg && !r.agg) return set(fb, UI.msg('warn', 'It finds the right events here, but it does not count.', 'With other logs it would miss the attack or raise false alarms. Add the counting step.')); const other = Object.keys(CF.LANGS).filter(l => l !== dr.lang); return right([h('h3', {}, 'Your answer in the other languages'), other.map(l => { try { return h('div', { class: 'stack' }, h('p', { class: 'small dim' }, CF.LANGS[l].name), UI.code(CF.convert(r, l).text)); } catch (e) { return null; } })]); }
          set(fb, UI.msg('warn', 'Not yet.', [miss.length && `It missed ${miss.length} event${miss.length > 1 ? 's' : ''} it should find (${miss.slice(0, 4).map(e => e._id).join(', ')}).`, extra.length && `It also matched ${extra.length} event${extra.length > 1 ? 's' : ''} it should not (${extra.slice(0, 4).map(e => e._id).join(', ')}).`].filter(Boolean).join(' ')));
        };
        const pick = UI.select(p.langs.map(l => [l, CF.LANGS[l].name]), dr.lang, v => { dr.lang = v; ed.value = dr.t[v] ?? start[v]; names(); set(fb); });
        ed.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) check(); });
        set(table, UI.events(p.data, ds.events)); const sol = () => { const l = p.solution[dr.lang] ? dr.lang : Object.keys(p.solution)[0]; return UI.code(p.solution[dr.lang] || CF.convert(CF.parseRule(l, p.solution[l]), dr.lang).text); };
        return [UI.field('Language', pick), ed, fields, h('div', { class: 'row' }, h('button', { class: 'main', onclick: check }, 'Check'), h('span', { class: 'small dim' }, 'or press Ctrl+Enter')), help(sol), fb, h('h2', {}, 'Sample logs: ' + ds.name.toLowerCase().replace('windows', 'Windows').replace('linux', 'Linux')), table];
      },
      regex() {
        const rows = h('div'), inp = h('input', { type: 'text', class: 'mono', spellcheck: 'false', autocapitalize: 'off', value: dr.t || '', oninput: e => { dr.t = e.target.value; test(); } }); let turn = 0;
        const test = async () => {
          const me = ++turn, all = [...p.yes.map(s => [s, true]), ...p.no.map(s => [s, false])], v = inp.value; let ok = !!v, r = all.map(() => null), err;
          if (v) for (let i = 0; i < all.length; i++) { try { const m = await CF.matchSafe(v, '', all[i][0]); r[i] = m[0] || false; } catch (e) { err = e; break; } } if (me !== turn) return;
          let grp = true; if (p.group && v && !err) Object.entries(p.group).forEach(([g, vals]) => vals.forEach((x, i) => { if (!r[i] || !r[i].named || r[i].named[g] !== x) grp = false; }));
          set(rows, h('div', { class: 'scroll' }, h('table', {}, h('tbody', {}, all.map(([s, want], i) => { const good = !!r[i] === want; if (!good) ok = false; const m = r[i]; return h('tr', {}, h('td', { class: 'tight' }, h('span', { class: 'pill ' + (v && !err ? good ? 'ok' : 'bad' : '') }, want ? 'Must match' : 'Must not')), h('td', { class: 'mono long' }, m && m.text ? [s.slice(0, m.at), h('mark', {}, m.text), s.slice(m.at + m.text.length)] : s)); })))));
          if (err) return set(fb, UI.msg('bad', 'This pattern does not work.', err.message)); if (ok && grp) return right(); set(fb, ok && !grp && UI.msg('warn', 'The lines match, but the group is not right yet.', `Save the value in a group named ${Object.keys(p.group)[0]}.`));
        }; test();
        return [UI.field('Your pattern (checked as you type)', inp), rows, help(() => UI.code(p.solution)), fb];
      },
      decode() {
        const inp = h('input', { type: 'text', class: 'mono', spellcheck: 'false', autocapitalize: 'off', value: dr.t || '', oninput: e => { dr.t = e.target.value; } }), norm = (s) => s.trim().replace(/\s+/g, ' ').replace(/[\u2018\u2019]/g, "'").toLowerCase(), check = () => p.answer.some(a => norm(a) === norm(inp.value)) ? right() : set(fb, UI.msg('warn', 'Not yet.', 'Compare it with the decoded text, letter by letter.'));
        inp.addEventListener('keydown', e => { if (e.key === 'Enter') check(); });
        return [UI.code(p.text), h('div', { class: 'row' }, h('button', { class: 'quiet', onclick: () => UI.toDecoder(p.text) }, 'Open in the decoder')), UI.field('Your answer', inp), h('div', { class: 'row' }, h('button', { class: 'main', onclick: check }, 'Check')), help(() => UI.code(p.answer[0])), fb];
      },
      fix() {
        const out = h('div', { class: 'stack' }), check = (v) => { const c = CF.checkFormat(v); set(out, UI.formatResult(c)); if (c && c.ok && c.kind.includes(p.must)) { set(fb); right(); } else set(fb, c && c.ok && UI.msg('warn', 'It is valid, but it is no longer the same kind of file.', 'Repair the original instead of replacing it.')); }, later = UI.debounce(check, 250); dr.t = dr.t ?? p.text;
        const ed = UI.editor(dr.t, v => { dr.t = v; later(v); }, { rows: 14, 'aria-label': 'File to repair' }); check(dr.t);
        return [h('div', { class: 'two' }, h('div', { class: 'stack' }, ed, h('div', { class: 'row' }, h('button', { class: 'quiet', onclick: () => { ed.value = dr.t = p.text; check(p.text); } }, 'Put the broken version back'))), out), help(), fb];
      },
      spot() { return pickOne(p.text.split('\n').map((l, i) => `${i + 1}  ${l}`), p.answer - 1, 'choices code'); },
      quiz() { return pickOne(p.options, p.answer, 'choices'); }
    };
    function pickOne(opts, ans, cls) { const bs = opts.map((o, i) => h('button', { onclick: () => { if (i === ans) { bs.forEach(b => { b.disabled = true; }); bs[i].classList.add('right'); right(); } else { bs[i].classList.add('wrong'); bs[i].disabled = true; set(fb, UI.msg('warn', 'Not that one. Try again.')); } } }, o)); return [h('div', { class: cls }, bs), fb]; }
    set(body, K[p.kind]());
    set(main, h('div', {}, h('a', { href: '#practice' }, 'All challenges')), UI.head(p.title, p.ask), h('section', { class: 'panel' }, h('div', { class: 'row' }, h('span', { class: 'pill' }, p.topic), h('span', { class: 'small dim' }, LV[p.level]), done()[p.id] && h('span', { class: 'pill ok' }, 'Solved')), body));
  }
  UI.pages.practice = (main, sub) => { const p = CF.PRACTICE.find(x => x.id === sub); if (p) one(main, p); else list(main); };
})(globalThis);
