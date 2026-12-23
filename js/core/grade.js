/* Decides whether a practice answer is right by running it next to the model answer on two pretend computers */
(function (root) {
  const CF = root.CF, PS = () => CF.posh, HOME = '/home/analyst/';
  const lines = (s) => String(s || '').replace(/\r/g, '').split('\n').map(l => l.replace(/\s+/g, ' ').trim()).filter(Boolean);
  const path = (l, base) => { l = l.replace(/^C:\\Users\\analyst\\/i, '').replace(/^\/home\/analyst\//, '').replace(/^\.[\\/]/, ''); return base ? l.split(/[\\/]/).pop() : l; };
  const words = (l) => l.replace(/[^\w.\-/ ]+/g, ' ').split(/\s+/).map(w => w.replace(/^[.:]+|[.:]+$/g, '')).filter(Boolean).sort().join(' ');
  const nums = (s) => (String(s).match(/(?<![\w.:\-/])\d+(?:\.\d+)?(?![\w:\-/]|\.\d)/g) || []).map(Number);

  async function run(p, code, w) {
    if (p.lang === 'powershell') return PS().run(code, w.win);
    const r = await CF.runCode(p.lang, { code: p.lang === 'python' && p.call ? code + '\n' + p.call : code, files: w.linux, commands: w.commands }); return { ...r, fatal: p.lang === 'python' ? !!r.err : r.stopped };
  }
  const out = (w) => w.length > 90 ? w.slice(0, 87) + '...' : w;
  function rows(p, r) { // PowerShell objects -> comparable text
    const { getProp, str, Obj, Hash } = PS(); let bad = null;
    const list = r.items.map(o => { if (!(o instanceof Obj || o instanceof Hash) || o.type === 'MatchInfo') { if (p.props.length > 1 || typeof o === 'object') bad = bad || 'shape'; return path(str(o), true).toLowerCase(); } const v = p.props.map(k => getProp(o, k)); if (v.some(x => x === null)) bad = bad || 'missing'; return v.map(str).join(' | ').toLowerCase(); });
    // printed text is fine too, if it is exactly the values
    if (!r.items.length && r.out && p.props.length === 1) return { list: lines(r.out).map(l => path(l, true).toLowerCase()), bad: null };
    return { list, bad };
  }
  function diff(want, got, order) {
    const w = [...want], extra = []; got.forEach(g => { const i = w.indexOf(g); if (i >= 0) w.splice(i, 1); else extra.push(g); });
    if (!w.length && !extra.length) return order && want.some((x, i) => x !== got[i]) ? 'You have the right results, but in a different order.' : null;
    if (!got.length) return 'There is no output yet.';
    const n = (k) => k === 1 ? '1 result' : `${k} results`;
    return [w.length && `${n(w.length)} missing${w.length < want.length ? ', for example: ' + out(w[0]) : ''}.`, extra.length && `${n(extra.length)} should not be there, for example: ${out(extra[0])}.`].filter(Boolean).join(' ');
  }
  /* returns null when right, or a sentence that says what differs */
  function judge(p, w, want, got) {
    const G = (r) => lines(r.out).map(l => path(l, p.base));
    switch (p.check) {
      case 'number': { const a = PS() && got.items && got.items.length === 1 && got.items[0] && got.items[0].type === 'Measure' ? [got.items[0].p.Count] : nums(got.out), b = nums(want.out)[0]; if (!a.length) return got.out.trim() ? 'The output has no number of its own. Print only the count.' : 'There is no output yet.'; if (new Set(a).size > 1) return 'There is more than one number. Print only the count.'; return a[0] === b ? null : `Your number is ${a[0]}, which is not right.`; }
      case 'has': { const t = got.out.toLowerCase(); if (!t.trim()) return 'There is no output yet.'; const m = p.must(w).find(x => !t.includes(x.toLowerCase())), n = p.not && p.not(w).find(x => t.includes(x.toLowerCase())); return m ? 'The output does not show everything that was asked for.' : n ? `It shows too much. For example, "${n}" should not be there.` : null; }
      case 'word': { const f = (r) => p.words.filter(x => new RegExp('\\b' + x + '\\b', 'i').test(r.out)), a = f(got), b = f(want); return a.length !== 1 ? a.length ? 'It prints both words. Print only one.' : `It should print ${p.words.join(' or ')}.` : a[0] === b[0] ? null : `It printed ${a[0]}, but the answer is ${b[0]}. Check the count and the comparison.`; }
      case 'mode': { const m = got.files[p.target].mode; return m[2] === '7' || (parseInt(m[2], 8) & 2) ? 'It runs, but now everyone can change the file. Give fewer rights.' : parseInt(m[0], 8) & 1 ? null : 'The file still cannot be run.'; }
      case 'file': { const f = got.files[HOME + p.target] || got.files[p.target], g = want.files[HOME + p.target]; return !f ? `The file ${p.target} was not created.` : diff(lines(g.text), lines(f.text)); }
      case 'rows': { const a = rows(p, got), b = rows(p, want); if (a.bad === 'shape' && p.props.length > 1) return `The result needs the columns ${p.props.join(' and ')}.`; if (a.bad === 'missing' && p.alsoCount && got.items.length === want.items.length && got.items.every((o, i) => ['Id', 'TimeCreated'].every(k => PS().str(PS().getProp(o, k)) === PS().str(PS().getProp(want.items[i], k))))) return null; if (a.bad === 'missing') return `The result has no ${p.props.join(' and ')}. Keep that property, so the answer can be checked.`; return diff(b.list, a.list, p.ordered); }
      default: { let a = G(got), b = G(want); if (p.loose === 'numbered' && a.length && a.every(l => /^\d+:/.test(l))) a = a.map(l => l.replace(/^\d+:/, '')); if (p.words === true) { a = a.map(words); b = b.map(words); } return diff(b, a, p.check === 'lines'); }
    }
  }
  /* -> { state: 'right' | 'wrong' | 'error' | 'unknown', text, out } */
  CF.gradeCode = async (p, code) => {
    if (!code.trim()) return { state: 'error', text: 'Write or paste an answer first.', out: '' };
    let first = null;
    for (const [i, w] of CF.LAB.entries()) {
      const got = await run(p, code, w), want = await run(p, p.solution, w); if (!first) first = got; const shown = (first.out || '').replace(/\s+$/, '');
      if (want.fatal || want.unknown) throw new Error('The model answer failed: ' + (want.err || want.unknown));
      if (got.unknown) return { state: 'unknown', text: `This practice window does not know ${got.unknown}, so it cannot check this answer. It may still be right on a real computer. Try it in a simpler way here.`, out: shown };
      const why = got.fatal ? null : judge(p, w, want, got);
      if (got.fatal || (why && got.err && !i)) { const m = got.err.trim(); if (p.lang === 'bash' && /command not found/.test(m)) { const c = /([\w.-]+): command not found/.exec(m)[1]; if (/^(zcat|zgrep|perl|python3?|ruby|jq|lsof|fuser|top|htop|systemctl|journalctl|openssl|busybox|sudo|less|more|vi|vim|nano|locate|pgrep|gawk|mawk|rg|ag|shasum|xxd|od|hexdump)$/.test(c)) return { state: 'unknown', text: `This practice shell does not have ${c}, so it cannot check this answer. Try another command here.`, out: shown }; } if (p.lang === 'bash' && /practice shell does not know/.test(m)) return { state: 'unknown', text: 'This practice shell does not know those options, so it cannot check this answer. Try the common form of the command.', out: shown }; return { state: 'error', text: m.split('\n').slice(0, 4).join('\n'), out: shown }; }
      if (why) return { state: 'wrong', text: i ? 'It works with the files you see, but not with other data. Do not type names or numbers from this log into the answer, unless the question gives them.' : why, out: shown };
    }
    return { state: 'right', text: '', out: (first.out || '').replace(/\s+$/, '') };
  };
  CF.runLab = async (p, code) => run(p, code, CF.LAB[0]);
})(globalThis);
