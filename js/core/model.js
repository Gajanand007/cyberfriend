/* The shared rule model. Every language is parsed INTO this shape and written OUT of it,
   so there is no separate converter for each pair of languages.

   rule = { title, lang, category, cond, agg, fields, meta, notes }
   cond nodes:
     {t:'and'|'or', k:[...]}   {t:'not', k:node}
     {t:'cmp', f, op, v:[...], cs}   any value may match; cs = case-sensitive
     {t:'kw', v:[...]}               free text anywhere in the event
   Field names inside the model are the Sigma / Sysmon names. */
(function (root) {
  const CF = root.CF = root.CF || {};

  const and = (k) => join('and', k), or = (k) => join('or', merge(k));
  function join(t, kids) {
    const k = [];
    kids.filter(Boolean).forEach(n => n.t === t ? k.push(...n.k) : k.push(n));
    return k.length === 0 ? null : k.length === 1 ? k[0] : { t, k };
  }
  /* field=a OR field=b  ->  field in (a, b) */
  function merge(kids) {
    const out = [];
    kids.filter(Boolean).forEach(n => {
      const same = n.v && n.op !== 'null' && n.op !== 'exists' && out.find(o => o.t === n.t && o.f === n.f && o.op === n.op && o.cs === n.cs && !/^[gl]te?$/.test(n.op));
      if (same) out[out.indexOf(same)] = { ...same, v: [...same.v, ...n.v] }; else out.push(n);
    });
    return out;
  }
  const not = (n) => !n ? null : n.t === 'not' ? n.k : { t: 'not', k: n };
  const cmp = (f, op, v, cs) => ({ t: 'cmp', f, op, v: Array.isArray(v) ? v : [v], cs: !!cs });
  const kw = (v) => ({ t: 'kw', v: Array.isArray(v) ? v : [v] });

  /* Turn a value that uses * and ? wildcards into the simplest operator that says the same.
     In Sigma a backslash can escape a wildcard or another backslash. Elsewhere it is just a character. */
  function fromWild(s, sigma) {
    const segs = []; // strings and {w:'*'} / {w:'?'}
    const lit = (c) => typeof segs[segs.length - 1] === 'string' ? segs[segs.length - 1] += c : segs.push(c);
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (sigma && c === '\\' && /[\\*?]/.test(s[i + 1] || '')) lit(s[++i]);
      else if (c === '*' || c === '?') segs.push({ w: c });
      else lit(c);
    }
    const star = (x) => x && x.w === '*';
    if (!segs.length) return { op: 'eq', v: '' };
    if (segs.length === 1) return star(segs[0]) ? { op: 'exists', v: true } : segs[0].w ? { op: 'wild', v: segs } : { op: 'eq', v: segs[0] };
    if (segs.length === 3 && star(segs[0]) && star(segs[2]) && !segs[1].w) return { op: 'contains', v: segs[1] };
    if (segs.length === 2 && star(segs[0]) && !segs[1].w) return { op: 'endswith', v: segs[1] };
    if (segs.length === 2 && star(segs[1]) && !segs[0].w) return { op: 'startswith', v: segs[0] };
    return { op: 'wild', v: segs };
  }
  const wildStr = (segs, esc, star, one) => segs.map(x => x.w ? (x.w === '*' ? star || '*' : one || '?') : esc ? esc(x) : x).join('');
  /* values with mixed wildcard shapes -> one cmp per shape, joined with OR */
  function wildCmp(f, values, cs, sigma) {
    const groups = {};
    values.forEach(raw => {
      const r = typeof raw === 'string' ? fromWild(raw, sigma) : { op: 'eq', v: raw };
      (groups[r.op] = groups[r.op] || []).push(r.v);
    });
    return or(Object.entries(groups).map(([op, v]) => cmp(f, op, v, cs)));
  }
  const reEsc = (s) => String(s).replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&');
  const wildToRegex = (segs) => wildStr(segs, reEsc, '.*', '.');
  function walk(n, fn) {
    if (!n) return;
    fn(n);
    if (n.t === 'not') walk(n.k, fn); else if (n.k) n.k.forEach(x => walk(x, fn));
  }
  function mapTree(n, fn) {
    if (!n) return n;
    if (n.t === 'and') return and(n.k.map(x => mapTree(x, fn)));
    if (n.t === 'or') return or(n.k.map(x => mapTree(x, fn)));
    if (n.t === 'not') return not(mapTree(n.k, fn));
    return fn(n);
  }
  function newRule(lang) {
    return { lang, title: '', category: null, product: null, cond: null, agg: null, fields: [], meta: {}, notes: [] };
  }
  function note(rule, level, text) {
    if (!rule.notes.some(n => n.text === text)) rule.notes.push({ level, text });
  }
  class RuleError extends Error { constructor(m, hint) { super(m); this.hint = hint; } }

  const isNum = (v) => typeof v === 'number' || /^-?\d+(\.\d+)?$/.test(v);
  const secs = (s) => { const m = /^(\d+)\s*(s|sec|m|min|h|hr|d|day)s?$/i.exec(s || ''); return m ? +m[1] * { s: 1, m: 60, h: 3600, d: 86400 }[m[2][0].toLowerCase()] : null; };

  CF.model = { and, or, not, cmp, kw, fromWild, wildCmp, wildStr, wildToRegex, reEsc, walk, mapTree, newRule, note, RuleError, isNum, secs };
})(globalThis);
