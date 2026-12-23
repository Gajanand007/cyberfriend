/* A small Splunk: reads eval expressions, runs a search pipeline on pasted logs, and turns eval and rex into KQL.
   Anything it does not know is reported. It never guesses. */
(function (root) {
  const CF = root.CF, { RuleError } = CF.model;

  /* ---------- strings and regex inside SPL quotes ---------- */
  // Splunk turns \\ into \ and \" into " before a command sees the text. Every other backslash is left alone.
  const unq = (s) => s.replace(/\\(["\\])/g, '$1');
  /* the opposite: write a regex so that it survives that step */
  const reQ = (p) => p.replace(/\\\\|\\?"/g, m => m === '\\\\' ? '\\\\\\\\' : '\\"');

  /* ---------- eval expressions ---------- */
  const TOK = /\s*(?:("(?:[^"\\]|\\[\s\S])*")|'([^']*)'|(\d+(?:\.\d+)?(?![\w.])|\.\d+(?!\w))|([A-Za-z_][\w:{}]*)|(==|!=|<=|>=|[=<>()+\-*\/%.,]))/y;
  function lexE(s) {
    const out = []; TOK.lastIndex = 0; s = s.trim();
    while (TOK.lastIndex < s.length) { const at = TOK.lastIndex, m = TOK.exec(s); if (!m) { throw new RuleError(`Unexpected "${s.slice(at).trim()[0]}" in the eval expression.`, 'Near: ' + s.slice(at, at + 40).trim()); } out.push(m[1] !== undefined ? { k: 's', v: unq(m[1].slice(1, -1)) } : m[2] !== undefined ? { k: 'f', v: m[2] } : m[3] !== undefined ? { k: 'n', v: +m[3] } : m[4] !== undefined ? { k: 'w', v: m[4] } : { k: 'o', v: m[5] }); }
    return out;
  }
  function parser(toks) {
    let i = 0; const p = () => toks[i] || { k: 'end', v: '' }, op = (v) => p().k === 'o' && p().v === v && (i++, true), word = (v) => p().k === 'w' && p().v.toLowerCase() === v && (i++, true);
    const need = (v) => { if (!op(v)) throw new RuleError(p().k === 'end' ? `The expression ends where "${v}" was expected.` : `Expected "${v}" but found "${p().v}".`); };
    const orE = () => { let a = xorE(); while (word('or')) a = { t: 'bin', o: 'or', a, b: xorE() }; return a; };
    const xorE = () => { let a = andE(); while (word('xor')) a = { t: 'bin', o: 'xor', a, b: andE() }; return a; };
    const andE = () => { let a = notE(); while (word('and')) a = { t: 'bin', o: 'and', a, b: notE() }; return a; };
    const notE = () => word('not') ? { t: 'not', a: notE() } : cmpE();
    const cmpE = () => {
      let a = add();
      for (const o of ['==', '!=', '<=', '>=', '=', '<', '>']) if (op(o)) return { t: 'bin', o: o === '==' ? '=' : o, a, b: add() };
      if (word('like')) return { t: 'call', fn: 'like', args: [a, add()] };
      if (p().k === 'w' && p().v.toLowerCase() === 'in' && toks[i + 1] && toks[i + 1].v === '(') { i += 2; return { t: 'call', fn: 'in', args: [a, ...args()] }; }
      return a;
    };
    const add = () => { let a = mul(); for (;;) { const o = ['+', '-', '.'].find(op); if (!o) return a; a = { t: 'bin', o, a, b: mul() }; } };
    const mul = () => { let a = un(); for (;;) { const o = ['*', '/', '%'].find(op); if (!o) return a; a = { t: 'bin', o, a, b: un() }; } };
    const un = () => op('-') ? { t: 'neg', a: un() } : atom();
    const args = () => { const l = []; if (op(')')) return l; do l.push(orE()); while (op(',')); need(')'); return l; };
    const atom = () => {
      const t = p(); if (t.k === 'end') throw new RuleError('The eval expression ends too early.');
      i++; if (t.k === 's') return { t: 'str', v: t.v }; if (t.k === 'n') return { t: 'num', v: t.v }; if (t.k === 'f') return { t: 'field', f: t.v };
      if (t.k === 'o') { if (t.v === '(') { const e = orE(); need(')'); return e; } throw new RuleError(`Unexpected "${t.v}" in the eval expression.`); }
      if (op('(')) { const fn = t.v.toLowerCase(); if (!FN[fn]) throw new RuleError(`The function ${t.v}() is not supported by this app.`, 'Supported: ' + Object.keys(FN).join(', ') + '.'); return { t: 'call', fn, args: args() }; }
      if (/^(and|or|xor|like)$/i.test(t.v)) throw new RuleError(`Unexpected "${t.v}" in the eval expression.`);
      return { t: 'field', f: t.v };
    };
    return { orE, op, end: () => p().k === 'end', p, next: () => toks[i++] };
  }
  const parseExpr = (s) => { const c = parser(lexE(s)), e = c.orE(); if (!c.end()) throw new RuleError(`Did not understand "${c.p().v}" in the expression.`, 'Check the quotes, commas and brackets.'); return e; };
  /* a=1, b=upper(c)  ->  [{name, ast}] */
  function parseEval(s) {
    const c = parser(lexE(s)), out = [];
    do { const n = c.next(); if (!n || !'wfs'.includes(n.k)) throw new RuleError('eval needs a name, an equals sign and an expression.', 'Example: eval user=lower(User)'); if (!c.op('=')) throw new RuleError(`Expected "=" after "${n.v}" in eval.`); out.push({ name: n.v, ast: c.orE() }); } while (c.op(','));
    if (!c.end()) throw new RuleError(`Did not understand "${c.p().v}" in eval.`); return out;
  }
  const fieldsIn = (a, out = new Set()) => { if (!a || typeof a !== 'object') return out; if (a.t === 'field') out.add(a.f); [a.a, a.b, ...(a.args || [])].forEach(x => fieldsIn(x, out)); return out; };
  const mapFields = (a, fn) => a.t === 'field' ? { ...a, f: fn(a.f) } : { ...a, ...(a.a ? { a: mapFields(a.a, fn) } : {}), ...(a.b ? { b: mapFields(a.b, fn) } : {}), ...(a.args ? { args: a.args.map(x => mapFields(x, fn)) } : {}) };

  const nul = (v) => v === undefined || v === null || (Array.isArray(v) && !v.length), one = (v) => Array.isArray(v) ? v[0] : v, isN = (v) => typeof v === 'number' || (typeof v === 'string' && v.trim() !== '' && /^\s*-?\d+(\.\d+)?\s*$/.test(v)), S = (v) => Array.isArray(v) ? v.join(' ') : typeof v === 'boolean' ? (v ? 'True' : 'False') : String(v), arr = (v) => nul(v) ? [] : Array.isArray(v) ? v : [v];
  const likeRe = (p) => new RegExp('^' + p.replace(/\\([%_])|([%_])|([.*+?^${}()|[\]\\\/])/g, (m, e, w, x) => e ? e : w ? (w === '%' ? '[\\s\\S]*' : '[\\s\\S]') : '\\' + x) + '$');
  const jre = (p, f) => { const j = CF.toJsRegex(p, f || ''); try { return new RegExp(j.p, j.f); } catch (e) { throw new RuleError('This regex does not work: ' + p, e.message); } };
  const p2 = (n, w) => String(n).padStart(w || 2, '0'), DAY = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'], MON = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
  const tz = (d) => { const o = -d.getTimezoneOffset(); return (o < 0 ? '-' : '+') + p2(Math.floor(Math.abs(o) / 60)) + p2(Math.abs(o) % 60); };
  function strftime(t, f) {
    if (!isN(t)) return null; const d = new Date(+t * 1000), h = d.getHours(); f = f.replace(/%F/g, '%Y-%m-%d').replace(/%T/g, '%H:%M:%S');
    return f.replace(/%(\d?[NQ]|[a-zA-Z%])/g, (m, c) => { const X = { Y: d.getFullYear(), y: p2(d.getFullYear() % 100), m: p2(d.getMonth() + 1), d: p2(d.getDate()), e: String(d.getDate()).padStart(2), H: p2(h), I: p2(h % 12 || 12), M: p2(d.getMinutes()), S: p2(d.getSeconds()), p: h < 12 ? 'AM' : 'PM', a: DAY[d.getDay()].slice(0, 3), A: DAY[d.getDay()], b: MON[d.getMonth()].slice(0, 3), B: MON[d.getMonth()], w: d.getDay(), s: Math.floor(+t), z: tz(d), Q: p2(d.getMilliseconds(), 3), '3Q': p2(d.getMilliseconds(), 3), N: p2(d.getMilliseconds(), 3), '3N': p2(d.getMilliseconds(), 3), '6N': p2(d.getMilliseconds(), 3) + '000', '%': '%' }; if (!(c in X)) throw new RuleError(`The time code %${c} is not supported by this app.`); return X[c]; });
  }
  function strptime(s, f) {
    const keys = [], G = { Y: '(\\d{4})', y: '(\\d{2})', m: '(\\d{1,2})', d: '(\\d{1,2})', e: '\\s*(\\d{1,2})', H: '(\\d{1,2})', I: '(\\d{1,2})', M: '(\\d{2})', S: '(\\d{2})', p: '([AaPp][Mm])', b: '([A-Za-z]{3})', B: '([A-Za-z]+)', z: '([+-]\\d{2}:?\\d{2}|Z)', s: '(\\d{9,10})', a: '([A-Za-z]{3})', A: '([A-Za-z]+)', Q: '(\\d{1,6})', N: '(\\d{1,9})', '3N': '(\\d{3})', '3Q': '(\\d{3})', '6N': '(\\d{6})', '6Q': '(\\d{6})' };
    f = f.replace(/%F/g, '%Y-%m-%d').replace(/%T/g, '%H:%M:%S'); const re = f.split(/(%\d?[a-zA-Z])/).map(x => { const c = x[0] === '%' && x.slice(1); if (!c) return CF.model.reEsc(x); if (!G[c]) throw new RuleError(`The time code %${c} is not supported by this app.`); keys.push(c); return G[c]; }).join('');
    const m = new RegExp('^' + re).exec(String(s)); if (!m) return null; const g = {}; keys.forEach((k, i) => { g[k] = m[i + 1]; }); if (g.s) return +g.s;
    const mon = g.m ? +g.m - 1 : g.b || g.B ? MON.findIndex(x => x.slice(0, 3).toLowerCase() === (g.b || g.B).slice(0, 3).toLowerCase()) : 0; let h = +(g.H || g.I || 0); if (g.p) h = h % 12 + (/p/i.test(g.p) ? 12 : 0);
    const y = g.Y ? +g.Y : g.y ? 2000 + +g.y : new Date().getFullYear(), fr = g['3N'] || g['3Q'] || g['6N'] || g['6Q'] || g.Q || g.N, ms = fr ? Math.round(+('0.' + fr) * 1000) : 0, z = g.z && /^([+-])(\d\d):?(\d\d)$/.exec(g.z);
    if (mon < 0) return null; const a = [y, mon, +(g.d || g.e || 1), h, +(g.M || 0), +(g.S || 0), ms]; return (g.z ? Date.UTC(...a) - (z ? (z[1] + '1') * (+z[2] * 60 + +z[3]) * 6e4 : 0) : new Date(...a).getTime()) / 1000;
  }
  const UNIT = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };
  function relTime(t, spec) {
    let d = new Date(+t * 1000); (spec.match(/[+-]\d*[a-z]+|@[a-z]+\d?/gi) || []).forEach(x => {
      const u = x.replace(/[^a-z]/gi, '').toLowerCase(), k = /^mon/.test(u) ? 'mon' : /^y/.test(u) ? 'y' : u[0], n = +(x.match(/\d+/) || [1])[0] * (x[0] === '-' ? -1 : 1);
      if (x[0] === '@') { if (k === 's') d.setMilliseconds(0); if (k === 'm') d.setSeconds(0, 0); if (k === 'h') d.setMinutes(0, 0, 0); if ('dw'.includes(k) || k === 'mon' || k === 'y') d.setHours(0, 0, 0, 0); if (k === 'w') d.setDate(d.getDate() - d.getDay()); if (k === 'mon') d.setDate(1); if (k === 'y') d.setMonth(0, 1); }
      else if (k === 'mon') d.setMonth(d.getMonth() + n); else if (k === 'y') d.setFullYear(d.getFullYear() + n); else if (UNIT[k]) d = new Date(+d + n * UNIT[k] * 1000);
    }); return +d / 1000;
  }
  const str1 = (f) => (a) => nul(a) ? null : f(S(a)), num1 = (f) => (a) => isN(one(a)) ? f(+one(a)) : null, half = (n, d) => { const k = 10 ** (d || 0); return Math.round((n + Number.EPSILON) * k) / k; };
  /* name: run, English, KQL. A null English or KQL means "not available". */
  const q = (v) => typeof v === 'number' ? v : /\\/.test(v) ? '@"' + v.replace(/"/g, '""') + '"' : '"' + v.replace(/"/g, '\\"').replace(/\n/g, '\\n') + '"';
  const FN = {
    if: { say: a => `if ${a[0]}, then ${a[1]}, otherwise ${a[2]}`, kql: a => `iff(${a.join(', ')})`, n: [3, 3] },
    case: { say: a => { const o = []; for (let i = 0; i < a.length; i += 2) o.push(/^(1 is 1|always)$/.test(a[i]) ? `otherwise ${a[i + 1]}` : `${a[i + 1]} when ${a[i]}`); return 'the first that fits: ' + o.join('; '); }, kql: a => { const b = [...a], z = b[b.length - 2]; const last = /^(true|1 == 1)$/.test(z) ? b.splice(-2)[1] : '""'; return `case(${[...b, last].join(', ')})`; }, n: [2, 99] },
    coalesce: { say: a => `the first of ${a.join(', ')} that has a value`, kql: a => `coalesce(${a.join(', ')})`, n: [1, 99] },
    lower: { run: str1(s => s.toLowerCase()), say: a => `${a[0]} in small letters`, kql: a => `tolower(${a})`, n: [1, 1] }, upper: { run: str1(s => s.toUpperCase()), say: a => `${a[0]} in capital letters`, kql: a => `toupper(${a})`, n: [1, 1] },
    len: { run: str1(s => s.length), say: a => `the number of characters in ${a[0]}`, kql: a => `strlen(${a})`, n: [1, 1] },
    substr: { run: (s, b, l) => nul(s) ? null : (s = S(s), b = +b, b = b < 0 ? Math.max(0, s.length + b) : Math.max(0, b - 1), l === undefined ? s.slice(b) : s.substr(b, +l)), say: a => `part of ${a[0]}, from character ${a[1]}${a[2] ? `, ${a[2]} characters long` : ''}`, kql: a => /^\d+$/.test(a[1]) ? `substring(${a[0]}, ${a[1] - 1}${a[2] ? ', ' + a[2] : ''})` : null, n: [2, 3] },
    replace: { run: (s, r, t) => nul(s) ? null : S(s).replace(jre(r, 'g'), String(t).replace(/\$/g, '$$$$').replace(/\\(\d)/g, '$$$1')), say: a => `${a[0]} with every match of ${a[1]} changed to ${a[2]}`, kql: a => `replace_regex(${a.join(', ')})`, n: [3, 3] },
    trim: { run: (s, c) => trim(s, c, 3), say: a => `${a[0]} without ${a[1] || 'spaces'} at both ends`, kql: a => a[1] ? null : `trim(@"\\s+", ${a[0]})`, n: [1, 2] }, ltrim: { run: (s, c) => trim(s, c, 1), say: a => `${a[0]} without ${a[1] || 'spaces'} at the start`, kql: a => a[1] ? null : `trim_start(@"\\s+", ${a[0]})`, n: [1, 2] }, rtrim: { run: (s, c) => trim(s, c, 2), say: a => `${a[0]} without ${a[1] || 'spaces'} at the end`, kql: a => a[1] ? null : `trim_end(@"\\s+", ${a[0]})`, n: [1, 2] },
    split: { run: (s, d) => nul(s) ? null : S(s).split(d), say: a => `${a[0]} cut into a list at each ${a[1]}`, kql: a => `split(${a.join(', ')})`, n: [2, 2] },
    mvindex: { run: (v, a, b) => { v = arr(v); const f = (n) => +n < 0 ? v.length + +n : +n; return b === undefined ? v[f(a)] : v.slice(f(a), f(b) + 1); }, say: a => a[2] ? `items ${a[1]} to ${a[2]} of ${a[0]}, counting from 0` : `item ${a[1]} of ${a[0]}, counting from 0`, kql: a => a[2] ? null : `tostring(${a[0]}[${a[1]}])`, n: [2, 3] },
    mvcount: { run: (v) => arr(v).length || null, say: a => `how many values ${a[0]} has`, kql: a => `array_length(${a})`, n: [1, 1] }, mvjoin: { run: (v, d) => nul(v) ? null : arr(v).join(d), say: a => `all values of ${a[0]} joined with ${a[1]}`, kql: a => `strcat_array(${a.join(', ')})`, n: [2, 2] }, mvappend: { run: (...v) => v.flatMap(arr), say: a => `one list made of ${a.join(', ')}`, kql: null, n: [1, 99] }, mvdedup: { run: (v) => [...new Set(arr(v))], say: a => `${a[0]} without repeated values`, kql: a => `array_distinct(${a})`, n: [1, 1] }, mvsort: { run: (v) => arr(v).map(S).sort(), say: a => `${a[0]} in order`, kql: null, n: [1, 1] },
    urldecode: { run: str1(s => { try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch (e) { return unescape(s); } }), say: a => `${a[0]} with %xx codes turned back into characters`, kql: a => `url_decode(${a})`, n: [1, 1] },
    tonumber: { run: (v, b) => nul(v) ? null : b ? (x => isNaN(x) ? null : x)(parseInt(S(v), +b)) : isN(one(v)) ? +one(v) : null, say: a => `${a[0]} as a number${a[1] ? ` (read in base ${a[1]})` : ''}`, kql: a => a[1] ? null : `todouble(${a[0]})`, n: [1, 2] },
    tostring: { run: (v, f) => nul(v) ? null : f === 'commas' ? Number(v).toLocaleString('en-US') : f === 'hex' ? '0x' + (+v).toString(16).toUpperCase() : f === 'duration' ? p2(Math.floor(v / 3600)) + ':' + p2(Math.floor(v / 60) % 60) + ':' + p2(Math.floor(v % 60)) : S(v), say: a => `${a[0]} as text${a[1] ? `, written as ${a[1]}` : ''}`, kql: a => a[1] ? null : `tostring(${a[0]})`, n: [1, 2] },
    round: { run: (v, d) => isN(one(v)) ? half(+one(v), +(d || 0)) : null, say: a => `${a[0]} rounded${a[1] ? ` to ${a[1]} decimal places` : ''}`, kql: a => `round(${a.join(', ')})`, n: [1, 2] }, floor: { run: num1(Math.floor), say: a => `${a[0]} rounded down`, kql: a => `floor(${a}, 1)`, n: [1, 1] }, ceiling: { run: num1(Math.ceil), say: a => `${a[0]} rounded up`, kql: a => `ceiling(${a})`, n: [1, 1] }, ceil: { run: num1(Math.ceil), say: a => `${a[0]} rounded up`, kql: a => `ceiling(${a})`, n: [1, 1] }, abs: { run: num1(Math.abs), say: a => `${a[0]} without a minus sign`, kql: a => `abs(${a})`, n: [1, 1] }, sqrt: { run: num1(Math.sqrt), say: a => `the square root of ${a[0]}`, kql: a => `sqrt(${a})`, n: [1, 1] }, pow: { run: (a, b) => isN(a) && isN(b) ? (+a) ** +b : null, say: a => `${a[0]} to the power ${a[1]}`, kql: a => `pow(${a.join(', ')})`, n: [2, 2] },
    max: { run: (...v) => pick(v, 1), say: a => `the largest of ${a.join(', ')}`, kql: a => `max_of(${a.join(', ')})`, n: [1, 99] }, min: { run: (...v) => pick(v, -1), say: a => `the smallest of ${a.join(', ')}`, kql: a => `min_of(${a.join(', ')})`, n: [1, 99] },
    match: { run: (v, r) => arr(v).some(x => jre(r).test(S(x))), say: a => `${a[0]} matches the regex ${a[1]}`, kql: a => `${a[0]} matches regex ${a[1]}`, n: [2, 2] }, like: { run: (v, p) => arr(v).some(x => likeRe(p).test(S(x))), say: a => `${a[0]} looks like ${a[1]} (% means any text)`, kql: null, n: [2, 2] }, cidrmatch: { run: (c, v) => !nul(v) && CF.testEvent({ t: 'cmp', f: 'x', op: 'cidr', v: [c] }, { x: S(v) }), say: a => `${a[1]} is in the network ${a[0]}`, kql: a => `ipv4_is_in_range(${a[1]}, ${a[0]})`, n: [2, 2] }, in: { run: (v, ...l) => l.some(x => eq(v, x)), say: a => `${a[0]} is one of ${a.slice(1).join(', ')}`, kql: a => `${a[0]} in (${a.slice(1).join(', ')})`, n: [2, 99] },
    isnull: { run: (v) => nul(v), say: a => `${a[0]} is empty`, kql: a => `isempty(${a})`, n: [1, 1] }, isnotnull: { run: (v) => !nul(v), say: a => `${a[0]} has a value`, kql: a => `isnotempty(${a})`, n: [1, 1] }, isnum: { run: (v) => isN(one(v)), say: a => `${a[0]} is a number`, kql: a => `isnotnull(todouble(${a}))`, n: [1, 1] }, isstr: { run: (v) => !nul(v) && !isN(one(v)), say: a => `${a[0]} is text`, kql: null, n: [1, 1] }, nullif: { run: (a, b) => eq(a, b) ? null : a, say: a => `${a[0]}, or empty when it equals ${a[1]}`, kql: null, n: [2, 2] },
    null: { run: () => null, say: () => 'an empty value', kql: () => '""', n: [0, 0] }, true: { run: () => true, say: () => 'always', kql: () => 'true', n: [0, 0] }, false: { run: () => false, say: () => 'never', kql: () => 'false', n: [0, 0] },
    now: { run: () => Math.floor(Date.now() / 1000), say: () => 'the time now', kql: () => 'now()', n: [0, 0] }, time: { run: () => Date.now() / 1000, say: () => 'the time now', kql: () => 'now()', n: [0, 0] }, strftime: { run: (t, f) => strftime(one(t), f), say: a => `the time ${a[0]} written as ${a[1]}`, kql: null, n: [2, 2] }, strptime: { run: (s, f) => nul(s) ? null : strptime(one(s), f), say: a => `${a[0]} read as a time in the form ${a[1]}`, kql: null, n: [2, 2] }, relative_time: { run: (t, s) => isN(t) ? relTime(t, s) : null, say: a => `the time ${a[0]} moved by ${a[1]}`, kql: null, n: [2, 2] },
    md5: { run: str1(s => CF.hashSync.MD5(new TextEncoder().encode(s))), say: a => `the MD5 hash of ${a[0]}`, kql: a => `hash_md5(${a})`, n: [1, 1] }, sha256: { run: str1(s => CF.hashSync.SHA256(new TextEncoder().encode(s))), say: a => `the SHA-256 hash of ${a[0]}`, kql: a => `hash_sha256(${a})`, n: [1, 1] }
  };
  function trim(s, c, w) { if (nul(s)) return null; const x = c === undefined ? '\\s' : CF.model.reEsc(c).replace(/-/g, '\\-'); s = S(s); if (w & 1) s = s.replace(new RegExp(`^[${x}]+`), ''); if (w & 2) s = s.replace(new RegExp(`[${x}]+$`), ''); return s; }
  function pick(v, d) { v = v.flatMap(arr).filter(x => !nul(x)); return v.length ? v.reduce((a, b) => (less(a, b) ? d : -d) > 0 ? b : a) : null; }
  const eq = (a, b) => nul(a) || nul(b) ? false : arr(a).some(x => arr(b).some(y => isN(x) && isN(y) ? +x === +y : S(x) === S(y)));
  const less = (a, b) => isN(a) && isN(b) ? +a < +b : S(a) < S(b);
  function run(n, ev) {
    switch (n.t) {
      case 'num': case 'str': return n.v;
      case 'field': return ev[n.f] === '' ? '' : ev[n.f];
      case 'neg': { const v = one(run(n.a, ev)); return isN(v) ? -v : null; }
      case 'not': return !run(n.a, ev);
      case 'bin': {
        if (n.o === 'and') return truth(run(n.a, ev)) && truth(run(n.b, ev)); if (n.o === 'or') return truth(run(n.a, ev)) || truth(run(n.b, ev)); if (n.o === 'xor') return truth(run(n.a, ev)) !== truth(run(n.b, ev));
        const a = run(n.a, ev), b = run(n.b, ev);
        if (n.o === '=') return eq(a, b); if (nul(a) || nul(b)) return /[<>!]/.test(n.o) ? false : null; if (n.o === '!=') return !eq(a, b);
        if (n.o === '.') return S(a) + S(b); const x = one(a), y = one(b); if (n.o === '<') return less(x, y); if (n.o === '>') return less(y, x); if (n.o === '<=') return !less(y, x); if (n.o === '>=') return !less(x, y);
        if (n.o === '+' && !(isN(x) && isN(y))) return S(x) + S(y); if (!isN(x) || !isN(y)) return null;
        if (n.o === '+') return +x + +y; if (n.o === '-') return x - y; if (n.o === '*') return x * y; if (+y === 0) return null; return n.o === '/' ? x / y : x % y;
      }
      case 'call': {
        const d = FN[n.fn], A = n.args; if (A.length < d.n[0] || A.length > d.n[1]) throw new RuleError(`${n.fn}() has ${A.length} value${A.length === 1 ? '' : 's'}, but it needs ${d.n[0] === d.n[1] ? d.n[0] : 'at least ' + d.n[0]}.`);
        if (n.fn === 'if') return truth(run(A[0], ev)) ? run(A[1], ev) : run(A[2], ev);
        if (n.fn === 'case') { if (A.length % 2) throw new RuleError('case() needs pairs: a test, then a value.'); for (let i = 0; i < A.length; i += 2) if (truth(run(A[i], ev))) return run(A[i + 1], ev); return null; }
        if (n.fn === 'coalesce') { for (const a of A) { const v = run(a, ev); if (!nul(v)) return v; } return null; }
        return d.run(...A.map(a => run(a, ev)));
      }
    }
  }
  const truth = (v) => v === true || (typeof v === 'number' && v !== 0);
  const OPW = { '=': 'is', '!=': 'is not', '<': 'is less than', '>': 'is more than', '<=': 'is at most', '>=': 'is at least', '+': 'plus', '-': 'minus', '*': 'times', '/': 'divided by', '%': 'modulo', '.': 'followed by', and: 'and', or: 'or', xor: 'or (but not both)' };
  const say = (n) => n.t === 'num' ? String(n.v) : n.t === 'str' ? `"${n.v}"` : n.t === 'field' ? n.f : n.t === 'neg' ? 'minus ' + say(n.a) : n.t === 'not' ? `not (${say(n.a)})` : n.t === 'bin' ? `${wrap(n.a, n)} ${OPW[n.o]} ${wrap(n.b, n)}` : FN[n.fn].say(n.args.map(say));
  const wrap = (x, n) => x.t === 'bin' && x.o !== n.o && /^(and|or|[+\-*\/%.])$/.test(n.o) && !(/^(and|or)$/.test(n.o) && !/^(and|or|xor)$/.test(x.o)) ? `(${say(x)})` : say(x);
  const NOK = (what) => new RuleError(`KQL has no simple form for ${what}, so this step was not converted.`);
  function kql(n, F) {
    if (n.t === 'num') return String(n.v); if (n.t === 'str') return q(n.v); if (n.t === 'field') return F(n.f); if (n.t === 'neg') return '-' + kql(n.a, F); if (n.t === 'not') return `not(${kql(n.a, F)})`;
    if (n.t === 'bin') { const a = kql(n.a, F), b = kql(n.b, F); if (n.o === '.') return `strcat(${[n.a, n.b].flatMap(function f(x) { return x.t === 'bin' && x.o === '.' ? [x.a, x.b].flatMap(f) : [kql(x, F)]; }).join(', ')})`; if (n.o === 'xor') throw NOK('XOR'); const br = (x, s) => x.t === 'bin' && x.o !== '.' && !/^(=|!=|[<>]=?)$/.test(x.o) ? `(${s})` : s; const o = n.o === '=' ? '==' : n.o; return `${br(n.a, a)} ${o} ${br(n.b, b)}`; }
    if (n.fn === 'like') { if (n.args[1].t !== 'str') throw NOK('like() with a field as the pattern'); return `${kql(n.args[0], F)} matches regex ${q(likeRe(n.args[1].v).source.replace(/\[\\s\\S\]/g, '.'))}`; }
    const d = FN[n.fn], r = d.kql && d.kql(n.args.map(a => kql(a, F))); if (!r) throw NOK(n.fn + '()'); return r;
  }

  /* ---------- rex ---------- */
  /* rex field=x mode=sed max_match=0 "pattern"  ->  {field, sed, max, re, names} */
  function parseRex(body) {
    const m = /^([\s\S]*?)"((?:[^"\\]|\\[\s\S])*)"\s*((?:\w+\s*=\s*\S+\s*)*)$/.exec(body.trim()); if (!m) throw new RuleError('rex needs a pattern in double quotes.', 'Example: rex field=_raw "user=(?<user>\\S+)"');
    const opt = {}; (m[1] + ' ' + m[3]).replace(/(\w+)\s*=\s*("[^"]*"|'[^']*'|[^\s"]+)/g, (x, k, v) => { opt[k.toLowerCase()] = v.replace(/^["']|["']$/g, ''); });
    const re = unq(m[2]), sed = opt.mode === 'sed', names = sed ? [] : [...re.matchAll(/\(\?P?<([A-Za-z_]\w*)>/g)].map(x => x[1]);
    if (!sed) { const bad = /\(\?P?<(?![=!])([^>]*[^\w>][^>]*)>/.exec(re); if (bad) throw new RuleError(`"${bad[1]}" cannot be a field name in rex.`, 'Use only letters, digits and _, for example src_ip.'); if (!names.length) throw new RuleError('This rex has no named group, so it creates no field.', 'Write the part you want as (?<name>...).'); }
    return { field: opt.field || '_raw', sed, max: opt.max_match === undefined ? 1 : +opt.max_match, re, names };
  }
  function runRex(r, ev) {
    const src = ev[r.field]; if (nul(src)) return;
    if (r.sed) { const m = /^([sy])(\W)((?:\\[\s\S]|(?!\2)[\s\S])*)\2((?:\\[\s\S]|(?!\2)[\s\S])*)\2(\w*)$/.exec(r.re); if (!m) throw new RuleError('This sed pattern was not understood.', 'Example: mode=sed "s/old/new/g"'); if (m[1] === 'y') throw new RuleError('The sed y command is not supported by this app.'); ev[r.field] = S(src).replace(jre(m[3], m[5].replace(/[^gi]/g, '')), m[4].replace(/\$/g, '$$$$').replace(/\\(\d)/g, '$$$1').replace(/\\(\W)/g, '$1')); return; }
    const out = {}; let n = 0, m; for (const s of arr(src)) { const re = jre(r.re, 'g'); while ((m = re.exec(S(s))) && (r.max === 0 || n < r.max)) { n++; r.names.forEach(k => { if (m.groups[k] !== undefined) (out[k] = out[k] || []).push(m.groups[k]); }); if (!m[0]) re.lastIndex++; } }
    Object.entries(out).forEach(([k, v]) => { ev[k] = v.length === 1 ? v[0] : v; });
  }

  /* ---------- the pipeline ---------- */
  const nameList = (s) => (s.match(/"[^"]*"|[^\s,]+/g) || []).map(x => x.replace(/^"|"$/g, '')), wildName = (p) => new RegExp('^' + p.split('*').map(CF.model.reEsc).join('.*') + '$');
  const AGG = { count: 1, c: 1, dc: 1, distinct_count: 1, values: 1, list: 1, sum: 1, avg: 1, mean: 1, min: 1, max: 1, first: 1, last: 1, earliest: 1, latest: 1, median: 1, stdev: 1 };
  function parseStats(body) {
    let s = body.trim(), by = []; const b = /(?:^|\s)by\s+([\w.,\s"'{}:*-]+)$/i.exec(s); if (b) { by = nameList(b[1]); s = s.slice(0, b.index); }
    const out = []; let i = 0; const ws = () => { while (/[\s,]/.test(s[i] || '')) i++; };
    for (ws(); i < s.length; ws()) {
      const m = /^([A-Za-z_]+)/.exec(s.slice(i)); if (!m || !AGG[m[1].toLowerCase()]) throw new RuleError(`"${s.slice(i).split(/[\s(]/)[0]}" is not a stats function this app knows.`, 'Supported: count, dc, values, list, sum, avg, min, max, first, last, earliest, latest, median.');
      i += m[0].length; let arg = ''; if (s[i] === '(') { let d = 0, q0 = false, j = i; for (; j < s.length; j++) { if (s[j] === '"' && s[j - 1] !== '\\') q0 = !q0; if (q0) continue; if (s[j] === '(') d++; if (s[j] === ')' && !--d) break; } if (d) throw new RuleError('A bracket in stats was opened but never closed.'); arg = s.slice(i + 1, j).trim(); i = j + 1; }
      const fn = m[1].toLowerCase(), as = /^\s+as\s+("[^"]+"|[\w.]+)/i.exec(s.slice(i)); if (as) i += as[0].length; const ex = /^eval\(([\s\S]*)\)$/i.exec(arg); if (!arg && !/^c(ount)?$/.test(fn)) throw new RuleError(`${m[1]} needs a field, for example ${m[1]}(user).`);
      out.push({ fn, arg: ex ? null : arg.replace(/^["']|["']$/g, ''), ex: ex && parseExpr(ex[1]), as: as ? as[1].replace(/"/g, '') : arg ? `${m[1]}(${arg})` : 'count' });
    }
    if (!out.length) throw new RuleError('stats needs something to calculate, for example count by user.'); return { aggs: out, by };
  }
  function agg(a, l) {
    if (/^c(ount)?$/.test(a.fn)) return a.ex ? l.filter(e => truth(run(a.ex, e))).length : a.arg ? l.reduce((n, e) => n + arr(e[a.arg]).length, 0) : l.length;
    const v = l.flatMap(e => arr(a.ex ? run(a.ex, e) : e[a.arg])).filter(x => x !== ''), n = v.filter(isN).map(Number), sum = n.reduce((x, y) => x + y, 0), byT = () => [...l].filter(e => !nul(e[a.arg])).sort((x, y) => (x._time || 0) - (y._time || 0));
    switch (a.fn) { case 'dc': case 'distinct_count': return new Set(v.map(S)).size; case 'values': return [...new Set(v.map(S))].sort(); case 'list': return v.slice(0, 100); case 'sum': return n.length ? sum : null; case 'avg': case 'mean': return n.length ? sum / n.length : null; case 'min': return v.length ? pick(v, -1) : null; case 'max': return v.length ? pick(v, 1) : null; case 'first': return v[0]; case 'last': return v[v.length - 1]; case 'earliest': return byT().length ? byT()[0][a.arg] : null; case 'latest': return byT().length ? byT().pop()[a.arg] : null; case 'median': { const s = [...n].sort((x, y) => x - y), k = s.length >> 1; return s.length ? (s.length % 2 ? s[k] : (s[k - 1] + s[k]) / 2) : null; } case 'stdev': { if (n.length < 2) return n.length ? 0 : null; const m = sum / n.length; return Math.sqrt(n.reduce((x, y) => x + (y - m) ** 2, 0) / (n.length - 1)); } }
  }
  const group = (l, by) => { const g = new Map(); l.forEach(e => { if (by.some(b => nul(e[b]))) return; by.reduce((ks, b) => ks.flatMap(k => arr(e[b]).map(v => [...k, S(v)])), [[]]).forEach(k => { const id = JSON.stringify(k); if (!g.has(id)) g.set(id, { k, l: [] }); g.get(id).l.push(e); }); }); return [...g.values()]; };
  const cmpv = (a, b) => nul(a) || nul(b) ? nul(a) - nul(b) : less(one(a), one(b)) ? -1 : less(one(b), one(a)) ? 1 : 0;
  const colsOf = (l) => [...new Set(l.slice(0, 500).flatMap(e => Object.keys(e)))].filter(c => c[0] !== '_');
  const CMD = {
    search: (st, b) => { const n = CF.splSearch(b); st.l = st.l.filter(e => !n || CF.testEvent(n, e)); },
    where: (st, b) => { const x = parseExpr(b); st.l = st.l.filter(e => truth(run(x, e))); },
    regex: (st, b) => { const m = /^(?:([\w.]+)\s*(!?=)\s*)?"((?:[^"\\]|\\[\s\S])*)"$/.exec(b); if (!m) throw new RuleError('Write it as  regex field="pattern".'); const re = jre(unq(m[3])); st.l = st.l.filter(e => { const v = e[m[1] || '_raw']; return (!nul(v) && arr(v).some(x => re.test(S(x)))) !== (m[2] === '!='); }); },
    rex: (st, b) => { const r = parseRex(b); st.l.forEach(e => runRex(r, e)); r.names.forEach(n => st.made.add(n)); st.info = r.sed ? '' : `Found in ${st.l.filter(e => r.names.some(n => !nul(e[n]))).length} of ${st.l.length} events.`; },
    eval: (st, b) => { parseEval(b).forEach(a => { st.l.forEach(e => { const v = run(a.ast, e); if (v === undefined || v === null) delete e[a.name]; else e[a.name] = v === true || v === false ? S(v) : v; }); st.made.add(a.name); }); },
    table: (st, b) => { const ps = nameList(b), all = ['_time', '_raw', ...colsOf(st.l)]; st.cols = ps.flatMap(p => p.includes('*') ? all.filter(c => c[0] !== '_' && wildName(p).test(c)) : [p]); st.l = st.l.map(e => Object.fromEntries(st.cols.filter(c => c in e).map(c => [c, e[c]]))); },
    fields: (st, b) => { const neg = /^-/.test(b), ps = nameList(b.replace(/^[+-]\s*/, '')).map(wildName); const keep = (c) => ps.some(p => p.test(c)) !== neg; st.l = st.l.map(e => Object.fromEntries(Object.entries(e).filter(([k]) => (k[0] === '_' && !neg) || keep(k)))); if (st.cols) st.cols = st.cols.filter(keep); else if (!neg) st.cols = ['_time', ...colsOf(st.l)]; },
    rename: (st, b) => { const re = /("[^"]+"|'[^']+'|[\w.*(){}]+)\s+as\s+("[^"]+"|'[^']+'|[\w.*]+)/gi; let m, n = 0; while ((m = re.exec(b))) { n++; const [f, t] = [m[1], m[2]].map(x => x.replace(/["']/g, '')); st.l.forEach(e => { if (f in e) { e[t] = e[f]; delete e[f]; } }); if (st.cols) st.cols = st.cols.map(c => c === f ? t : c); } if (!n) throw new RuleError('Write it as  rename old AS new.'); },
    stats: (st, b) => { const { aggs, by } = parseStats(b); st.l = (by.length ? group(st.l, by) : [{ k: [], l: st.l }]).map(g => Object.fromEntries([...by.map((x, i) => [x, g.k[i]]), ...aggs.map(a => [a.as, agg(a, g.l)])])); if (by.length) st.l.sort((x, y) => by.reduce((r, k) => r || cmpv(x[k], y[k]), 0)); st.cols = [...by, ...aggs.map(a => a.as)]; },
    eventstats: (st, b) => { const { aggs, by } = parseStats(b); (by.length ? group(st.l, by) : [{ l: st.l }]).forEach(g => { const v = aggs.map(a => agg(a, g.l)); g.l.forEach(e => aggs.forEach((a, i) => { e[a.as] = v[i]; })); }); aggs.forEach(a => { st.made.add(a.as); if (st.cols && !st.cols.includes(a.as)) st.cols.push(a.as); }); },
    top: (st, b, rare) => { let n = 10; b = b.replace(/\b(limit|showperc|showcount|useother)\s*=\s*(\w+)/gi, (m, k, v) => { if (/limit/i.test(k)) n = +v; return ''; }).replace(/^\s*(\d+)\s+/, (m, v) => { n = +v; return ''; }); const [fs, by] = b.split(/\sby\s/i), f = nameList(fs), gb = by ? nameList(by) : [], out = []; (gb.length ? group(st.l, gb) : [{ k: [], l: st.l }]).forEach(o => { const gs = group(o.l, f), tot = gs.reduce((x, g) => x + g.l.length, 0); gs.sort((x, y) => (y.l.length - x.l.length) * (rare ? -1 : 1)).slice(0, n || 1e9).forEach(g => out.push(Object.fromEntries([...gb.map((x, i) => [x, o.k[i]]), ...f.map((x, i) => [x, g.k[i]]), ['count', g.l.length], ['percent', half(100 * g.l.length / tot, 2)]]))); }); st.l = out; st.cols = [...gb, ...f, 'count', 'percent']; },
    rare: (st, b) => CMD.top(st, b, true),
    sort: (st, b) => { let n = 10000; b = b.replace(/^(?:limit\s*=\s*)?(\d+)\s+/, (m, v) => { n = +v || 1e9; return ''; }); const ks = (b.match(/[+-]?\s*(?:\w+\([^)]*\)|"[^"]+"|[\w.]+)/g) || []).map(x => ({ d: /^-/.test(x) ? -1 : 1, f: x.replace(/^[+-]\s*/, '').replace(/^(?:num|str|ip|auto)\((.*)\)$/, '$1').replace(/"/g, '') })); if (/^\s*-\s/.test(b)) ks.forEach(k => { k.d = -1; }); st.l = [...st.l].sort((x, y) => ks.reduce((r, k) => r || (nul(x[k.f]) || nul(y[k.f]) ? cmpv(x[k.f], y[k.f]) : k.d * cmpv(x[k.f], y[k.f])), 0)).slice(0, n); },
    head: (st, b) => { st.l = st.l.slice(0, +(/\d+/.exec(b) || [10])[0]); }, tail: (st, b) => { st.l = st.l.slice(-+(/\d+/.exec(b) || [10])[0]).reverse(); }, reverse: (st) => { st.l = [...st.l].reverse(); },
    dedup: (st, b) => { let n = 1; b = b.replace(/^\s*(\d+)\s+/, (m, v) => { n = +v; return ''; }).replace(/\b(sortby\s.*|keepevents=\w+|keepempty=\w+|consecutive=\w+)/gi, ''); const f = nameList(b), seen = {}; st.l = st.l.filter(e => { if (f.some(k => nul(e[k]))) return false; const k = JSON.stringify(f.map(x => e[x])); seen[k] = (seen[k] || 0) + 1; return seen[k] <= n; }); },
    fillnull: (st, b) => { let v = '0'; b = b.replace(/value\s*=\s*("[^"]*"|\S+)/i, (m, x) => { v = x.replace(/"/g, ''); return ''; }); const f = nameList(b), c = f.length ? f : st.cols || colsOf(st.l); st.l.forEach(e => c.forEach(k => { if (nul(e[k]) || e[k] === '') e[k] = v; })); },
    bin: (st, b) => { const s = /span\s*=\s*(\d+)\s*([a-z]*)/i.exec(b), f = nameList(b.replace(/\b\w+\s*=\s*\S+/g, '').replace(/\sas\s.*/i, ''))[0] || '_time', as = /\sas\s+(\w+)/i.exec(b); if (!s) throw new RuleError('bin needs a span, for example  bin _time span=5m.'); const n = s[1] * (s[2] ? UNIT[/^mon/i.test(s[2]) ? 'x' : s[2][0].toLowerCase()] || NaN : 1); if (!n) throw new RuleError(`The span ${s[1]}${s[2]} is not supported by this app.`); const off = f === '_time' && n >= 3600 ? new Date().getTimezoneOffset() * 60 : 0; st.l.forEach(e => { if (isN(e[f])) e[as ? as[1] : f] = Math.floor((e[f] - off) / n) * n + off; }); },
    mvexpand: (st, b) => { const f = nameList(b)[0]; st.l = st.l.flatMap(e => arr(e[f]).length > 1 ? arr(e[f]).map(v => ({ ...e, [f]: v })) : [e]); },
    spath: (st, b) => { if (b && !/^input\s*=\s*\w+$/i.test(b.trim())) throw new RuleError('Only  spath  and  spath input=field  are supported by this app.'); const f = (/=\s*(\w+)/.exec(b) || [0, '_raw'])[1]; st.l.forEach(e => { try { Object.assign(e, CF.flatJson(JSON.parse(S(e[f])))); } catch (x) { /* not JSON */ } }); },
    extract: (st) => { st.l.forEach(e => { const kv = CF.readKv(S(e._raw || '')); Object.entries(kv).forEach(([k, v]) => { if (!(k in e)) e[k] = v; }); }); }
  };
  CMD.bucket = CMD.bin; CMD.kv = CMD.extract;
  /* events: [{_raw, _time, ...}]  ->  {rows, cols, steps:[{code, before, after, info}], error} */
  function pipeline(text, events) {
    text = text.replace(/```[\s\S]*?```/g, ' ').replace(/[\u201c\u201d]/g, '"').trim(); const parts = CF.splitPipes(text), st = { l: events.map(e => ({ ...e })), cols: null, made: new Set(), info: '' }, steps = []; let error = null;
    for (let i = 0; i < parts.length; i++) {
      const first = i === 0 && !/^(search|where|rex|eval|stats|table|fields|rename|regex|sort|head|top|spath|makeresults)\b/i.test(parts[0]); let s = parts[i]; if (!s) { if (i === 0) continue; error = { code: '|', text: 'There is an empty step between two pipes.' }; break; }
      const cmd = first ? 'search' : (/^\w+/.exec(s) || [''])[0].toLowerCase(), body = first ? s : s.slice(cmd.length).trim(), before = st.l.length; st.info = '';
      try {
        if (!CMD[cmd]) throw new RuleError(`The ${cmd || s.slice(0, 12)} command cannot be run on pasted logs in this app.`, 'Supported: ' + Object.keys(CMD).join(', ') + '.');
        let b = body; if (cmd === 'search') { b = b.replace(/\b(index|sourcetype|source|earliest|latest|eventtype)\s*=\s*("[^"]*"|\S+)/gi, '').replace(/\(\s*\)/g, '').trim(); if (b !== body) st.info = 'index, sourcetype and time words were skipped, because these are your pasted logs.'; b = b.replace(/^(AND|OR)\b|\b(AND|OR)$/g, '').trim(); }
        if (!(cmd === 'search' && (!b || b === '*'))) CMD[cmd](st, b);
      } catch (e) { if (!(e instanceof RuleError)) console.error(e); error = { code: s, text: e instanceof RuleError ? e.message : 'This step could not be run.', hint: e.hint }; break; }
      steps.push({ code: (i || !first ? '| ' : '') + s, before, after: st.l.length, info: st.info });
    }
    const seen = colsOf(st.l), cols = st.cols || ['_time', ...[...st.made].filter(c => seen.includes(c)), ...seen.filter(c => !st.made.has(c)).slice(0, 12), '_raw'].filter(c => st.l.some(e => !nul(e[c]))); return { rows: st.l, cols: [...new Set(cols)], steps, error };
  }
  /* the patterns in a pipeline, so they can be tried safely first */
  const patterns = (text) => { try { return CF.splitPipes(text).filter(s => /^(rex|regex)\b/i.test(s)).map(s => /"((?:[^"\\]|\\[\s\S])*)"/.exec(s)).filter(Boolean).map(m => unq(m[1])).filter(p => !/^s(\W).*\1/.test(p)); } catch (e) { return []; } };
  CF.spl = { parseExpr, parseEval, parseRex, runRex, run, truth, say, kql, fieldsIn, mapFields, pipeline, patterns, unq, reQ, isN, strftime };
})(globalThis);
