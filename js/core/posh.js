/* A small PowerShell for practice. It understands the parts an analyst uses most and works on pretend
   Windows data. It never touches the real computer. Anything it does not know raises Unknown, so an
   answer is never called wrong just because this shell is small. */
(function (root) {
  const CF = root.CF;
  class Unknown extends Error { constructor(what) { super(what); } }
  class PsError extends Error {}
  class Stop { constructor(kind, v) { this.kind = kind; this.v = v; } }
  class Obj { constructor(props, type, str) { this.p = props; this.type = type || 'PSCustomObject'; this.str = str; } }
  class Hash { constructor(o) { this.p = o || {}; } }
  class Dt { constructor(ms) { this.ms = ms; } }
  class Span { constructor(ms) { this.ms = ms; } }
  class Block { constructor(body, params) { this.body = body; this.params = params || []; } }
  class Type { constructor(n) { this.n = n.toLowerCase().replace(/^system\./, ''); this.raw = n; } }
  const isO = (x) => x instanceof Obj || x instanceof Hash;
  const key = (o, k) => { k = String(k).toLowerCase(); return Object.keys(o).find(x => x.toLowerCase() === k); };

  /* ---------- parser (works on characters, because PowerShell reads words differently in commands) ---------- */
  function parse(src) {
    src = src.replace(/\r\n/g, '\n').replace(/[\u201c\u201d]/g, '"').replace(/[\u2018\u2019]/g, "'").replace(/[\u2013\u2014]/g, '-');
    let i = 0;
    const fail = (m) => { const n = src.slice(0, i).split('\n').length; throw new PsError(`${m} (line ${n})`); };
    const sp = (nl) => { for (;;) { const c = src[i]; if (c === ' ' || c === '\t' || (nl && (c === '\n' || c === ';'))) i++; else if (c === '`' && src[i + 1] === '\n') i += 2; else if (c === '#' && (i === 0 || /[\s;({|]/.test(src[i - 1]))) { while (i < src.length && src[i] !== '\n') i++; } else if (src.startsWith('<#', i)) { const e = src.indexOf('#>', i); i = e < 0 ? src.length : e + 2; } else return; } };
    const at = (re) => { re.lastIndex = i; const m = re.exec(src); return m; };
    const eat = (s) => { if (src.startsWith(s, i)) { i += s.length; return true; } return false; };
    const need = (s) => { sp(true); if (!eat(s)) fail(i >= src.length ? `A closing "${s}" is missing` : `Expected "${s}" but found "${src[i]}"`); };
    const word = () => { const m = at(/[A-Za-z]+(?![\w-])/y); return m ? m[0].toLowerCase() : ''; };
    function block() { need('{'); return body('}'); }
    function body(end) { const out = []; for (;;) { sp(true); if (i >= src.length) { if (end) fail(`A closing "${end}" is missing`); return out; } if (end && src[i] === end) { i++; return out; } if ('})]'.includes(src[i])) fail(`Unexpected "${src[i]}"`); out.push(stmt()); sp(); if (i < src.length && !(end && src[i] === end) && !/[\n;]/.test(src[i])) { if (out[out.length - 1].block) continue; fail(`Did not expect "${src.slice(i, i + 12).split('\n')[0]}" here`); } } }
    function params() { const out = []; need('('); for (;;) { sp(true); if (eat(')')) return out; if (eat(',')) continue; let m = at(/\[[\w.[\]]+(?:\([^)]*\))?\]/y); if (m) { i += m[0].length; continue; } m = at(/\$(\w+)/y); if (!m) fail('A parameter must start with $'); i += m[0].length; sp(true); let d = null; if (eat('=')) { sp(true); d = expr(); } out.push({ n: m[1].toLowerCase(), d }); } }
    function stmt() {
      const w = word();
      if (w === 'if') { i += 2; const c = []; need('('); let t = pipe(true); need(')'); c.push([t, block()]); let e = null; for (;;) { const s = i; sp(true); const k = word(); if (k === 'elseif') { i += 6; need('('); t = pipe(true); need(')'); c.push([t, block()]); } else if (k === 'else') { i += 4; e = block(); break; } else { i = s; break; } } return { t: 'if', c, e, block: true }; }
      if (w === 'foreach' && /^foreach\s*\(/i.test(src.slice(i))) { i += 7; need('('); sp(true); const m = at(/\$(\w+)/y); if (!m) fail('foreach needs a variable, such as foreach ($x in $list)'); i += m[0].length; sp(true); if (word() !== 'in') fail('foreach needs the word "in"'); i += 2; const l = pipe(true); need(')'); return { t: 'each', v: m[1].toLowerCase(), l, b: block(), block: true }; }
      if (w === 'while') { i += 5; need('('); const c = pipe(true); need(')'); return { t: 'while', c, b: block(), block: true }; }
      if (w === 'for' && /^for\s*\(/i.test(src.slice(i))) { i += 3; need('('); sp(); const a = src[i] === ';' ? null : stmt(); need(';'.slice(0, 0)); sp(); eat(';'); sp(true); const c = pipe(true); sp(); eat(';'); sp(true); const s = src[i] === ')' ? null : stmt(); need(')'); return { t: 'for', a, c, s, b: block(), block: true }; }
      if (w === 'function') { i += 8; sp(); const m = at(/[\w-]+/y); i += m[0].length; sp(true); let ps = src[i] === '(' ? params() : null; need('{'); sp(true); if (word() === 'param') { i += 5; ps = params(); } return { t: 'func', n: m[0].toLowerCase(), f: new Block(body('}'), ps || []), block: true }; }
      if (w === 'try') { i += 3; const b = block(); let c = null, f = null; for (;;) { const s = i; sp(true); const k = word(); if (k === 'catch') { i += 5; sp(true); let m; while ((m = at(/\[[\w.]+\]\s*,?\s*/y))) i += m[0].length; c = block(); } else if (k === 'finally') { i += 7; f = block(); } else { i = s; break; } } return { t: 'try', b, c, f, block: true }; }
      if (w === 'return' || w === 'break' || w === 'continue' || w === 'exit' || w === 'throw') { i += w.length; sp(); return { t: w, v: i < src.length && !/[\n;}]/.test(src[i]) ? pipe() : null }; }
      if (w === 'param' && /^param\s*\(/i.test(src.slice(i))) { i += 5; return { t: 'params', ps: params(), block: true }; }
      if (w === 'switch' || w === 'do' || w === 'class' || w === 'begin' || w === 'process' || w === 'end') throw new Unknown(`"${w}"`);
      return pipe();
    }
    function pipe(nl) {
      sp(nl); const start = i, cast = at(/\[[\w.[\]]+\]\s*(?=\$\w+\s*=)/y); if (cast) i += cast[0].length;
      if (src[i] === '$') { // assignment?
        const save = i, target = postfix(); sp(); const m = at(/(\+=|-=|\*=|\/=|=)(?!=)/y);
        if (m && ['var', 'prop', 'idx'].includes(target.t)) { i += m[0].length; sp(true); const v = stmt(); return { t: 'set', target, op: m[1], v, cast: cast ? new Type(cast[0].trim().slice(1, -1)) : null }; }
        i = save;
      }
      i = cast ? start : i; const seg = [element()];
      for (;;) { sp(nl); if (src[i] === '|' && src[i + 1] !== '|') { i++; sp(true); if (i >= src.length) fail('Nothing follows the last |'); seg.push(element()); } else { // a line may also start with |
        const s = i; sp(true); if (src[i] === '|' && src[i + 1] !== '|') { i++; sp(true); seg.push(element()); continue; } i = s; break; } }
      const rd = at(/(\d?>>?)\s*(\S+)/y); if (rd && /^2?>/.test(rd[1])) { i += rd[0].length; if (!/^\$null$/i.test(rd[2])) { if (rd[1][0] === '2') throw new Unknown('2> to a file'); seg.push({ t: 'cmd', n: 'out-file', a: [{ v: { t: 'lit', v: rd[2].replace(/^["']|["']$/g, '') } }, ...(rd[1] === '>>' ? [{ p: 'append', sw: true }] : [])] }); } else if (rd[1][0] !== '2') seg.push({ t: 'cmd', n: 'out-null', a: [] }); }
      return seg.length === 1 && seg[0].t !== 'cmd' ? seg[0] : { t: 'pipe', seg };
    }
    function element() {
      sp();
      if (src[i] === '&' || (src[i] === '.' && /\s/.test(src[i + 1]))) throw new Unknown('calling a script with & or .');
      const m = at(/[A-Za-z%?][\w.\\:-]*|\.?[\\/][\w.\\/-]+/y);
      if (m && !/^-/.test(m[0]) && !/^\d/.test(m[0])) { i += m[0].length; return command(m[0]); }
      return expr();
    }
    function command(n) {
      const a = [];
      for (;;) {
        sp(); const c = src[i]; if (i >= src.length || /[\n;|)}]/.test(c) || at(/\d?>/y)) break;
        if (c === '&') throw new Unknown('&');
        let m = at(/-([A-Za-z?]\w*)(:?)/y);
        if (m) { i += m[0].length; if (m[2]) sp(); const k = i; sp(); const nx = src[i]; if (!m[2] && (i >= src.length || /[\n;|)}]/.test(nx) || at(/-[A-Za-z]/y) || at(/\d?>/y))) { a.push({ p: m[1].toLowerCase(), sw: true }); if (/[\n]/.test(src[k] || '')) i = k; } else a.push({ p: m[1].toLowerCase(), v: arg() }); continue; }
        a.push({ v: arg() });
      }
      return { t: 'cmd', n: n.toLowerCase(), raw: n, a };
    }
    function arg() { const l = [arg1()]; for (;;) { const s = i; sp(); if (eat(',')) { sp(true); l.push(arg1()); } else { i = s; break; } } return l.length === 1 ? l[0] : { t: 'arr', k: l }; }
    function arg1() {
      const c = src[i];
      if (/["'$({@[]/.test(c) && !(c === '[' && /^\[[^\]]*\][\w*?.]/.test(src.slice(i)))) { const e = postfix(); if (c === '$' && /[\\/\w.:-]/.test(src[i] || '')) { const m = at(/[^\s;|(){},"']+/y); i += m[0].length; return { t: 'join', k: [e, { t: 'lit', v: m[0] }] }; } return e; }
      const m = at(/(?:`[\s\S]|[^\s;|(){},"'`])+/y); if (!m) fail(`Unexpected "${c}"`); i += m[0].length;
      const v = m[0].replace(/`([\s\S])/g, '$1'); if (/\$\w/.test(v)) return interp(v); return { t: 'lit', v: /^-?\d+(\.\d+)?$/.test(v) ? Number(v) : v, bare: true };
    }
    /* expressions, lowest level first */
    const BIN = [/-(and|or|xor)\b/iy, /-(i?c?eq|[ic]?ne|[ic]?gt|[ic]?ge|[ic]?lt|[ic]?le|[ic]?like|[ic]?notlike|[ic]?match|[ic]?notmatch|[ic]?contains|[ic]?notcontains|[ic]?in|[ic]?notin|[ic]?replace|[ic]?split|join|is|isnot|as|band|bor)\b/iy, /(\+|-(?![A-Za-z]))(?![+\-=])/y, /([*\/%])(?!=)/y, /-(f)\b/iy, /(\.\.)/y];
    function expr() { return bin(0); }
    function bin(l) {
      if (l === BIN.length) return comma(); let a = bin(l + 1);
      for (;;) { const s = i; sp(); const m = at(BIN[l]); if (!m) { i = s; return a; } i += m[0].length; sp(true); a = { t: 'bin', op: m[1].toLowerCase(), a, b: bin(l + 1) }; }
    }
    function comma() { const first = unary(); const l = [first]; for (;;) { const s = i; sp(); if (src[i] === ',') { i++; sp(true); l.push(unary()); } else { i = s; break; } } return l.length === 1 ? first : { t: 'arr', k: l }; }
    function unary() {
      sp(); let m;
      if ((m = at(/-not\b|!/iy))) { i += m[0].length; return { t: 'not', a: unary() }; }
      if ((m = at(/-(join|split)\b/iy))) { i += m[0].length; return { t: 'un', op: m[1].toLowerCase(), a: unary() }; }
      if (src[i] === '-' && !/\d/.test(src[i + 1] || '')) { i++; return { t: 'neg', a: unary() }; }
      if (src[i] === ',') { i++; return { t: 'arr', k: [unary()] }; }
      if ((m = at(/\[([\w.]+(?:\[\])?)\]/y)) && !src.startsWith('::', i + m[0].length)) { i += m[0].length; const s = i; sp(); if (/[$"'(@[\w-]/.test(src[i] || '') && !at(/-(i|c)?(eq|ne|is|as)\b/iy)) return { t: 'cast', ty: new Type(m[1]), a: unary() }; i = s; return { t: 'lit', v: new Type(m[1]) }; }
      return postfix();
    }
    function postfix() {
      let e = prim();
      for (;;) {
        if (src.startsWith('::', i)) { i += 2; const m = at(/\w+/y); i += m[0].length; if (eat('(')) e = { t: 'stat', o: e, n: m[0].toLowerCase(), a: args() }; else e = { t: 'stat', o: e, n: m[0].toLowerCase() }; }
        else if (src[i] === '.' && /[\w"'$(]/.test(src[i + 1] || '')) { i++; let n; if (/\w/.test(src[i])) { const m = at(/\w+/y); i += m[0].length; n = { t: 'lit', v: m[0] }; } else n = prim(); if (src[i] === '(') { i++; e = { t: 'call', o: e, n, a: args() }; } else e = { t: 'prop', o: e, n }; }
        else if (src[i] === '[' && !/\s/.test(src[i - 1])) { i++; sp(true); const x = expr(); need(']'); e = { t: 'idx', o: e, i: x }; }
        else if (src.startsWith('++', i) || src.startsWith('--', i)) { const op = src[i]; i += 2; e = { t: 'inc', o: e, d: op === '+' ? 1 : -1 }; }
        else return e;
      }
    }
    function args() { const l = []; for (;;) { sp(true); if (eat(')')) return l; if (eat(',')) continue; const s = bin1(); l.push(s); } }
    function bin1() { const c = comma; comma = unary; try { return expr(); } finally { comma = c; } } // eslint-disable-line no-func-assign
    function prim() {
      sp(); const c = src[i]; let m;
      if (c === "'") { let s = ''; i++; for (;;) { if (i >= src.length) fail('A single quote is never closed'); if (src[i] === "'") { if (src[i + 1] === "'") { s += "'"; i += 2; continue; } i++; break; } s += src[i++]; } return { t: 'lit', v: s }; }
      if (c === '"') { let s = ''; i++; for (;;) { if (i >= src.length) fail('A double quote is never closed'); if (src[i] === '`') { s += src[i] + src[i + 1]; i += 2; continue; } if (src.startsWith('$(', i)) { let d = 0; do { if (src[i] === '(') d++; if (src[i] === ')') d--; s += src[i++]; } while ((d || s.slice(-1) === '$') && i < src.length); continue; } if (src[i] === '"') { if (src[i + 1] === '"') { s += '`"'; i += 2; continue; } i++; break; } s += src[i++]; } return interp(s); }
      if (/^@['"]/.test(src.slice(i, i + 2))) throw new Unknown('here-strings (@" "@)');
      if (eat('$(') || eat('@(')) { const arr = src[i - 2] === '@'; return { t: arr ? 'list' : 'sub', b: body(')') }; }
      if (eat('@{')) return hash();
      if (eat('(')) { sp(true); const e = pipe(true); need(')'); return { t: 'par', e }; }
      if (c === '{') { i++; sp(true); let ps = null; if (word() === 'param') { i += 5; ps = params(); } return { t: 'lit', v: new Block(body('}'), ps || []) }; }
      if ((m = at(/\$(?:\{([^}]+)\}|((?:env|script|global|local):)?(\w+|[_?$]))/iy))) { i += m[0].length; return { t: 'var', n: ((/^env/i.test(m[2] || '') ? 'env:' : '') + (m[1] || m[3])).toLowerCase() }; }
      if ((m = at(/\[([\w.]+(?:\[\])?)\]/y))) { i += m[0].length; return { t: 'lit', v: new Type(m[1]) }; }
      if ((m = at(/-?(?:0x[0-9a-f]+|\d+(?:\.\d+)?|\.\d+)(kb|mb|gb|tb)?(?![\w])/iy))) { i += m[0].length; const n = Number(m[1] ? m[0].slice(0, -2) : m[0]); return { t: 'lit', v: n * ({ kb: 1024, mb: 1048576, gb: 1073741824, tb: 1099511627776 }[(m[1] || '').toLowerCase()] || 1) }; }
      if (i >= src.length) fail('The command ends too early');
      if ((m = at(/[A-Za-z][\w-]*/y))) fail(`"${m[0]}" needs quotes here, or brackets if it is a command`);
      return fail(`Unexpected "${c}"`);
    }
    function hash() { const kv = []; for (;;) { sp(true); if (eat('}')) return { t: 'hash', kv }; let k; const m = at(/[\w-]+/y); if (m) { i += m[0].length; k = { t: 'lit', v: m[0] }; } else k = prim(); sp(); if (!eat('=')) fail('A hashtable entry looks like  Name = value'); sp(true); const v = pipe(); kv.push([k, v]); sp(); } }
    function interp(s) {
      const k = []; let lit = '', j = 0; const flush = () => { if (lit) k.push({ t: 'lit', v: lit }); lit = ''; };
      while (j < s.length) {
        if (s[j] === '`') { lit += { n: '\n', t: '\t', r: '\r', 0: '\0' }[s[j + 1]] || s[j + 1] || ''; j += 2; continue; }
        if (s.startsWith('$(', j)) { let d = 0, e = j + 1; do { if (s[e] === '(') d++; if (s[e] === ')') d--; e++; } while (d && e < s.length); flush(); k.push({ t: 'sub', b: parse(s.slice(j + 2, e - 1)) }); j = e; continue; }
        const m = /^\$(?:\{([^}]+)\}|(env:)?(\w+))/i.exec(s.slice(j)); if (m) { flush(); k.push({ t: 'var', n: ((m[2] || '') + (m[1] || m[3])).toLowerCase() }); j += m[0].length; continue; }
        lit += s[j++];
      }
      flush(); return k.length === 1 && k[0].t === 'lit' ? k[0] : { t: 'join', k };
    }
    return body(null);
  }

  /* ---------- values ---------- */
  const p2 = (n) => String(n).padStart(2, '0');
  const D = (d) => new Date(d.ms);
  function fmtDate(d, f) {
    const x = D(d), H = x.getUTCHours(), M = x.toLocaleString('en-US', { month: 'long', timeZone: 'UTC' }), W = x.toLocaleString('en-US', { weekday: 'long', timeZone: 'UTC' });
    if (!f) return `${p2(x.getUTCMonth() + 1)}/${p2(x.getUTCDate())}/${x.getUTCFullYear()} ${p2(H)}:${p2(x.getUTCMinutes())}:${p2(x.getUTCSeconds())}`;
    if (f === 'o' || f === 's') return x.toISOString().slice(0, 19);
    return f.replace(/yyyy|yy|MMMM|MMM|MM|M|dddd|ddd|dd|d|HH|H|hh|h|mm|m|ss|s|tt/g, k => ({ yyyy: x.getUTCFullYear(), yy: String(x.getUTCFullYear()).slice(2), MMMM: M, MMM: M.slice(0, 3), MM: p2(x.getUTCMonth() + 1), M: x.getUTCMonth() + 1, dddd: W, ddd: W.slice(0, 3), dd: p2(x.getUTCDate()), d: x.getUTCDate(), HH: p2(H), H, hh: p2(H % 12 || 12), h: H % 12 || 12, mm: p2(x.getUTCMinutes()), m: x.getUTCMinutes(), ss: p2(x.getUTCSeconds()), s: x.getUTCSeconds(), tt: H < 12 ? 'AM' : 'PM' }[k]));
  }
  function str(v) {
    if (v === null || v === undefined) return ''; if (v === true) return 'True'; if (v === false) return 'False';
    if (typeof v === 'number') return String(Math.abs(v) < 1e15 ? Number(v.toPrecision(15)) : v);
    if (Array.isArray(v)) return v.map(str).join(' '); if (v instanceof Dt) return fmtDate(v); if (v instanceof Span) return new Date(Math.abs(v.ms)).toISOString().slice(11, 19);
    if (v instanceof Hash) return 'System.Collections.Hashtable'; if (v instanceof Type) return v.raw;
    if (v instanceof Obj) return v.str !== undefined ? v.str : '@{' + Object.entries(v.p).map(([k, x]) => `${k}=${str(x)}`).join('; ') + '}';
    return String(v);
  }
  const arr = (v) => v === null || v === undefined ? [] : Array.isArray(v) ? v : [v];
  const unarr = (l) => l.length === 0 ? null : l.length === 1 ? l[0] : l;
  const truth = (v) => Array.isArray(v) ? v.length > 1 || (v.length === 1 && truth(v[0])) : v === 0 || v === '' || v === null || v === undefined || v === false ? false : true;
  function num(v) { if (typeof v === 'number') return v; if (typeof v === 'boolean') return +v; if (v === null || v === undefined) return 0; if (v instanceof Dt || v instanceof Span) return v.ms; const n = Number(String(v).trim() || 0); if (Number.isNaN(n)) throw new PsError(`Cannot convert "${str(v)}" to a number`); return n; }
  function date(v) { if (v instanceof Dt) return v; const s = String(v), t = Date.parse(/^\d{4}-\d\d-\d\d$/.test(s) ? s + 'T00:00Z' : /Z$/.test(s) ? s : s.replace(' ', 'T') + 'Z'); const u = Number.isNaN(t) ? Date.parse(s + ' UTC') : t; if (Number.isNaN(u)) throw new PsError(`"${s}" was not recognized as a date`); return new Dt(u); }
  function cmp(a, b, cs) {
    if (a instanceof Dt) { const y = date(b); return a.ms - y.ms; }
    if (a instanceof Span || b instanceof Span) return num(a) - num(b);
    if (typeof a === 'number' && b !== null && b !== undefined) return a - num(b); if (typeof a === 'boolean') return +a - +truth(b);
    if (a === null || a === undefined) return b === null || b === undefined ? 0 : -1; if (b === null || b === undefined) return 1;
    let x = str(a), y = str(b); if (!cs) { x = x.toLowerCase(); y = y.toLowerCase(); } return x < y ? -1 : x > y ? 1 : 0;
  }
  const same = (a, b, cs) => { try { return cmp(a, b, cs) === 0; } catch (e) { return false; } };
  const like = (p, cs) => new RegExp('^' + str(p).replace(/`(.)/g, '$1').replace(/[.+^${}()|\\]/g, '\\$&').replace(/\*/g, '[\\s\\S]*').replace(/\?/g, '[\\s\\S]') + '$', cs ? '' : 'i');
  const rx = (p, f) => { const j = CF.toJsRegex(str(p), f); try { return new RegExp(j.p, j.f); } catch (e) { throw new PsError(`Invalid pattern '${str(p)}'`); } };
  function getProp(o, n) {
    const k = String(n).toLowerCase();
    if (o === null || o === undefined) return k === 'count' || k === 'length' ? 0 : null;
    if (Array.isArray(o)) { if (k === 'count' || k === 'length') return o.length; const r = o.map(x => getProp(x, n)).filter(x => x !== null && x !== undefined).flat(); return unarr(r); }
    if (o instanceof Hash) { const f = key(o.p, n); if (f !== undefined) return o.p[f]; if (k === 'count') return Object.keys(o.p).length; if (k === 'keys') return Object.keys(o.p); if (k === 'values') return Object.values(o.p); return null; }
    if (o instanceof Obj) { const f = key(o.p, n); if (f !== undefined) { const v = o.p[f]; return typeof v === 'function' ? v() : v; } if (k === 'count' || k === 'length') return 1; if (k === 'psobject') return new Obj({ Properties: Object.keys(o.p).map(x => new Obj({ Name: x, Value: o.p[x] })) }); return null; }
    if (o instanceof Dt) { const x = D(o); const m = { hour: x.getUTCHours(), minute: x.getUTCMinutes(), second: x.getUTCSeconds(), day: x.getUTCDate(), month: x.getUTCMonth() + 1, year: x.getUTCFullYear(), dayofweek: x.toLocaleString('en-US', { weekday: 'long', timeZone: 'UTC' }), date: new Dt(Math.floor(o.ms / 864e5) * 864e5) }; if (k in m) return m[k]; }
    if (o instanceof Span) { const m = { totaldays: 864e5, totalhours: 36e5, totalminutes: 6e4, totalseconds: 1e3, totalmilliseconds: 1 }; if (m[k]) return o.ms / m[k]; if (k === 'days') return Math.trunc(o.ms / 864e5); }
    if (typeof o === 'string' && k === 'length') return o.length; if (k === 'count' || k === 'length') return 1; if (typeof o === 'string' && o.matchAll && k === 'value') return null;
    return null;
  }
  const splitRe = (s, re, n) => n > 0 ? (() => { const out = []; let m; const g = new RegExp(re.source, re.flags.replace('g', '')); while (out.length < n - 1 && (m = g.exec(s))) { out.push(s.slice(0, m.index), ...m.slice(1).filter(x => x !== undefined)); s = s.slice(m.index + (m[0].length || 1)); } return [...out, s]; })() : s.split(re);
  function method(o, n, a) {
    const k = String(n).toLowerCase();
    if (k === 'tostring') return o instanceof Dt ? fmtDate(o, a[0]) : typeof o === 'number' && a[0] ? format(`{0:${a[0]}}`, [o]) : str(o);
    if (k === 'gettype') return new Obj({ Name: Array.isArray(o) ? 'Object[]' : typeof o === 'string' ? 'String' : typeof o === 'number' ? Number.isInteger(o) ? 'Int32' : 'Double' : typeof o === 'boolean' ? 'Boolean' : o instanceof Dt ? 'DateTime' : o instanceof Hash ? 'Hashtable' : o.type || 'Object' });
    if (k === 'equals') return same(o, a[0], true);
    if (typeof o === 'string') {
      const s = str(a[0]), ch = a.length ? new RegExp(`^[${CF.model.reEsc(arr(a[0]).map(str).join(''))}]+`) : /^\s+/, ce = a.length ? new RegExp(`[${CF.model.reEsc(arr(a[0]).map(str).join(''))}]+$`) : /\s+$/;
      switch (k) {
        case 'contains': return o.includes(s); case 'startswith': return o.startsWith(s); case 'endswith': return o.endsWith(s); case 'indexof': return o.indexOf(s); case 'lastindexof': return o.lastIndexOf(s);
        case 'replace': return o.split(s).join(str(a[1])); case 'toupper': return o.toUpperCase(); case 'tolower': return o.toLowerCase(); case 'trim': return o.replace(ch, '').replace(ce, ''); case 'trimstart': return o.replace(ch, ''); case 'trimend': return o.replace(ce, '');
        case 'substring': if (num(a[0]) > o.length || (a.length > 1 && num(a[0]) + num(a[1]) > o.length)) throw new PsError('Substring: the position is outside the text'); return a.length > 1 ? o.substr(num(a[0]), num(a[1])) : o.slice(num(a[0]));
        case 'split': return a.length ? o.split(new RegExp(arr(a[0]).map(x => str(x).length > 1 ? CF.model.reEsc(str(x)) : CF.model.reEsc(str(x))).join('|'))) : o.split(/\s/); case 'tochararray': return [...o]; case 'padleft': return o.padStart(num(a[0]), a[1] ? str(a[1]) : ' '); case 'padright': return o.padEnd(num(a[0]), a[1] ? str(a[1]) : ' '); case 'insert': return o.slice(0, num(a[0])) + str(a[1]) + o.slice(num(a[0])); case 'remove': return o.slice(0, num(a[0])) + (a.length > 1 ? o.slice(num(a[0]) + num(a[1])) : '');
      }
    }
    if (o instanceof Dt) { const u = { adddays: 864e5, addhours: 36e5, addminutes: 6e4, addseconds: 1e3 }[k]; if (u) return new Dt(o.ms + num(a[0]) * u); if (k === 'toshortdatestring') return fmtDate(o, 'M/d/yyyy'); if (k === 'touniversaltime' || k === 'tolocaltime') return o; }
    if (o instanceof Hash) { if (k === 'containskey' || k === 'contains') return key(o.p, str(a[0])) !== undefined; if (k === 'add') { o.p[str(a[0])] = a[1]; return undefined; } if (k === 'remove') { delete o.p[key(o.p, str(a[0]))]; return undefined; } if (k === 'getenumerator') return Object.entries(o.p).map(([x, v]) => new Obj({ Name: x, Key: x, Value: v })); }
    if (Array.isArray(o)) { if (k === 'contains') return o.some(x => same(x, a[0], true)); if (k === 'add') { o.push(a[0]); return undefined; } if (k === 'indexof') return o.findIndex(x => same(x, a[0], true)); return unarr(o.map(x => method(x, n, a)).flat()); }
    throw new Unknown(`the method .${n}()`);
  }
  function format(f, a) { return str(f).replace(/\{(\d+)(?:,(-?\d+))?(?::([^}]+))?\}/g, (m, i, w, s) => { let v = a[+i]; if (s) v = v instanceof Dt ? fmtDate(v, s) : /^n(\d*)$/i.test(s) ? num(v).toLocaleString('en-US', { minimumFractionDigits: +(s.slice(1) || 2), maximumFractionDigits: +(s.slice(1) || 2) }) : /^f(\d*)$/i.test(s) ? num(v).toFixed(+(s.slice(1) || 2)) : /^d(\d+)$/i.test(s) ? String(num(v)).padStart(+s.slice(1), '0') : /^x(\d*)$/i.test(s) ? num(v).toString(16).padStart(+(s.slice(1) || 0), '0') : /^p(\d*)$/i.test(s) ? (num(v) * 100).toFixed(+(s.slice(1) || 2)) + '%' : (() => { throw new Unknown(`the format ${s}`); })(); v = str(v); return w ? +w < 0 ? v.padEnd(-w) : v.padStart(+w) : v; }); }
  const b2s = (b) => { let s = ''; b.forEach(x => { s += String.fromCharCode(x); }); return s; };
  const ENC = { utf8: [(b) => new TextDecoder().decode(Uint8Array.from(b)), (s) => [...new TextEncoder().encode(s)]], unicode: [(b) => { let s = ''; for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode(b[i] | b[i + 1] << 8); return s; }, (s) => s.split('').flatMap(c => [c.charCodeAt(0) & 255, c.charCodeAt(0) >> 8])], ascii: [(b) => b2s(b.map(x => x > 127 ? 63 : x)), (s) => s.split('').map(c => c.charCodeAt(0) > 127 ? 63 : c.charCodeAt(0))] };
  const round = (x, d) => { const f = 10 ** (d || 0), y = x * f, r = Math.round(y); return (Math.abs(y % 1) === 0.5 ? 2 * Math.round(y / 2) : r) / f; };
  function stat(t, n, a) {
    if (t instanceof Obj && t.enc) { }
    if (!(t instanceof Type)) throw new Unknown('::' + n);
    const k = t.n + '::' + n;
    if (k === 'convert::frombase64string') { const s = str(a[0]).replace(/\s/g, ''); if (/[^A-Za-z0-9+/=]/.test(s) || s.length % 4) throw new PsError('The input is not a valid Base-64 string'); return [...atob(s)].map(c => c.charCodeAt(0)); }
    if (k === 'convert::tobase64string') return btoa(b2s(arr(a[0]))); if (k === 'convert::toint32') return a.length > 1 ? parseInt(str(a[0]), num(a[1])) : round(num(a[0])); if (k === 'convert::tostring') return a.length > 1 ? num(a[0]).toString(num(a[1])) : str(a[0]);
    if (/^text\.encoding::/.test(k) && ENC[n]) { const o = new Obj({ EncodingName: n }); o.enc = ENC[n]; return o; }
    if (/^math::/.test(k)) { if (n === 'round') return round(num(a[0]), a[1]); if (n === 'pi') return Math.PI; if (['floor', 'ceiling', 'abs', 'max', 'min', 'sqrt', 'pow'].includes(n)) return Math[n === 'ceiling' ? 'ceil' : n](...a.map(num)); }
    if (k === 'string::isnullorempty') return str(a[0]) === ''; if (k === 'string::isnullorwhitespace') return str(a[0]).trim() === ''; if (k === 'string::join') return arr(a.length > 2 ? a.slice(1) : a[1]).map(str).join(str(a[0]));
    if (k === 'datetime::now' || k === 'datetime::utcnow') return new Dt(CF.POSH_NOW); if (k === 'datetime::today') return new Dt(Math.floor(CF.POSH_NOW / 864e5) * 864e5); if (k === 'datetime::parse') return date(a[0]); if (k === 'environment::newline') return '\n';
    if (k === 'regex::matches') return [...str(a[0]).matchAll(rx(a[1], 'g'))].map(mobj); if (k === 'regex::match') { const m = rx(a[1], '').exec(str(a[0])); return m ? mobj(m) : new Obj({ Success: false, Value: '' }, 'Match', ''); } if (k === 'regex::ismatch') return rx(a[1], '').test(str(a[0])); if (k === 'regex::replace') return str(a[0]).replace(rx(a[1], 'g'), str(a[2])); if (k === 'regex::escape') return CF.model.reEsc(str(a[0]));
    if (k === 'io.file::readalllines' || k === 'io.file::readalltext' || k === 'io.path::getfilename') throw new Unknown(`[${t.raw}]::${n}`);
    throw new Unknown(`[${t.raw}]::${n}`);
  }
  const mobj = (m) => { const g = [...m].map((v, i) => new Obj({ Value: v === undefined ? '' : v, Success: v !== undefined, Name: String(i) }, 'Group', v === undefined ? '' : v)); g.named = m.groups || {}; return new Obj({ Value: m[0], Index: m.index, Length: m[0].length, Success: true, Groups: g, Captures: [g[0]] }, 'Match', m[0]); };
  function cast(t, v) {
    if (t.n.endsWith('[]')) return arr(v).map(x => t.n === 'object[]' ? x : cast(new Type(t.n.slice(0, -2)), x));
    switch (t.n) {
      case 'int': case 'int32': case 'int64': case 'long': return Array.isArray(v) ? (() => { throw new PsError('Cannot convert a list to a number'); })() : round(num(v)); case 'double': case 'float': case 'decimal': case 'single': return num(v); case 'string': return str(v); case 'bool': case 'boolean': return truth(v); case 'datetime': return date(v); case 'array': case 'object': return t.n === 'array' ? arr(v) : v; case 'char': return typeof v === 'number' ? String.fromCharCode(v) : str(v);
      case 'pscustomobject': case 'psobject': case 'ordered': return v instanceof Hash ? t.n === 'ordered' ? v : new Obj({ ...v.p }) : v; case 'regex': return str(v); case 'hashtable': return v; case 'void': return null; case 'timespan': return new Span(num(v));
      case 'ipaddress': case 'net.ipaddress': if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(str(v))) throw new PsError(`"${str(v)}" is not an IP address`); return new Obj({ IPAddressToString: str(v), Address: str(v) }, 'IPAddress', str(v));
    }
    throw new Unknown(`the type [${t.raw}]`);
  }

  /* ---------- running ---------- */
  function run(src, world) {
    const files = { ...world.files }, vars = Object.assign(Object.create(null), { true: true, false: false, null: null, home: 'C:\\Users\\analyst', pwd: new Obj({ Path: 'C:\\Users\\analyst' }, 'PathInfo', 'C:\\Users\\analyst'), erroractionpreference: 'Continue', matches: null, args: [] }), funcs = {}, screen = [], errs = []; let steps = 0, scope = vars;
    const tick = () => { if (++steps > 300000) throw new PsError('Stopped: this runs for too long. Is there a loop that never ends?'); };
    const soft = (m, a) => { if (/^stop$/i.test(str(a && a.erroraction || a && a.ea || vars.erroractionpreference))) throw new PsError(m); if (!/^(silentlycontinue|ignore)$/i.test(str(a && (a.erroraction || a.ea)))) errs.push(m); };
    const envs = { 'env:username': 'analyst', 'env:computername': 'WS-01', 'env:temp': 'C:\\Users\\analyst\\AppData\\Local\\Temp', 'env:userprofile': 'C:\\Users\\analyst' };
    const get = (n) => n.startsWith('env:') ? envs[n] ?? null : n in scope ? scope[n] : null;
    function withVars(add, fn) { const old = scope; scope = Object.create(scope); Object.assign(scope, add); try { return fn(); } finally { scope = old; } }
    /* run a block with $_ : blocks share the caller's variables */
    function call(b, it) { const had = Object.prototype.hasOwnProperty.call(scope, '_'), old = scope._; scope._ = it; try { return exec(b.body); } finally { if (had) scope._ = old; else delete scope._; } }
    const callv = (b, it) => unarr(call(b, it));
    function exec(body) { const out = []; for (const s of body) { tick(); const r = st(s); if (r !== undefined) out.push(...r); } return out; }
    const flat = (v) => v === undefined || v === null ? [] : Array.isArray(v) ? [...v] : [v];
    function loop(fn) { try { fn(); } catch (e) { if (e instanceof Stop && e.kind === 'continue') return false; if (e instanceof Stop && e.kind === 'break') return true; throw e; } return false; }
    function st(s) {
      switch (s.t) {
        case 'if': for (const [c, b] of s.c) if (truth(ev(c))) return exec(b); return s.e ? exec(s.e) : [];
        case 'each': { const out = []; for (const x of flat(ev(s.l))) { tick(); if (loop(() => { scope[s.v] = x; collect(out, s.b); })) break; } return out; }
        case 'while': { const out = []; while (truth(ev(s.c))) { tick(); if (loop(() => collect(out, s.b))) break; } return out; }
        case 'for': { const out = []; if (s.a) st(s.a); while (truth(ev(s.c))) { tick(); if (loop(() => collect(out, s.b))) break; if (s.s) st(s.s); } return out; }
        case 'func': funcs[s.n] = s.f; return []; case 'params': s.ps.forEach(p => { if (p.d && !(p.n in scope)) scope[p.n] = ev(p.d); }); return [];
        case 'try': try { const old = vars.erroractionpreference; try { return exec(s.b); } finally { vars.erroractionpreference = old; } } catch (e) { if (!(e instanceof PsError) || !s.c) throw e; return call(new Block(s.c), new Obj({ Exception: new Obj({ Message: e.message }, 'Exception', e.message) }, 'ErrorRecord', e.message)); } finally { if (s.f) exec(s.f); }
        case 'return': throw new Stop('return', s.v ? flat(ev(s.v)) : []); case 'exit': throw new Stop('return', []); case 'break': case 'continue': throw new Stop(s.t); case 'throw': throw new PsError(s.v ? str(ev(s.v)) : 'ScriptHalted');
        case 'set': assign(s); return []; case 'inc': ev(s); return [];
        case 'call': { const v = ev(s); return v === undefined ? [] : flat(v); }
      }
      return flat(ev(s));
    }
    function collect(out, b) { try { for (const x of b) { tick(); const r = st(x); if (r) out.push(...r); } } catch (e) { throw e; } }
    function assign(s) {
      let v = s.v.t === 'pipe' ? unarr(pipeline(s.v.seg)) : ['if', 'each', 'while', 'for', 'try'].includes(s.v.t) ? unarr(st(s.v)) : s.v.t === 'set' ? (assign(s.v), ev(s.v.target)) : ev(s.v);
      if (s.op !== '=') { const old = ev(s.target); v = arith(s.op[0], old, v); } if (s.cast) v = cast(s.cast, v);
      const t = s.target; if (t.t === 'var') { if (t.n.startsWith('env:')) envs[t.n] = str(v); else { let o = scope; if (s.op !== '=') while (o && !Object.prototype.hasOwnProperty.call(o, t.n) && Object.getPrototypeOf(o)) o = Object.getPrototypeOf(o); (o || scope)[t.n] = v; } return; }
      const o = ev(t.o), k = t.t === 'prop' ? ev(t.n) : ev(t.i); if (Array.isArray(o)) { o[num(k) < 0 ? o.length + num(k) : num(k)] = v; return; } if (!isO(o)) throw new PsError(`Cannot set "${str(k)}" on an empty value`); const f = key(o.p, k); if (o instanceof Obj && f === undefined) throw new PsError(`The property '${str(k)}' cannot be found`); o.p[f === undefined ? str(k) : f] = v;
    }
    function arith(op, a, b) {
      if (op === '+') { if (a === null || a === undefined) return b; if (Array.isArray(a)) return [...a, ...arr(b)]; if (typeof a === 'string') return a + str(b); if (a instanceof Hash && b instanceof Hash) return new Hash({ ...a.p, ...b.p }); if (a instanceof Dt && b instanceof Span) return new Dt(a.ms + b.ms); return num(a) + num(b); }
      if (op === '-') { if (a instanceof Dt) return b instanceof Dt ? new Span(a.ms - b.ms) : new Dt(a.ms - num(b)); return num(a) - num(b); }
      if (op === '*') { if (typeof a === 'string') return a.repeat(num(b)); return num(a) * num(b); }
      if (num(b) === 0) throw new PsError('Attempted to divide by zero'); return op === '/' ? num(a) / num(b) : num(a) % num(b);
    }
    function ev(e) {
      tick();
      switch (e.t) {
        case 'lit': return e.v; case 'var': return get(e.n); case 'join': return e.k.map(x => str(ev(x))).join(''); case 'par': return e.e.t === 'pipe' ? unarr(pipeline(e.e.seg)) : e.e.t === 'set' ? (assign(e.e), ev(e.e.target)) : ev(e.e);
        case 'sub': return unarr(exec(e.b)); case 'list': return exec(e.b); case 'arr': return e.k.map(ev); case 'hash': return new Hash(Object.fromEntries(e.kv.map(([k, v]) => [str(ev(k)), ev(v)]))); case 'pipe': return unarr(pipeline(e.seg)); case 'cmd': return unarr(pipeline([e]));
        case 'not': return !truth(ev(e.a)); case 'neg': return -num(ev(e.a)); case 'cast': return cast(e.ty, e.ty.n === 'ordered' || e.a.t !== 'hash' ? ev(e.a) : ev(e.a)); case 'un': return e.op === 'join' ? arr(ev(e.a)).map(str).join('') : arr(ev(e.a)).flatMap(x => str(x).trim().split(/\s+/));
        case 'inc': { const old = ev(e.o); assign({ target: e.o, op: '=', v: { t: 'lit', v: num(old) + e.d } }); return old; }
        case 'prop': return getProp(ev(e.o), ev(e.n));
        case 'idx': { const o = ev(e.o), k = ev(e.i); if (o === null || o === undefined) throw new PsError('Cannot index into a null array'); if (o instanceof Hash) return getProp(o, k); if (o && o.named && typeof k === 'string') return new Obj({ Value: o.named[k] || '' }, 'Group', o.named[k] || ''); const l = Array.isArray(o) || typeof o === 'string' ? o : [o], g = (n) => l[num(n) < 0 ? l.length + num(n) : num(n)] ?? null; return Array.isArray(k) ? k.map(g).filter(x => x !== null) : g(k); }
        case 'call': { const o = ev(e.o), n = ev(e.n), a = e.a.map(ev); if (o && o.enc) { if (/^getstring$/i.test(n)) return o.enc[0](arr(a[0])); if (/^getbytes$/i.test(n)) return o.enc[1](str(a[0])); } if (o === null || o === undefined) throw new PsError('You cannot call a method on a null-valued expression'); if (/^(where|foreach)$/i.test(n) && a[0] instanceof Block) return /^w/i.test(n) ? arr(o).filter(x => truth(callv(a[0], x))) : arr(o).flatMap(x => call(a[0], x)); return method(o, n, a); }
        case 'stat': return stat(ev(e.o), e.n, (e.a || []).map(ev)); case 'bin': return bin(e);
      }
      return unarr(st(e));
    }
    function bin(e) {
      const op = e.op.replace(/^[ic](?=eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|contains|notcontains|in$|notin|replace|split)/, ''), cs = op !== e.op && e.op[0] === 'c' && op !== 'contains' || /^ccontains/.test(e.op);
      if (op === 'and') return truth(ev(e.a)) && truth(ev(e.b)); if (op === 'or') return truth(ev(e.a)) || truth(ev(e.b));
      const a = ev(e.a), b = ev(e.b), many = (f) => Array.isArray(a) ? a.filter(f) : f(a);
      switch (op) {
        case 'eq': return many(x => same(x, b, cs)); case 'ne': return many(x => !same(x, b, cs)); case 'gt': return many(x => cmp(x, b, cs) > 0); case 'ge': return many(x => cmp(x, b, cs) >= 0); case 'lt': return many(x => cmp(x, b, cs) < 0); case 'le': return many(x => cmp(x, b, cs) <= 0);
        case 'like': return many(x => like(b, cs).test(str(x))); case 'notlike': return many(x => !like(b, cs).test(str(x)));
        case 'match': case 'notmatch': { const re = rx(b, cs ? '' : 'i'), f = (x) => { const m = re.exec(str(x)); if (m && !Array.isArray(a)) { const h = {}; m.forEach((v, i) => { if (v !== undefined) h[i] = v; }); Object.assign(h, m.groups || {}); scope.matches = new Hash(h); } return op === 'match' ? !!m : !m; }; return many(f); }
        case 'contains': return arr(a).some(x => same(x, b, cs)); case 'notcontains': return !arr(a).some(x => same(x, b, cs)); case 'in': return arr(b).some(x => same(x, a, cs)); case 'notin': return !arr(b).some(x => same(x, a, cs));
        case 'replace': { const l = arr(b), re = rx(l[0], cs ? 'g' : 'gi'), to = str(l[1] ?? '').replace(/\$\{(\w+)\}/g, (m, n) => /^\d+$/.test(n) ? '$' + n : `$<${n}>`), r = arr(a).map(x => str(x).replace(re, to)); return Array.isArray(a) ? r : r[0]; }
        case 'split': { const l = arr(b); return arr(a).flatMap(x => splitRe(str(x), rx(l[0], cs ? '' : 'i'), l[1] ? num(l[1]) : 0)); } case 'join': return arr(a).map(str).join(str(b)); case 'f': return format(a, arr(b)); case '..': { const x = num(a), y = num(b), o = []; for (let i = x; x <= y ? i <= y : i >= y; i += x <= y ? 1 : -1) { tick(); o.push(i); } return o; }
        case 'is': case 'isnot': { const t = b instanceof Type ? b.n : str(b).toLowerCase(), r = { string: typeof a === 'string', int: Number.isInteger(a), int32: Number.isInteger(a), datetime: a instanceof Dt, array: Array.isArray(a), hashtable: a instanceof Hash }[t]; if (r === undefined) throw new Unknown('-is ' + t); return op === 'is' ? r : !r; } case 'as': try { return cast(b, a); } catch (x) { if (x instanceof Unknown) throw x; return null; }
        case 'band': return num(a) & num(b); case 'bor': return num(a) | num(b); case 'xor': return truth(a) !== truth(b);
      }
      return arith(op, a, b);
    }
    function pipeline(seg) {
      let data = null;
      seg.forEach((s, i) => { if (s.t !== 'cmd') { if (i) throw new PsError('Only a command can follow a |. Use Where-Object or ForEach-Object'); data = flat(ev(s)); return; } data = cmd(s, data, i > 0); });
      return data || [];
    }

    /* ---------- commands ---------- */
    const path = (p) => { p = str(p).replace(/\//g, '\\').replace(/^\.\\/, '').replace(/^~\\?/, '').replace(/^C:\\Users\\analyst\\?/i, '').replace(/\\+$/, ''); return p === '.' ? '' : p; };
    const names = () => Object.keys(files), full = (f) => 'C:\\Users\\analyst' + (f ? '\\' + f : '');
    const match = (p) => { const re = like(path(p).replace(/\[/g, '\\[')); return names().filter(f => re.test(f) && (/\*/.test(p) ? f.split('\\').length === path(p).split('\\').length : true)); };
    const read = (p, a) => { const m = match(p); if (!m.length) { soft(`Cannot find path '${full(path(p))}' because it does not exist.`, a); return null; } return m; };
    const linesOf = (f) => { const t = files[f].replace(/\r?\n$/, ''); return t === '' ? [] : t.split(/\r?\n/); };
    const fileObj = (f) => { const b = f.split('\\').pop(), bs = new TextEncoder().encode(files[f]).length, t = new Dt((world.times && world.times[f]) || CF.POSH_NOW - 864e5 * 9); return new Obj({ Mode: '-a---', LastWriteTime: t, CreationTime: t, Length: bs, Name: b, FullName: full(f), BaseName: b.replace(/\.[^.]*$/, ''), Extension: (/\.[^.]*$/.exec(b) || [''])[0], DirectoryName: full(f.split('\\').slice(0, -1).join('\\')), PSIsContainer: false }, 'FileInfo', full(f)); };
    const dirObj = (d) => new Obj({ Mode: 'd----', LastWriteTime: new Dt(CF.POSH_NOW - 864e5 * 9), Length: null, Name: d.split('\\').pop(), FullName: full(d), BaseName: d.split('\\').pop(), Extension: '', PSIsContainer: true }, 'DirectoryInfo', full(d));
    const listOf = (name, a, filters) => { let l = world[name]; if (!l) throw new Unknown(name); l = l.map(o => new Obj({ ...o }, name, o.Name)); (filters || []).forEach(([arg, prop]) => { if (a[arg] !== undefined) { const w = arr(a[arg]), hit = l.filter(o => w.some(x => like(x).test(str(getProp(o, prop))))); if (!hit.length && !w.some(x => /[*?]/.test(str(x)))) soft(`Cannot find an item with ${prop} "${str(a[arg])}".`, a); l = hit; } }); return l; };
    const calc = (x, p) => { if (p instanceof Block) return callv(p, x); if (p instanceof Hash) { const e = getProp(p, 'Expression') ?? getProp(p, 'e'); return e instanceof Block ? callv(e, x) : getProp(x, e); } return getProp(x, p); };
    const pname = (p) => p instanceof Hash ? str(getProp(p, 'Name') ?? getProp(p, 'n') ?? getProp(p, 'Label') ?? getProp(p, 'l')) : p instanceof Block ? 'Expression' : str(p);
    const input = (a, d, piped, n) => piped ? d : arr(a[n || 'inputobject']);
    const S = 'sw', V = 'v'; // switch / value
    const ERR = { erroraction: V, ea: V, warningaction: V, verbose: S };
    const C = {
      'where-object': [{ filterscript: V, property: V, value: V, eq: V, ne: V, gt: V, lt: V, ge: V, le: V, like: V, notlike: V, match: V, notmatch: V, contains: V, in: V, notin: V, not: S }, ['filterscript', 'value'], (a, d) => {
        if (a.filterscript instanceof Block) return d.filter(x => truth(callv(a.filterscript, x))); const p = a.property || a.filterscript, op = ['eq', 'ne', 'gt', 'lt', 'ge', 'le', 'like', 'notlike', 'match', 'notmatch', 'contains', 'in', 'notin'].find(o => a[o] !== undefined); if (p === undefined) throw new PsError('Where-Object needs a test in { }');
        return d.filter(x => op ? truth(bin({ op, a: { t: 'lit', v: getProp(x, p) }, b: { t: 'lit', v: a[op] } })) : truth(getProp(x, p))); }],
      'foreach-object': [{ process: V, membername: V, begin: V, end: V, parallel: V }, ['process'], (a, d) => { if (a.parallel) throw new Unknown('-Parallel'); const out = []; if (a.begin) out.push(...exec(a.begin.body)); if (Array.isArray(a.process)) throw new Unknown('several blocks'); if (a.process instanceof Block) d.forEach(x => { try { out.push(...call(a.process, x)); } catch (e) { if (e instanceof Stop && e.kind === 'return') out.push(...e.v); else throw e; } }); else { const n = a.membername || a.process; if (!n) throw new PsError('ForEach-Object needs a block in { }'); d.forEach(x => { const v = typeof x === 'string' && key({ ToUpper: 1, ToLower: 1, Trim: 1 }, n) ? method(x, n, []) : getProp(x, n); out.push(...flat(v)); }); } if (a.end) out.push(...exec(a.end.body)); return out; }],
      'select-object': [{ property: V, first: V, last: V, skip: V, unique: S, expandproperty: V, excludeproperty: V, index: V }, ['property'], (a, d) => {
        if (a.skip) d = d.slice(num(a.skip)); if (a.index !== undefined) d = arr(a.index).map(i => d[i]).filter(x => x !== undefined); if (a.last !== undefined && a.first !== undefined) d = [...d.slice(0, num(a.first)), ...d.slice(-num(a.last))]; else if (a.first !== undefined) d = d.slice(0, num(a.first)); else if (a.last !== undefined) d = num(a.last) ? d.slice(-num(a.last)) : [];
        let r = d; if (a.expandproperty) r = d.flatMap(x => flat(getProp(x, a.expandproperty))); else if (a.property) r = d.map(x => { const o = {}; arr(a.property).forEach(p => { if (typeof p === 'string' && /\*/.test(p) && isO(x)) Object.keys(x.p).filter(k => like(p).test(k)).forEach(k => { o[k] = getProp(x, k); }); else { const f = isO(x) && typeof p === 'string' ? key(x.p, p) : undefined; o[f || pname(p)] = calc(x, p); } }); return new Obj(o); });
        if (a.excludeproperty) r = r.map(x => new Obj(Object.fromEntries(Object.entries(x.p).filter(([k]) => !arr(a.excludeproperty).some(e => like(e).test(k))))));
        if (a.unique) { const seen = new Set(); r = r.filter(x => { const k = isO(x) ? JSON.stringify(Object.values(x.p).map(str)) : str(x); if (seen.has(k)) return false; seen.add(k); return true; }); } return r; }],
      'sort-object': [{ property: V, descending: S, unique: S, top: V, casesensitive: S }, ['property'], (a, d) => {
        const ps = a.property === undefined ? [null] : arr(a.property), dir = ps.map(p => { if (p instanceof Hash) { const x = getProp(p, 'Descending'), y = getProp(p, 'Ascending'); if (x !== null) return truth(x) ? -1 : 1; if (y !== null) return truth(y) ? 1 : -1; } return a.descending ? -1 : 1; });
        const kv = d.map((x, i) => ({ x, i, k: ps.map(p => p === null ? x : calc(x, p)) })), c = (m, n) => { for (let j = 0; j < ps.length; j++) { let r; try { r = cmp(m.k[j], n.k[j]); } catch (e) { r = cmp(str(m.k[j]), str(n.k[j])); } if (r) return r * dir[j]; } return 0; };
        kv.sort((m, n) => c(m, n) || m.i - n.i); let r = kv; if (a.unique) r = kv.filter((m, i) => !i || c(kv[i - 1], m)); if (a.top) r = r.slice(0, num(a.top)); return r.map(m => m.x); }],
      'group-object': [{ property: V, noelement: S, ashashtable: S, asstring: S }, ['property'], (a, d) => { const g = new Map(), ps = arr(a.property); d.forEach(x => { const v = ps.length ? ps.map(p => calc(x, p)) : [x], k = v.map(str).join(', '), l = k.toLowerCase(); if (!g.has(l)) g.set(l, { k, v, x: [] }); g.get(l).x.push(x); }); const l = [...g.values()]; if (a.ashashtable) return [new Hash(Object.fromEntries(l.map(e => [e.k, e.x])))]; l.sort((m, n) => cmp(m.k, n.k)); return l.map(e => new Obj(a.noelement ? { Count: e.x.length, Name: e.k, Values: e.v } : { Count: e.x.length, Name: e.k, Group: e.x, Values: e.v }, 'GroupInfo')); }],
      'measure-object': [{ property: V, sum: S, average: S, maximum: S, minimum: S, line: S, word: S, character: S, allstats: S }, ['property'], (a, d) => { if (a.line || a.word || a.character) return [new Obj({ Lines: a.line ? d.length : null, Words: a.word ? d.join(' ').split(/\s+/).filter(Boolean).length : null, Characters: a.character ? d.map(str).join('').length : null, Property: null }, 'Measure')]; const v = a.property ? d.map(x => getProp(x, a.property)).filter(x => x !== null) : d, n = () => v.map(num), all = a.allstats; return [new Obj({ Count: v.length, Average: (a.average || all) && v.length ? n().reduce((x, y) => x + y, 0) / v.length : null, Sum: a.sum || all ? n().reduce((x, y) => x + y, 0) : null, Maximum: a.maximum || all ? Math.max(...n()) : null, Minimum: a.minimum || all ? Math.min(...n()) : null, Property: a.property || null }, 'Measure')]; }],
      'select-string': [{ pattern: V, path: V, literalpath: V, simplematch: S, casesensitive: S, allmatches: S, notmatch: S, quiet: S, list: S, raw: S, context: V, inputobject: V }, ['pattern', 'path'], (a, d, piped) => {
        if (a.context !== undefined) throw new Unknown('-Context'); if (a.pattern === undefined) throw new PsError('Select-String needs a -Pattern'); const pats = arr(a.pattern).map(p => [str(p), a.simplematch ? new RegExp(CF.model.reEsc(str(p)), a.casesensitive ? '' : 'i') : rx(p, a.casesensitive ? '' : 'i')]), out = [], P = a.path ?? a.literalpath;
        const scan = (ls, f) => { let n = 0; for (const l of ls) { n++; const s = str(l), h = pats.find(p => p[1].test(s)); if (!!h === !a.notmatch) { const ms = h ? a.allmatches ? [...s.matchAll(new RegExp(h[1].source, h[1].flags + 'g'))] : [h[1].exec(s)] : []; out.push(new Obj({ LineNumber: n, Line: s, Filename: f ? f.split('\\').pop() : 'InputStream', Path: f ? full(f) : 'InputStream', Pattern: h ? h[0] : pats[0][0], Matches: ms.map(mobj) }, 'MatchInfo', f ? `${f}:${n}:${s}` : s)); if (a.list) break; } } };
        if (P !== undefined) arr(P).forEach(p => (read(p, a) || []).forEach(f => scan(linesOf(f), f))); else if (piped && d.some(x => x instanceof Obj && x.type === 'FileInfo')) d.filter(x => x.type === 'FileInfo').forEach(x => scan(linesOf(path(x.p.FullName)), path(x.p.FullName))); else if (piped || a.inputobject !== undefined) scan(piped ? d : arr(a.inputobject), null); else throw new PsError('Select-String needs a file. Add -Path');
        return a.quiet ? [out.length > 0] : a.raw ? out.map(o => o.p.Line) : out; }],
      'get-content': [{ path: V, literalpath: V, tail: V, last: V, totalcount: V, head: V, first: V, raw: S, encoding: V }, ['path'], (a, d, piped) => { const P = a.path ?? a.literalpath ?? (piped ? d : undefined); if (P === undefined) throw new PsError('Get-Content needs a file name'); return arr(P).flatMap(p => (read(p instanceof Obj ? p.p.FullName : p, a) || []).flatMap(f => { if (a.raw) return [files[f]]; const l = linesOf(f), n = a.totalcount ?? a.head ?? a.first, t = a.tail ?? a.last; return n !== undefined ? l.slice(0, num(n)) : t !== undefined ? num(t) ? l.slice(-num(t)) : [] : l; })); }],
      'set-content': [{ path: V, value: V, encoding: V, force: S, nonewline: S }, ['path', 'value'], (a, d, p) => { files[path(a.path)] = (p ? d : arr(a.value)).map(str).join('\n') + '\n'; return []; }],
      'add-content': [{ path: V, value: V, encoding: V }, ['path', 'value'], (a, d, p) => { files[path(a.path)] = (files[path(a.path)] || '') + (p ? d : arr(a.value)).map(str).join('\n') + '\n'; return []; }],
      'out-file': [{ filepath: V, append: S, encoding: V, width: V, force: S }, ['filepath'], (a, d) => { const f = path(a.filepath); files[f] = (a.append ? files[f] || '' : '') + show(d) + '\n'; return []; }],
      'export-csv': [{ path: V, notypeinformation: S, nti: S, append: S, force: S, encoding: V, delimiter: V }, ['path'], (a, d) => { files[path(a.path)] = csv(d, a.delimiter).join('\n') + '\n'; return []; }],
      'convertto-csv': [{ notypeinformation: S, delimiter: V }, [], (a, d) => csv(d, a.delimiter)],
      'import-csv': [{ path: V, delimiter: V, header: V, encoding: V }, ['path', 'delimiter'], (a, d, p) => arr(a.path ?? (p ? d : [])).flatMap(x => (read(x, a) || []).flatMap(f => uncsv(files[f], a.delimiter, a.header)))],
      'convertfrom-csv': [{ delimiter: V, header: V, inputobject: V }, ['inputobject'], (a, d, p) => uncsv(input(a, d, p).map(str).join('\n'), a.delimiter, a.header)],
      'convertfrom-json': [{ inputobject: V, ashashtable: S, depth: V }, ['inputobject'], (a, d, p) => { const t = input(a, d, p).map(str), J = (v) => Array.isArray(v) ? v.map(J) : v && typeof v === 'object' ? new Obj(Object.fromEntries(Object.entries(v).map(([k, x]) => [k, J(x)]))) : v; try { return t.length > 1 ? t.map(x => J(JSON.parse(x))) : flat(J(JSON.parse(t[0]))); } catch (e) { try { return flat(J(JSON.parse(t.join('\n')))); } catch (x) { throw new PsError('Conversion from JSON failed. Is each line its own JSON object? Then convert them one at a time with ForEach-Object'); } } }],
      'convertto-json': [{ depth: V, compress: S, inputobject: V }, ['inputobject'], (a, d, p) => { const J = (v) => Array.isArray(v) ? v.map(J) : isO(v) ? Object.fromEntries(Object.keys(v.p).map(k => [k, J(getProp(v, k))])) : v instanceof Dt ? D(v).toISOString() : v === undefined ? null : v; return [JSON.stringify(J(unarr(input(a, d, p))), null, a.compress ? 0 : 2)]; }],
      'get-childitem': [{ path: V, literalpath: V, filter: V, include: V, exclude: V, recurse: S, file: S, directory: S, force: S, hidden: S, name: S, depth: V }, ['path', 'filter'], (a) => {
        if (a.path !== undefined && /^(hk|cert|env)/i.test(str(a.path))) throw new Unknown('Get-ChildItem on ' + str(a.path)); let base = path(a.path ?? a.literalpath ?? ''), pat = null; if (/\*/.test(base)) { const s = base.split('\\'); pat = s.pop(); base = s.join('\\'); }
        const dirs = [...new Set(names().flatMap(f => { const s = f.split('\\'); return s.slice(0, -1).map((_, i) => s.slice(0, i + 1).join('\\')); }))]; if (base && names().some(f => f.toLowerCase() === base.toLowerCase())) return [fileObj(names().find(f => f.toLowerCase() === base.toLowerCase()))]; if (base && !dirs.some(x => x.toLowerCase() === base.toLowerCase())) { soft(`Cannot find path '${full(base)}' because it does not exist.`, a); return []; }
        const inB = (f) => { const low = base.toLowerCase(), l = f.toLowerCase(); if (base && !l.startsWith(low + '\\')) return false; const rest = base ? f.slice(base.length + 1) : f; return a.recurse || a.depth !== undefined || !rest.includes('\\'); };
        let r = [...(a.file ? [] : dirs.filter(inB).map(dirObj)), ...(a.directory ? [] : names().filter(inB).map(fileObj))]; const nm = (o) => o.p.Name; if (pat) r = r.filter(o => like(pat).test(nm(o))); if (a.filter) r = r.filter(o => like(a.filter).test(nm(o))); if (a.include) r = r.filter(o => arr(a.include).some(x => like(x).test(nm(o)))); if (a.exclude) r = r.filter(o => !arr(a.exclude).some(x => like(x).test(nm(o)))); if (!a.force && !a.hidden) r = r.filter(o => !nm(o).startsWith('.')); return a.name ? r.map(nm) : r; }],
      'get-item': [{ path: V, literalpath: V, force: S }, ['path'], (a) => (read(a.path ?? a.literalpath, a) || []).map(fileObj)],
      'get-filehash': [{ path: V, literalpath: V, algorithm: V }, ['path', 'algorithm'], (a, d, p) => { const al = str(a.algorithm || 'SHA256').toUpperCase(); if (!CF.hashSync[al]) throw new Unknown(`-Algorithm ${al}`); return arr(a.path ?? a.literalpath ?? (p ? d.filter(x => !(x instanceof Obj && x.p.PSIsContainer)) : [])).flatMap(x => (read(x instanceof Obj ? x.p.FullName : x, a) || []).map(f => new Obj({ Algorithm: al, Hash: CF.hashSync[al](new TextEncoder().encode(files[f])).toUpperCase(), Path: full(f) }, 'FileHash'))); }],
      'test-path': [{ path: V, literalpath: V, pathtype: V }, ['path'], (a) => { const p = path(a.path ?? a.literalpath); return [p === '' || match(p).length > 0 || names().some(f => f.toLowerCase().startsWith(p.toLowerCase() + '\\'))]; }],
      'remove-item': [{ path: V, force: S, recurse: S, confirm: S }, ['path'], (a, d, p) => { arr(a.path ?? (p ? d.map(x => x.p.FullName) : [])).forEach(x => (read(x, a) || []).forEach(f => delete files[f])); return []; }],
      'get-location': [{}, [], () => [new Obj({ Path: full('') }, 'PathInfo', full(''))]],
      'get-date': [{ date: V, format: V, hour: V, minute: V, second: V }, ['date'], (a) => { let t = a.date !== undefined ? date(a.date) : new Dt(CF.POSH_NOW); const x = D(t); if (a.hour !== undefined) x.setUTCHours(num(a.hour)); if (a.minute !== undefined) x.setUTCMinutes(num(a.minute)); if (a.second !== undefined) x.setUTCSeconds(num(a.second)); t = new Dt(+x); return [a.format ? fmtDate(t, str(a.format)) : t]; }],
      'new-timespan': [{ start: V, end: V, days: V, hours: V, minutes: V, seconds: V }, ['start', 'end'], (a) => [new Span(a.start !== undefined || a.end !== undefined ? (a.end ? date(a.end).ms : CF.POSH_NOW) - (a.start ? date(a.start).ms : CF.POSH_NOW) : num(a.days) * 864e5 + num(a.hours) * 36e5 + num(a.minutes) * 6e4 + num(a.seconds) * 1e3)]],
      'write-host': [{ object: V, foregroundcolor: V, backgroundcolor: V, nonewline: S, separator: V }, ['object'], (a, d, p) => { const l = p ? d : a.rest && a.rest.length ? [a.object, ...a.rest] : [a.object]; (p ? l : [l.map(x => str(x)).join(' ')]).forEach(x => screen.push(str(x))); return []; }],
      'write-output': [{ inputobject: V, noenumerate: S }, ['inputobject'], (a, d, p) => p ? d : [...arr(a.inputobject), ...(a.rest || [])]],
      'write-warning': [{ message: V }, ['message'], (a) => { screen.push('WARNING: ' + str(a.message)); return []; }], 'write-error': [{ message: V }, ['message'], (a) => { soft(str(a.message), a); return []; }],
      'out-null': [{}, [], () => []], 'out-string': [{ stream: S, width: V }, [], (a, d) => a.stream ? show(d).split('\n') : [show(d) + '\n']], 'out-host': [{}, [], (a, d) => d], 'get-unique': [{ asstring: S }, [], (a, d) => d.filter((x, i) => !i || str(x) !== str(d[i - 1]))],
      'get-random': [{ maximum: V, minimum: V }, ['maximum'], () => { throw new Unknown('Get-Random'); }],
      'join-path': [{ path: V, childpath: V }, ['path', 'childpath'], (a) => [str(a.path).replace(/\\$/, '') + '\\' + str(a.childpath)]], 'split-path': [{ path: V, leaf: S, parent: S, leafbase: S }, ['path'], (a, d, p) => (p ? d : arr(a.path)).map(x => { const s = str(x).split('\\'); return a.leaf ? s.pop() : s.slice(0, -1).join('\\'); })],
      'compare-object': [{ referenceobject: V, differenceobject: V, property: V, includeequal: S, excludedifferent: S, passthru: S }, ['referenceobject', 'differenceobject'], (a, d, p) => { const A = arr(a.referenceobject), B = arr(a.differenceobject ?? (p ? d : null)), K = (x) => (a.property ? arr(a.property).map(q => str(getProp(x, q))).join('|') : str(x)).toLowerCase(), left = A.map(K), out = [], eq = []; B.forEach(x => { const i = left.indexOf(K(x)); if (i >= 0) { left[i] = null; eq.push([x, '==']); } else out.push([x, '=>']); }); left.forEach((k, i) => { if (k !== null) out.push([A[i], '<=']); }); return [...(a.includeequal ? eq : []), ...(a.excludedifferent ? [] : out)].map(([x, s]) => a.passthru ? x : new Obj(a.property ? { ...Object.fromEntries(arr(a.property).map(q => [q, getProp(x, q)])), SideIndicator: s } : { InputObject: x, SideIndicator: s })); }],
      'get-process': [{ name: V, id: V, includeusername: S }, ['name'], (a) => listOf('process', a, [['name', 'Name'], ['id', 'Id']])],
      'get-service': [{ name: V, displayname: V }, ['name'], (a) => listOf('service', a, [['name', 'Name'], ['displayname', 'DisplayName']])],
      'get-nettcpconnection': [{ state: V, localport: V, remoteport: V, remoteaddress: V, localaddress: V, owningprocess: V }, ['localaddress'], (a) => listOf('tcp', a, [['state', 'State'], ['localport', 'LocalPort'], ['remoteport', 'RemotePort'], ['remoteaddress', 'RemoteAddress'], ['localaddress', 'LocalAddress'], ['owningprocess', 'OwningProcess']])],
      'get-scheduledtask': [{ taskname: V, taskpath: V }, ['taskname', 'taskpath'], (a) => listOf('task', a, [['taskname', 'TaskName'], ['taskpath', 'TaskPath']])],
      'get-localuser': [{ name: V }, ['name'], (a) => listOf('user', a, [['name', 'Name']])],
      'get-localgroupmember': [{ group: V, name: V, sid: V, member: V }, ['group'], (a) => { const g = str(a.group ?? a.name ?? a.sid); if (!/^(administrators|S-1-5-32-544)$/i.test(g)) { soft(`Group ${g} was not found.`, a); return []; } return listOf('admin', a); }],
      'get-winevent': [{ filterhashtable: V, logname: V, maxevents: V, providername: V, filterxpath: V, filterxml: V, oldest: S, computername: V, path: V, listlog: V }, ['logname'], (a) => {
        ['filterxpath', 'filterxml', 'path', 'listlog', 'computername'].forEach(k => { if (a[k] !== undefined) throw new Unknown('Get-WinEvent -' + k); }); const h = a.filterhashtable instanceof Hash ? a.filterhashtable : new Hash({}); Object.keys(h.p).forEach(k => { if (!/^(logname|id|starttime|endtime|providername|level|data)$/i.test(k)) throw new PsError(`"${k}" is not a valid filter key. Use LogName, Id, StartTime, EndTime, ProviderName or Level`); });
        const log = getProp(h, 'LogName') ?? a.logname; if (log === null || log === undefined) throw new PsError('Get-WinEvent needs a log name, such as Security'); let l = world.event.filter(e => arr(log).some(x => like(x).test(e.LogName))); const g = (n) => getProp(h, n);
        if (g('Id') !== null) l = l.filter(e => arr(g('Id')).some(x => num(x) === e.Id)); if (g('StartTime') !== null) l = l.filter(e => e.TimeCreated >= date(g('StartTime')).ms); if (g('EndTime') !== null) l = l.filter(e => e.TimeCreated <= date(g('EndTime')).ms); if (g('ProviderName') !== null) l = l.filter(e => like(g('ProviderName')).test(e.ProviderName)); if (g('Level') !== null) l = l.filter(e => arr(g('Level')).map(num).includes(e.Level)); if (g('Data') !== null) l = l.filter(e => e.data.some(v => same(v, g('Data'))));
        l = [...l].sort((x, y) => (y.TimeCreated - x.TimeCreated) * (a.oldest ? -1 : 1)); if (a.maxevents !== undefined) l = l.slice(0, num(a.maxevents)); if (!l.length) soft('No events were found that match the specified selection criteria.', a);
        return l.map(e => new Obj({ TimeCreated: new Dt(e.TimeCreated), Id: e.Id, LevelDisplayName: 'Information', Message: e.Message, ProviderName: e.ProviderName, LogName: e.LogName, RecordId: e.RecordId, MachineName: 'WS-01', Level: e.Level, Properties: e.data.map(v => new Obj({ Value: v }, 'EventProperty')) }, 'EventLogRecord')); }],
      'get-ciminstance': [{ classname: V, filter: V, property: V, query: V, namespace: V }, ['classname'], (a) => { if (a.filter || a.query) throw new Unknown('Get-CimInstance -Filter'); const c = str(a.classname).toLowerCase(), m = { win32_process: 'cimProcess', win32_service: 'cimService', win32_startupcommand: 'startup' }[c]; if (!m) throw new Unknown('the class ' + str(a.classname)); return listOf(m, a); }],
      'get-itemproperty': [{ path: V, name: V }, ['path', 'name'], (a) => { if (!/currentversion\\run$/i.test(str(a.path)) || !/^(hklm|hkcu|registry)/i.test(str(a.path))) throw new Unknown('Get-ItemProperty on ' + str(a.path)); return [new Obj({ ...world.run[/hkcu|current_user/i.test(str(a.path)) ? 'HKCU' : 'HKLM'] })]; }],
      'get-member': [{}, [], () => { throw new Unknown('Get-Member'); }]
    };
    ['format-table', 'format-list', 'format-wide'].forEach(n => { C[n] = [{ property: V, autosize: S, wrap: S, hidetableheaders: S, groupby: V }, ['property'], (a, d) => a.property && !arr(a.property).includes('*') ? C['select-object'][2]({ property: a.property }, d) : d]; });
    const ALIAS = { '?': 'where-object', where: 'where-object', '%': 'foreach-object', foreach: 'foreach-object', select: 'select-object', sort: 'sort-object', group: 'group-object', measure: 'measure-object', sls: 'select-string', gc: 'get-content', cat: 'get-content', type: 'get-content', gci: 'get-childitem', ls: 'get-childitem', dir: 'get-childitem', gi: 'get-item', echo: 'write-output', write: 'write-output', ft: 'format-table', fl: 'format-list', fw: 'format-wide', ps: 'get-process', gps: 'get-process', gsv: 'get-service', pwd: 'get-location', gl: 'get-location', compare: 'compare-object', diff: 'compare-object', gcim: 'get-ciminstance', gwmi: 'get-ciminstance', 'get-wmiobject': 'get-ciminstance', ipcsv: 'import-csv', epcsv: 'export-csv', gp: 'get-itemproperty', del: 'remove-item', rm: 'remove-item', ri: 'remove-item', gu: 'get-unique', sc: 'set-content', ac: 'add-content', oh: 'out-host', gm: 'get-member' };
    const PALIAS = { nti: 'notypeinformation', class: 'classname', pn: 'providername', computer: 'computername', expand: 'expandproperty', n: 'name', processname: 'name', pid: 'id', fg: 'foregroundcolor' };
    function cmd(s, data, piped) {
      tick(); const n = ALIAS[s.n] || s.n;
      if (funcs[n]) { const f = funcs[n], v = {}, rest = []; s.a.forEach(x => { if (x.p) { const p = f.params.find(q => q.n.startsWith(x.p)); if (!p) throw new PsError(`${s.raw} has no parameter named "${x.p}"`); v[p.n] = x.sw ? true : ev(x.v); } else rest.push(ev(x.v)); }); f.params.forEach(p => { if (!(p.n in v)) v[p.n] = rest.length ? rest.shift() : p.d ? ev(p.d) : null; }); v.args = rest; if (piped) v.input = data; return withVars(v, () => { try { return exec(f.body); } catch (e) { if (e instanceof Stop && e.kind === 'return') return e.v; throw e; } }); }
      const c = Object.prototype.hasOwnProperty.call(C, n) && C[n];
      if (!c) { if (/^(whoami|hostname)(\.exe)?$/.test(n)) return [n[0] === 'w' ? 'ws-01\\analyst' : 'WS-01']; if (CF.POSH_KNOWN && CF.POSH_KNOWN(n) || /^[a-z]+-[a-z]+$/.test(n)) { const near = Object.keys(C).find(k => k.replace('-', '') === n.replace('-', '') || dist(k, n) <= 2); if (near) throw new PsError(`The term '${s.raw}' is not recognized. Did you mean ${near.replace(/(^|-)(\w)/g, (m, a, b) => a + b.toUpperCase())}?`); throw new Unknown(s.raw); } throw new PsError(`The term '${s.raw}' is not recognized as the name of a command.`); }
      const known = { ...c[0], ...ERR }, a = {}, rest = [];
      s.a.forEach(x => {
        if (!x.p) { rest.push(ev(x.v)); return; } const q = PALIAS[x.p] || x.p, exact = Object.prototype.hasOwnProperty.call(known, q) ? [q] : Object.keys(known).filter(k => k.startsWith(q)); if (!exact.length) throw new PsError(`${s.raw} has no parameter named "${x.p}".`); if (exact.length > 1 && !exact.every(k => k in ERR)) throw new PsError(`The parameter "-${x.p}" is not clear. It could be ${exact.map(k => '-' + k).join(' or ')}`); const k = exact[0];
        if (known[k] === S) { a[k] = x.sw ? true : null; if (!x.sw) { const v = ev(x.v); if (typeof v === 'boolean') a[k] = v; else { a[k] = true; rest.push(v); } } } else { if (x.sw) throw new PsError(`Missing a value after -${x.p}`); a[k] = ev(x.v); }
      });
      const pos = c[1].filter(p => !(p in a)); while (rest.length && pos.length) a[pos.shift()] = rest.shift(); a.rest = rest; if (rest.length && !/^write-/.test(n)) throw new PsError(`${s.raw}: did not expect "${str(rest[0])}". Does it need quotes?`);
      return c[2](a, data || [], piped);
    }

    /* ---------- showing results as text ---------- */
    const cell = (v) => v instanceof Dt ? fmtDate(v, 'M/d/yyyy h:mm:ss tt') : Array.isArray(v) ? `{${v.slice(0, 4).map(str).join(', ')}${v.length > 4 ? '...' : ''}}` : str(v);
    const HIDE = { process: ['Id', 'Name', 'CPU', 'Path'], service: ['Status', 'Name', 'DisplayName'], EventLogRecord: ['TimeCreated', 'Id', 'LevelDisplayName', 'Message'], FileInfo: ['Mode', 'LastWriteTime', 'Length', 'Name'], DirectoryInfo: ['Mode', 'LastWriteTime', 'Length', 'Name'], tcp: ['LocalAddress', 'LocalPort', 'RemoteAddress', 'RemotePort', 'State', 'OwningProcess'], GroupInfo: ['Count', 'Name', 'Group'], cimProcess: ['ProcessId', 'Name', 'CommandLine'] };
    function show(items) {
      const out = []; let i = 0;
      while (i < items.length) {
        const x = items[i]; if (!isO(x) || x.type === 'MatchInfo' || x.type === 'Match' || x.type === 'Group' || x.type === 'IPAddress') { out.push(str(x)); i++; continue; }
        const T = x.type, cols = HIDE[T] || (x instanceof Hash ? ['Name', 'Value'] : Object.keys(x.p)), grp = []; while (i < items.length && isO(items[i]) && items[i].type === T) grp.push(items[i++]);
        const rows = x instanceof Hash ? grp.flatMap(h => Object.entries(h.p).map(([k, v]) => [k, cell(v)])) : grp.map(o => cols.map(c => cell(getProp(o, c)).split('\n')[0]));
        if (cols.length > 6 && !HIDE[T]) { grp.forEach(o => { cols.forEach(c => out.push(`${c.padEnd(Math.max(...cols.map(z => z.length)))} : ${cell(getProp(o, c))}`)); out.push(''); }); continue; }
        const w = cols.map((c, j) => Math.min(70, Math.max(c.length, ...rows.map(r => r[j].length)))); const line = (r) => r.map((v, j) => j === cols.length - 1 ? v : v.length > w[j] ? v.slice(0, w[j] - 3) + '...' : v.padEnd(w[j])).join(' ').trimEnd(); out.push(line(cols), line(cols.map(c => '-'.repeat(c.length))), ...rows.map(line));
      }
      return out.join('\n');
    }
    function csv(d, del) { if (!d.length) return []; const q = (v) => `"${str(v).replace(/"/g, '""')}"`, k = isO(d[0]) ? Object.keys(d[0].p) : ['Length']; return [k.map(q).join(del || ','), ...d.map(o => k.map(c => q(getProp(o, c))).join(del || ','))]; }
    function uncsv(t, del, head) { const rows = []; let r = [], c = '', q = false; del = del || ','; for (const ch of t.replace(/\r/g, '').replace(/\n$/, '') + '\n') { if (q) { if (ch === '"') q = false; else c += ch; } else if (ch === '"') { q = true; if (c && c.slice(-1) !== '"' && r.wasQ) c += '"'; r.wasQ = true; } else if (ch === del) { r.push(c); c = ''; r.wasQ = false; } else if (ch === '\n') { r.push(c); if (r.join('')) rows.push([...r]); r = []; c = ''; } else c += ch; } const h = head ? arr(head).map(str) : rows.shift() || []; return rows.map(x => new Obj(Object.fromEntries(h.map((k, i) => [k, x[i] ?? null])))); }

    let out = [], err = '', unknown = null;
    try { const body = parse(src); for (const s of body) { const r = st(s); if (r && r.length) { out.push(...r); screen.push(show(r)); } } }
    catch (e) { if (e instanceof Unknown) unknown = e.message; else if (e instanceof Stop) { if (e.v && e.v.length) { out.push(...e.v); screen.push(show(e.v)); } } else if (e instanceof PsError) err = e.message; else if (e instanceof RangeError) err = 'Stopped: the script calls itself too many times'; else throw e; }
    return { out: screen.join('\n'), items: out, err: err || errs.join('\n'), fatal: !!err, unknown, files };
  }
  const dist = (a, b) => { const d = Array.from({ length: a.length + 1 }, (_, i) => [i]); for (let j = 1; j <= b.length; j++) d[0][j] = j; for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] !== b[j - 1])); return d[a.length][b.length]; };
  CF.POSH_NOW = Date.UTC(2026, 11, 20, 12, 0, 0);
  CF.posh = { run, getProp, str, Obj, Hash };
})(globalThis);
