/* SPL, KQL and EQL <-> model */
(function (root) {
  const CF = root.CF;
  const { and, or, not, cmp, kw, wildCmp, wildStr, wildToRegex, newRule, note, RuleError, isNum, walk, mapTree } = CF.model;
  const { CATS, NUMERIC, toLang, fromLang, guess } = CF.fields;

  /* ---------- shared reading helpers ---------- */
  function splitPipes(text) {
    const out = []; let cur = '', depth = 0, q = null, start = 0;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (q) { cur += c; if (c === '\\' && !q.raw) cur += text[++i] || ''; else if (c === q.c) q = null; continue; }
      if (c === '"' || c === "'") { q = { c, raw: text[i - 1] === '@' }; cur += c; continue; }
      if ('([{'.includes(c)) depth++; if (')]}'.includes(c)) depth--;
      if (c === '|' && depth <= 0) { out.push({ s: cur, at: start }); cur = ''; start = i + 1; } else cur += c;
    }
    if (q) throw new RuleError('A quote was opened but never closed.');
    if (depth > 0) throw new RuleError('A bracket was opened but never closed.');
    if (depth < 0) throw new RuleError('There is a closing bracket with no opening bracket.');
    out.push({ s: cur, at: start });
    return out.map(x => x.s.trim());
  }
  class Cur {
    constructor(toks) { this.t = toks; this.i = 0; }
    get p() { return this.t[this.i] || { k: 'end', v: '' }; }
    at(n) { return this.t[this.i + n] || { k: 'end', v: '' }; }
    next() { return this.t[this.i++] || { k: 'end', v: '' }; }
    is(v) { return this.p.k !== 'str' && String(this.p.v).toLowerCase() === v; }
    eat(v) { if (this.is(v)) { this.i++; return true; } return false; }
    need(v) { if (!this.eat(v)) throw new RuleError(this.p.k === 'end' ? `The query ends where "${v}" was expected.` : `Expected "${v}" but found "${this.p.v}".`); }
    done() { return this.i >= this.t.length; }
  }
  const LEX = {
    spl: [['str', /^"((?:[^"\\]|\\[\s\S])*)"/], ['op', /^(?:!=|>=|<=|==|=|>|<|\(|\)|,)/], ['w', /^[^\s"()=<>!,]+/]],
    eval: [['str', /^"((?:[^"\\]|\\[\s\S])*)"/], ['w', /^'([^']+)'/], ['op', /^(?:!=|>=|<=|==|=|>|<|\(|\)|,|\+|\*|\/|-(?!\d))/], ['w', /^[^\s"()=<>!,+*\/]+/]],
    kql: [['raw', /^@"((?:[^"]|"")*)"/], ['raw', /^@'((?:[^']|'')*)'/], ['str', /^"((?:[^"\\]|\\[\s\S])*)"/], ['str', /^'((?:[^'\\]|\\[\s\S])*)'/], ['op', /^(?:!=|=~|!~|>=|<=|==|=|>|<|\(|\)|\[|\]|,|\+|\*|\/|-(?!\d))/], ['w', /^!?[\w.$-]+~?/]],
    eql: [['raw', /^"""([\s\S]*?)"""/], ['str', /^"((?:[^"\\]|\\[\s\S])*)"/], ['op', /^(?:!=|>=|<=|==|=|:|>|<|\(|\)|\[|\]|,|\?)/], ['w', /^`([^`]+)`/], ['w', /^[\w.@*-]+~?/]]
  };
  const unesc = (s) => s.replace(/\\([\s\S])/g, (m, c) => ({ n: '\n', t: '\t', r: '\r' }[c] || c));
  const unescSpl = (s) => s.replace(/\\(["\\])/g, '$1'); // Splunk leaves other backslashes alone
  function lex(kind, s) {
    const out = [];
    while ((s = s.replace(/^\s+/, ''))) {
      let hit;
      for (const [k, re] of LEX[kind]) {
        const m = re.exec(s);
        if (m) {
          let v = m[1] !== undefined ? m[1] : m[0];
          if (k === 'str') v = kind === 'spl' || kind === 'eval' ? unescSpl(v) : unesc(v);
          if (k === 'raw' && kind === 'kql') v = m[0][1] === '"' ? v.replace(/""/g, '"') : v.replace(/''/g, "'");
          out.push({ k: k === 'raw' ? 'str' : k, v, raw: m[0] }); s = s.slice(m[0].length); hit = true; break;
        }
      }
      if (!hit) throw new RuleError(`Unexpected character "${s[0]}".`, 'Near: ' + s.slice(0, 40));
    }
    return out;
  }
  /* and/or/not with a language-specific leaf */
  function boolExpr(c, leaf) {
    const orE = () => { const k = [andE()]; while (c.eat('or')) k.push(andE()); return or(k); };
    const andE = () => { const k = [notE()]; while (c.eat('and')) k.push(notE()); return and(k); };
    const notE = () => {
      if (c.eat('not')) return not(notE());
      if (c.is('(')) { c.next(); const n = orE(); c.need(')'); return n; }
      return leaf(c);
    };
    const n = orE();
    if (!c.done()) throw new RuleError(`Did not understand "${c.p.v}".`, 'Check for a missing and / or, or a missing bracket.');
    return n;
  }
  const FLIP = { '>': 'gt', '>=': 'gte', '<': 'lt', '<=': 'lte' };
  const numify = (v) => isNum(v) ? Number(v) : v;
  function list(c, end) {
    const v = [];
    while (!c.is(end)) {
      if (c.done()) throw new RuleError('A list was opened but never closed.');
      const t = c.next(); if (t.v !== ',' || t.k === 'str') v.push(t.v);
    }
    c.need(end);
    return v;
  }
  /* rename fields to model names once the kind of log is known */
  function toModel(rule, lang) {
    const names = new Set(); walk(rule.cond, n => n.t === 'cmp' && !n.d && names.add(n.f));
    if (!rule.category) rule.category = guess(lang, [...names]);
    const c = rule.category, sep = rule.product === 'linux' ? '/' : '\\';
    if (!c) note(rule, 'warn', 'The kind of log could not be recognised from this query, so field names are passed through as they are.');
    const conv = (f) => {
      if ((rule.derive || []).some(d => d.name === f)) return { f, ok: true };
      const r = fromLang(lang, c, f);
      if (!r.ok && c && f !== '_raw') note(rule, 'warn', `"${f}" is not in this app's field map, so it is kept as is. Check its name in the target tool.`);
      return r;
    };
    rule.cond = mapTree(rule.cond, n => {
      if (n.t !== 'cmp' || n.d) return n;
      const r = conv(n.f);
      if (r.short) {
        if (n.op === 'eq') { note(rule, 'info', `${n.f} holds only the file name. It became ${r.f} "ends with ${sep}name", because ${r.f} holds the full path.`); return { ...n, f: r.f, op: 'endswith', v: n.v.map(v => sep + v) }; }
        if (n.op === 'startswith') return { ...n, f: r.f, op: 'contains', v: n.v.map(v => sep + v) };
      }
      return { ...n, f: r.f, v: n.v.map(v => NUMERIC.has(r.f) ? numify(v) : typeof v === 'number' ? String(v) : v) };
    });
    if (rule.agg) { rule.agg.by = rule.agg.by.map(f => conv(f).f); if (rule.agg.field) rule.agg.field = conv(rule.agg.field).f; }
    (rule.derive || []).forEach(d => { if (d.ast) d.ast = CF.spl.mapFields(d.ast, f => f === '_time' ? f : conv(f).f); else d.field = conv(d.field).f; });
    rule.fields = rule.fields.filter(f => !/^(_time|Timestamp|TimeGenerated)$/.test(f)).map(f => (rule.derive || []).some(d => d.name === f) ? f : fromLang(lang, c, f).f);
    return rule;
  }
  function dropped(rule, what, why) { note(rule, 'warn', `"${what}" was not converted. ${why || 'It does not change which events are found, or it has no direct equivalent.'}`); }

  /* ---------- SPL ---------- */
  function splLeaf(c) {
    const t = c.next();
    if (t.k === 'end') throw new RuleError('The search ends too early.');
    if (t.k === 'str') return kw(t.v);
    if (t.k === 'op') throw new RuleError(`Unexpected "${t.v}".`);
    if (/^(TERM|CASE)$/.test(t.v) && c.eat('(')) return kw(list(c, ')').join(''));
    if (c.p.k === 'op' && /^(=|==|!=|>|<|>=|<=)$/.test(c.p.v)) {
      const op = c.next().v, v = c.next();
      if (v.k === 'end' || v.k === 'op') throw new RuleError(`"${t.v}${op}" has no value after it.`);
      if (FLIP[op]) return cmp(t.v, FLIP[op], Number(v.v));
      const cidr = /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(v.v);
      const n = cidr ? cmp(t.v, 'cidr', v.v) : wildCmp(t.v, [v.v]);
      return op === '!=' ? not(n) : n;
    }
    if (c.is('in') && c.at(1).v === '(') { c.next(); c.next(); return wildCmp(t.v, list(c, ')')); }
    return kw(t.v.replace(/^\*|\*$/g, ''));
  }
  /* In the search command OR binds tighter than AND, and a space means AND */
  function splSearch(toks) {
    const c = new Cur(toks);
    const andE = () => { const k = [orE()]; while (!c.done() && !c.is(')')) { c.eat('and'); k.push(orE()); } return and(k); };
    const orE = () => { const k = [notE()]; while (c.eat('or')) k.push(notE()); return or(k); };
    const notE = () => {
      if (c.eat('not')) return not(notE());
      if (c.is('(')) { c.next(); const n = andE(); c.need(')'); return n; }
      return splLeaf(c);
    };
    const n = andE();
    if (!c.done()) throw new RuleError('There is a closing bracket with no opening bracket.');
    return n;
  }
  const likeToWild = (v) => v.replace(/\\%/g, '\u0001').replace(/%/g, '*').replace(/_/g, '?').replace(/\u0001/g, '%');
  function evalLeaf(c) {
    const t = c.next(), fn = t.v.toLowerCase();
    if (t.k === 'end') throw new RuleError('The where expression ends too early.');
    if (c.is('(')) {
      c.next();
      if (fn === 'lower' || fn === 'upper') { const f = c.next().v; c.need(')'); return cmpTail(c, f, false); }
      let cs = true;
      if ((c.is('lower') || c.is('upper')) && c.at(1).v === '(') { c.next(); c.next(); const f = c.next(); c.need(')'); c.t.splice(--c.i, 1, f); cs = false; }
      const a = list(c, ')');
      if (fn === 'like') return wildCmp(a[0], [likeToWild(a[1])], cs);
      if (fn === 'match') return cmp(a[0], 're', a[1], true);
      if (fn === 'cidrmatch') return cmp(a[1], 'cidr', a[0]);
      if (fn === 'isnull') return cmp(a[0], 'null', true);
      if (fn === 'isnotnull') return cmp(a[0], 'exists', true);
      if (fn === 'in') return cmp(a[0], 'eq', a.slice(1), true);
      if (fn === 'searchmatch') return splSearch(lex('spl', a[0]));
      throw new RuleError(`The function ${t.v}() is not supported by this app.`, 'Supported in where: like, match, cidrmatch, isnull, isnotnull, in, lower, searchmatch.');
    }
    return cmpTail(c, t.v, true);
  }
  function cmpTail(c, f, cs) {
    const op = c.next();
    if (String(op.v).toLowerCase() === 'in') { c.need('('); return cmp(f, 'eq', list(c, ')'), cs); }
    if (String(op.v).toLowerCase() === 'like') return wildCmp(f, [likeToWild(c.next().v)], cs);
    if (!/^(=|==|!=|>|<|>=|<=)$/.test(op.v)) throw new RuleError(`Expected a comparison after "${f}" but found "${op.v || 'the end'}".`);
    const v = c.next(); if (v.k === 'end') throw new RuleError(`"${f} ${op.v}" has no value after it.`);
    if (FLIP[op.v]) return cmp(f, FLIP[op.v], Number(v.v));
    const n = cmp(f, 'eq', v.v, cs && v.k === 'str' && /[a-z]/i.test(v.v));
    return op.v === '!=' ? not(n) : n;
  }
  const RELOP = { '=': '=', '==': '=', '>': '>', '<': '<', '>=': '>=', '<=': '<=' };
  /* "count > 10" after the counting step */
  function threshold(rule, expr, name) {
    const m = new RegExp('^\\s*\'?' + CF.model.reEsc(name) + '\'?\\s*(>=|<=|==|=|>|<)\\s*(\\d+)\\s*$', 'i').exec(expr);
    if (!m) return false;
    Object.assign(rule.agg, { op: RELOP[m[1]], value: +m[2] });
    return true;
  }
  function finishAgg(rule, how) {
    if (rule.agg && rule.agg.op === undefined) { rule.agg = null; note(rule, 'warn', `The query counts events (${how}) but has no limit such as "count > 5". The count was left out.`); }
  }
  function parseSpl(text) {
    const rule = newRule('spl');
    text = text.replace(/```[\s\S]*?```/g, ' ').trim();
    if (text.startsWith('|')) throw new RuleError('Queries that start with a generating command such as | tstats or | inputlookup cannot be converted.', 'Start from a normal search, for example: index=main EventCode=4625');
    const stages = splitPipes(text), conds = [];
    let aggName, how = '';
    /* fields that rex, eval and rename make. A plain copy is replaced by the real field, so every language can use it. */
    const alias = {}, real = (f) => alias[f] || { f, d: derive.some(d => d.name === f) }, derive = rule.derive = [];
    const deref = (n) => CF.model.mapTree(n, x => { if (x.t !== 'cmp') return x; const a = real(x.f); return { ...x, f: a.f, cs: a.ci ? false : x.cs, ...(a.d ? { d: true } : {}) }; });
    const refE = (ast) => CF.spl.mapFields(ast, f => real(f).f), make = (d) => { delete alias[d.name]; const used = new Set(); conds.forEach(c => walk(c, n => n.t === 'cmp' && used.add(n.f))); if (used.has(d.name) || derive.some(x => x.name === d.name)) { let k = 2; while (used.has(d.name + k) || derive.some(x => x.name === d.name + k)) k++; alias[d.name] = { f: d.name + k, d: true }; d.name += k; } derive.push(d); };
    stages.forEach((s, i) => {
      const cmd = i === 0 ? 'search' : (/^\w+/.exec(s) || [''])[0].toLowerCase();
      const body = (i === 0 ? s.replace(/^search\s+/i, '') : s.slice(cmd.length)).trim();
      if (!cmd) throw new RuleError('There is an empty step between two pipes.');
      if (cmd === 'search' || cmd === 'where') {
        if (rule.agg) { if (!threshold(rule, body, aggName)) dropped(rule, s, 'It filters the results after counting, which this app cannot translate.'); return; }
        conds.push(deref(cmd === 'search' ? splSearch(lex('spl', body)) : boolExpr(new Cur(lex('eval', body)), evalLeaf)));
      } else if (cmd === 'regex') {
        const m = /^([\w.]+)\s*(!?=)\s*"((?:[^"\\]|\\[\s\S])*)"$/.exec(body);
        if (!m) return dropped(rule, s, 'Write it as  regex Field="pattern".');
        const n = deref(cmp(m[1], 're', CF.spl.unq(m[3]), true)); conds.push(m[2] === '!=' ? not(n) : n);
      } else if (cmd === 'rex') {
        const x = CF.spl.parseRex(body); if (x.sed) return dropped(rule, s, 'mode=sed rewrites text, which this app does not translate.');
        const src = real(x.field).f; x.names.forEach(name => make({ name, field: src, re: x.re, g: name }));
      } else if (cmd === 'eval') {
        CF.spl.parseEval(body).forEach(a => {
          const e = a.ast, lo = e.t === 'call' && /^(lower|upper)$/.test(e.fn) && e.args[0].t === 'field', src = lo ? e.args[0].f : e.t === 'field' ? e.f : null;
          if (src) { const t = real(src); alias[a.name] = { ...t, ci: t.ci || lo }; } else make({ name: a.name, ast: refE(e) });
        });
      } else if (cmd === 'rename') {
        const re = /("[^"]+"|[\w.]+)\s+as\s+("[^"]+"|[\w.]+)/gi; let m, n = 0; while ((m = re.exec(body))) { n++; const [f, t] = [m[1], m[2]].map(x => x.replace(/"/g, '')); if (rule.agg && f === aggName) aggName = t; else alias[t] = real(f); } if (!n) dropped(rule, s);
      } else if (cmd === 'stats' || cmd === 'eventstats' || cmd === 'timechart') {
        const m = /^\s*(count|c|dc|distinct_count)(?:\(\s*([\w.]*)\s*\))?(?:\s+as\s+"?(\w+)"?)?([\s\S]*?)(?:\s+by\s+([\s\S]+))?$/i.exec(body);
        if (!m || cmd === 'timechart') return dropped(rule, s, 'Only stats count / dc(field) by field is understood.');
        const dc = /^d/i.test(m[1]);
        aggName = m[3] || (m[2] ? `${m[1]}(${m[2]})` : 'count'); how = s;
        rule.agg = { func: dc ? 'dc' : 'count', field: dc ? real(m[2]).f : null, by: (m[5] || '').split(/[\s,]+/).filter(x => x && x !== '_time').map(x => real(x).f), window: rule._span || null };
        if (m[4].replace(/[\s,]/g, '')) note(rule, 'info', `Extra columns in the stats step (${m[4].replace(/^[\s,]+/, '').trim()}) were left out. They add detail but do not change which results match.`);
      } else if (cmd === 'bin' || cmd === 'bucket') { const m = /span\s*=\s*(\w+)/.exec(body); if (m) rule._span = m[1]; }
      else if (cmd === 'table' || cmd === 'fields') { if (!/^-/.test(body)) rule.fields = body.replace(/^\+/, '').split(/[\s,]+/).filter(Boolean).map(x => real(x).f); }
      else if (['sort', 'head', 'tail', 'dedup', 'reverse'].includes(cmd)) dropped(rule, s, 'It only orders or trims the results.');
      else dropped(rule, s, `The app does not translate the ${cmd} command, so check whether later steps depend on it.`);
    });
    finishAgg(rule, how);
    // take the log selection out of the condition
    let src = '', code = null;
    const meta = (n) => n.t === 'cmp' && /^(index|sourcetype|source|eventtype)$/i.test(n.f);
    const time = (n) => n.t === 'cmp' && /^(earliest|latest)$/i.test(n.f);
    let top = and(conds); top = top ? (top.t === 'and' ? top.k : [top]) : [];
    top = top.filter(n => { if (meta(n)) { src += ' ' + n.v.join(' '); return false; } if (time(n)) { note(rule, 'info', 'The time range (earliest / latest) was left out. Set it in the target tool.'); return false; } return true; });
    top.forEach(n => { if (n.t === 'cmp' && /^Event(Code|ID)$/.test(n.f) && n.op === 'eq' && n.v.length === 1) code = +n.v[0]; });
    if (/sysmon/i.test(src)) {
      rule.category = (Object.entries(CATS).find(([, c]) => (c.sysmon || []).includes(code)) || [])[0] || null;
      if (rule.category) top = top.filter(n => !(n.t === 'cmp' && /^Event(Code|ID)$/.test(n.f)));
    } else if (/powershell/i.test(src)) { rule.category = 'ps_script'; top = top.filter(n => !(n.t === 'cmp' && /^Event(Code|ID)$/.test(n.f))); }
    else if (/linux_secure|auth\.log/i.test(src)) { rule.category = 'linux_auth'; rule.product = 'linux'; }
    else if (/access_combined|iis|apache|nginx/i.test(src)) rule.category = 'webserver';
    else if (/security/i.test(src)) rule.category = 'security';
    else if (/system/i.test(src)) rule.category = 'system';
    else if (code === 7045) rule.category = 'system';
    else if (code >= 1000 && code < 7000) rule.category = 'security';
    rule.cond = and(top);
    if (!rule.cond) throw new RuleError('The search only names an index or source. Add something to look for, such as Image="*\\\\cmd.exe".');
    return toModel(rule, 'spl');
  }
  const splQ = (v) => typeof v === 'number' ? v : '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  const splF = (f) => /^[\w.]+$/.test(f) ? f : `'${f}'`;
  function splCmp(n, F) {
    const f = F(n.f), W = { eq: v => v, contains: v => `*${v}*`, startswith: v => `${v}*`, endswith: v => `*${v}` };
    if (n.op === 'exists') return `${f}=*`;
    if (n.op === 'null') return `NOT ${f}=*`;
    const S = { gt: '>', gte: '>=', lt: '<', lte: '<=' }[n.op];
    if (S) return `${f}${S}${n.v[0]}`;
    const vals = n.v.map(v => n.op === 'cidr' ? splQ(v) : n.op === 'wild' ? splQ(wildStr(v)) : typeof v === 'number' ? v : splQ(W[n.op](v)));
    return vals.length === 1 ? `${f}=${vals[0]}` : `${f} IN (${vals.join(', ')})`;
  }
  const paren = (parts, w, top) => parts.length === 1 ? parts[0] : top ? parts.join(w) : `(${parts.join(w)})`;
  function splTree(n, F, top) {
    if (n.t === 'cmp') return splCmp(n, F);
    if (n.t === 'kw') return paren(n.v.map(splQ), ' OR ');
    if (n.t === 'not') return `NOT ${n.k.t === 'cmp' && n.k.op === 'null' ? '(' + splTree(n.k, F) + ')' : splTree(n.k, F)}`;
    return paren(n.k.map(x => splTree(x, F)), n.t === 'and' ? ' ' : ' OR ', top && n.t === 'and');
  }
  function evalTree(n, F, top) {
    if (n.t === 'kw') return paren(n.v.map(v => `searchmatch(${splQ(splQ(v))})`), ' OR ');
    if (n.t === 'not') { const x = evalTree(n.k, F); return `NOT ${x.startsWith('(') ? x : `(${x})`}`; }
    if (n.t !== 'cmp') return paren(n.k.map(x => evalTree(x, F)), n.t === 'and' ? ' AND ' : ' OR ', top);
    const f = splF(F(n.f)), low = (v) => n.cs ? String(v) : String(v).toLowerCase(), L = n.cs ? f : `lower(${f})`;
    const like = (v) => `like(${L}, ${splQ(v)})`, le = (v) => low(v).replace(/%/g, '\\%');
    const one = { exists: () => `isnotnull(${f})`, null: () => `isnull(${f})`, re: v => `match(${f}, "${CF.spl.reQ(String(v))}")`, cidr: v => `cidrmatch("${v}", ${f})`,
      eq: v => typeof v === 'number' ? `${f}=${v}` : `${L}=${splQ(low(v))}`, contains: v => like(`%${le(v)}%`), startswith: v => like(`${le(v)}%`), endswith: v => like(`%${le(v)}`),
      wild: v => like(wildStr(v, le, '%', '_')), gt: v => `${f}>${v}`, gte: v => `${f}>=${v}`, lt: v => `${f}<${v}`, lte: v => `${f}<=${v}` }[n.op];
    return paren(n.v.map(one), ' OR ');
  }
  const mapper = (rule, lang) => (f) => {
    if (f === '_raw' && lang !== 'spl') { if (rule.category === 'linux_auth' && lang === 'kql') return 'SyslogMessage'; note(rule, 'warn', '_raw is the whole log line in Splunk. RawText was written in its place, so change it to the column that holds the text.'); return 'RawText'; }
    if (f === '_time' && lang === 'spl') return f;
    if ((rule.derive || []).some(d => d.name === f)) return f;
    const r = toLang(lang, rule.category, f);
    if (!r.ok && rule.category) note(rule, 'warn', `${f} has no exact match in ${CF.LANGS[lang].tool}'s fields for this log, so the name was kept. Replace it with the right field.`);
    return r.name;
  };
  /* rex and eval steps. Conditions that use the new fields come after them. */
  const madeBy = (rule, n) => { const names = (rule.derive || []).map(d => d.name); let hit = false; walk(n, x => { if (x.d || (x.t === 'cmp' && names.includes(x.f))) hit = true; }); return hit; };
  function noDerive(rule, lang) {
    if (!(rule.derive || []).length) return;
    const used = rule.derive.filter(d => { let u = rule.agg && (rule.agg.by.includes(d.name) || rule.agg.field === d.name); walk(rule.cond, x => { if (x.t === 'cmp' && x.f === d.name) u = true; }); return u; });
    if (used.length) throw new RuleError(`${lang} cannot make new fields, but this query filters or groups by ${used.map(d => d.name).join(', ')}, which ${used.length > 1 ? 'come' : 'comes'} from ${used[0].ast ? 'eval' : 'rex'}.`, 'Use a field that already exists in your logs, or set up the field extraction in the tool first. KQL can do this step, so look at that tab.');
    note(rule, 'info', `The new field${rule.derive.length > 1 ? 's' : ''} ${rule.derive.map(d => d.name).join(', ')} (from rex or eval) ${rule.derive.length > 1 ? 'were' : 'was'} left out, because ${lang} cannot make fields. This does not change which events match.`);
    rule.fields = rule.fields.filter(f => !rule.derive.some(d => d.name === f));
  }
  const splE = (n, F) => n.t === 'num' ? String(n.v) : n.t === 'str' ? '"' + CF.spl.reQ(n.v) + '"' : n.t === 'field' ? splF(F(n.f)) : n.t === 'neg' ? '-' + splE(n.a, F) : n.t === 'not' ? `NOT (${splE(n.a, F)})` : n.t === 'bin' ? `(${splE(n.a, F)} ${n.o.length > 1 && /[a-z]/.test(n.o) ? n.o.toUpperCase() : n.o} ${splE(n.b, F)})` : `${n.fn}(${n.args.map(a => splE(a, F)).join(', ')})`;
  function emitSpl(rule) {
    const c = CATS[rule.category], F = mapper(rule, 'spl');
    let head = 'index=*';
    if (c && c.sysmon) head += ` source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=${c.sysmon[0]}`;
    else if (c) head += ' ' + c.splunk;
    if (rule.category === 'linux_auth' || rule.category === 'webserver') note(rule, 'info', 'Splunk field names for this log depend on the add-on you have installed. Compare them with one real event.');
    if (!rule.cond) throw new RuleError('There is nothing to search for in this query.');
    const all = rule.cond.t === 'and' ? rule.cond.k : [rule.cond], top = all.filter(n => !madeBy(rule, n)), late = all.filter(n => madeBy(rule, n));
    const special = (n) => { let s = false; walk(n, x => { if (x.t === 'cmp' && (x.op === 're' || x.cs)) s = true; if (x.op === 'wild' && x.v.some(v => v.some(z => z.w === '?'))) s = true; }); return s; };
    const plain = top.filter(n => !special(n)), hard = top.filter(special);
    let out = head + (plain.length ? ' ' + splTree(and(plain), F, true) : '');
    hard.forEach(n => {
      const k = n.t === 'not' ? n.k : n;
      if (k.t === 'cmp' && k.op === 're' && k.v.length === 1) out += `\n| regex ${F(k.f)}${n.t === 'not' ? '!=' : '='}"${CF.spl.reQ(String(k.v[0]))}"`;
      else out += `\n| where ${evalTree(n, F, true)}`;
    });
    const rx = []; (rule.derive || []).forEach(d => { if (d.ast) out += `\n| eval ${d.name}=${splE(d.ast, F)}`; else if (!rx.includes(d.field + d.re)) { rx.push(d.field + d.re); out += `\n| rex field=${F(d.field)} "${CF.spl.reQ(d.re)}"`; } });
    late.forEach(n => { out += `\n| where ${evalTree(n, F, true)}`; });
    if (hard.length) note(rule, 'info', 'Regex, single-character wildcards and case-sensitive checks moved to a later | regex or | where step, because the first search line ignores case and does not support them.');
    note(rule, 'info', 'index=* searches everything and is slow. Replace it with the index your company uses.');
    if (rule.agg) {
      const a = rule.agg, by = a.by.map(F);
      if (a.window) { out += `\n| bin _time span=${a.window}`; by.push('_time'); }
      out += `\n| stats ${a.func === 'dc' ? `dc(${F(a.field)})` : 'count'} as total${by.length ? ' by ' + by.join(', ') : ''}\n| where total ${a.op} ${a.value}`;
    } else if (rule.fields.length) out += `\n| table _time, ${rule.fields.map(F).join(', ')}`;
    return out;
  }

  /* ---------- KQL ---------- */
  const KOPS = ['==', '!=', '=~', '!~', '>', '<', '>=', '<=', 'contains', '!contains', 'contains_cs', '!contains_cs', 'has', '!has', 'has_cs', '!has_cs', 'has_any', 'has_all', 'hasprefix', 'hassuffix', 'startswith', '!startswith', 'startswith_cs', '!startswith_cs', 'endswith', '!endswith', 'endswith_cs', '!endswith_cs', 'in', '!in', 'in~', '!in~', 'matches'];
  const kqlLeaf = (rule) => (c) => {
    const t = c.next(); let f = t.v, ci = false; const fn = f.toLowerCase();
    if (t.k === 'end') throw new RuleError('The where line ends too early.');
    if (c.is('(')) {
      c.next();
      if (fn === 'tolower' || fn === 'toupper' || fn === 'tostring' || fn === 'toint') { f = c.next().v; c.need(')'); ci = fn[2] === 'l' || fn[2] === 'u'; }
      else {
        const a = list(c, ')');
        if (fn === 'isempty' || fn === 'isnull') return cmp(a[0], 'null', true);
        if (fn === 'isnotempty' || fn === 'isnotnull') return cmp(a[0], 'exists', true);
        if (fn === 'ipv4_is_in_range' || fn === 'ipv4_is_match') return cmp(a[0], 'cidr', a.slice(1));
        throw new RuleError(`The function ${t.v}() is not supported by this app.`, 'Supported in where: tolower, isempty, isnotempty, isnull, isnotnull, ipv4_is_in_range.');
      }
    }
    if (/^(TimeGenerated|Timestamp)$/.test(f)) { // skip the time filter
let d = 0;
      while (!c.done() && !(d === 0 && (c.is('and') || c.is('or') || c.is(')')))) { if (c.is('(')) d++; if (c.is(')')) d--; c.next(); }
      note(rule, 'info', 'The time filter was left out. Set the time range in the target tool.');
      return cmp('__time', 'exists', true);
    }
    const o = c.next(); let op = o.k === 'str' ? '' : o.v.toLowerCase();
    if (!KOPS.includes(op)) throw new RuleError(`"${o.v || 'the end'}" after "${f}" is not a KQL operator this app knows.`, op === '=' ? 'In KQL, use == or =~ to compare. A single = assigns a value.' : 'Common ones: ==, =~, contains, has, startswith, endswith, in~, matches regex.');
    const neg = op[0] === '!'; if (neg) op = op === '!=' ? '==' : op === '!~' ? '=~' : op.slice(1);
    let v;
    if (/^(in~?|has_any|has_all)$/.test(op)) {
      c.need('('); let dyn = 0;
      if (c.is('dynamic')) { c.next(); c.need('('); dyn = 1; }
      if (c.eat('[')) { v = list(c, ']'); if (dyn) c.need(')'); c.need(')'); } else v = list(c, ')');
    } else {
      if (op === 'matches') { c.need('regex'); }
      const x = c.next(); if (x.k === 'end') throw new RuleError(`"${f} ${o.v}" has no value after it.`);
      v = [x.v];
    }
    const letters = v.some(x => /[a-z]/i.test(x)); let n;
    if (/^has/.test(op)) note(rule, 'info', '"has" matches whole words, which is faster. The other languages have no exact equal, so it became "contains". That can match a little more.');
    if (FLIP[op]) n = cmp(f, FLIP[op], Number(v[0]));
    else if (op === '==' || op === 'in') n = cmp(f, 'eq', v, !ci && letters);
    else if (op === '=~' || op === 'in~') n = cmp(f, 'eq', v);
    else if (op === 'matches') n = cmp(f, 're', v, true);
    else if (op === 'has_all') n = and(v.map(x => cmp(f, 'contains', x)));
    else if (/^(contains|has)/.test(op)) n = cmp(f, 'contains', v, /_cs$/.test(op));
    else n = cmp(f, op.replace('_cs', ''), v, /_cs$/.test(op));
    if (f === '*') n = kw(v);
    return neg ? not(n) : n;
  };
  function parseKql(text) {
    const rule = newRule('kql');
    text = text.split('\n').map(l => { let q = null; for (let i = 0; i < l.length; i++) { if (q) { if (l[i] === '\\' && !q.raw) i++; else if (l[i] === q.c) q = null; } else if (l[i] === '"' || l[i] === "'") q = { c: l[i], raw: l[i - 1] === '@' }; else if (l[i] === '/' && l[i + 1] === '/') return l.slice(0, i); } return l; }).join('\n').trim().replace(/;\s*$/, '');
    if (/^let\s/i.test(text)) throw new RuleError('"let" variables are not supported by this app.', 'Paste the main query with the values written in place.');
    const stages = splitPipes(text), table = stages[0], conds = [];
    if (/^(union|search)\b/i.test(table) || !/^\w+$/.test(table)) throw new RuleError(`"${table.slice(0, 40)}" is not a single table name.`, 'Start the query with one table, such as DeviceProcessEvents or SecurityEvent.');
    rule.category = (Object.entries(CATS).find(([, c]) => c.kql === table) || [])[0] || null;
    if (!rule.category) note(rule, 'warn', `The table ${table} is not in this app's list, so the log source could not be set.`);
    if (table === 'Syslog') rule.product = 'linux';
    let name, how = '';
    stages.slice(1).forEach(s => {
      const cmd = (/^[\w-]+/.exec(s) || [''])[0].toLowerCase(), body = s.slice(cmd.length).trim();
      if (!cmd) throw new RuleError('There is an empty step between two pipes.');
      if (cmd === 'where' || cmd === 'filter') {
        if (rule.agg) { if (!threshold(rule, body, name)) dropped(rule, s, 'It filters the results after counting, which this app cannot translate.'); return; }
        conds.push(boolExpr(new Cur(lex('kql', body)), kqlLeaf(rule)));
      } else if (cmd === 'summarize') {
        const m = /^(?:(\w+)\s*=\s*)?(count|dcount)\(\s*([\w.]*)\s*\)([\s\S]*?)(?:\bby\s+([\s\S]+))?$/i.exec(body);
        if (!m) return dropped(rule, s, 'Only summarize count() or dcount(field) by field is understood.');
        const dc = m[2].toLowerCase() === 'dcount'; how = s;
        name = m[1] || (dc ? 'dcount_' + m[3] : 'count_');
        const bin = /bin\(\s*\w+\s*,\s*(\w+)\s*\)/i.exec(m[5] || '');
        rule.agg = { func: dc ? 'dc' : 'count', field: dc ? m[3] : null, by: (m[5] || '').replace(/(\w+\s*=\s*)?bin\([^)]*\)/gi, '').split(',').map(x => x.trim()).filter(Boolean), window: bin ? bin[1] : null };
        if (m[4].replace(/[\s,]/g, '')) note(rule, 'info', `Extra columns in the summarize step (${m[4].replace(/^[\s,]+/, '').trim()}) were left out. They add detail but do not change which results match.`);
      } else if (cmd === 'project') rule.fields = body.split(',').map(x => x.trim()).filter(x => /^\w+$/.test(x));
      else if (/^(sort|order|take|limit|top|distinct)$/.test(cmd)) dropped(rule, s, 'It only orders or trims the results.');
      else dropped(rule, s, `The app does not translate ${cmd}, so check whether later steps depend on it.`);
    });
    finishAgg(rule, how);
    let top = and(conds); top = top ? (top.t === 'and' ? top.k : [top]) : [];
    let bad = false; top = top.filter(n => !(n.t === 'cmp' && n.f === '__time'));
    top.forEach(n => walk(n, x => { if (x.f === '__time') bad = true; }));
    if (bad) throw new RuleError('A time filter inside an "or" cannot be converted.', 'Put the time filter on its own where line.');
    if (rule.category === 'system') { // the Event table holds many logs
      const lg = top.find(n => n.t === 'cmp' && (n.f === 'EventLog' || n.f === 'Source') && /powershell/i.test(n.v[0]));
      if (lg) rule.category = 'ps_script';
      top = top.filter(n => !(n.t === 'cmp' && (n.f === 'EventLog' || (lg && n.f === 'EventID') || n === lg)));
    }
    rule.cond = and(top);
    if (!rule.cond) throw new RuleError('The query has no "| where" line, so there is nothing to look for.');
    return toModel(rule, 'kql');
  }
  const kqlQ = (v) => typeof v === 'number' ? v : /\\/.test(v) ? '@"' + String(v).replace(/"/g, '""') + '"' : '"' + String(v).replace(/"/g, '\\"') + '"';
  function kqlTree(n, F, rule, top) {
    if (n.t === 'kw') return paren(n.v.map(v => `${rule.category === 'linux_auth' ? 'SyslogMessage' : '*'} contains ${kqlQ(v)}`), ' or ');
    if (n.t === 'not') { const x = kqlTree(n.k, F, rule); return `not${x.startsWith('(') && n.k.t !== 'cmp' ? x : `(${x})`}`; }
    if (n.t !== 'cmp') return paren(n.k.map(x => kqlTree(x, F, rule)), n.t === 'and' ? ' and ' : ' or ', top);
    const f = F(n.f), S = { gt: '>', gte: '>=', lt: '<', lte: '<=' }[n.op];
    if (n.op === 'exists') return `isnotempty(${f})`;
    if (n.op === 'null') return `isempty(${f})`;
    if (S) return `${f} ${S} ${n.v[0]}`;
    if (n.op === 'eq') {
      const num = n.v.every(v => typeof v === 'number') && NUMERIC.has(n.f) && n.f !== 'sc-status', vals = n.v.map(v => num ? v : kqlQ(String(v)));
      if (n.f === 'sc-status') return vals.length === 1 ? `${f} == ${vals[0]}` : `${f} in (${vals.join(', ')})`;
      return vals.length === 1 ? `${f} ${num || n.cs ? '==' : '=~'} ${vals[0]}` : `${f} ${num || n.cs ? 'in' : 'in~'} (${vals.join(', ')})`;
    }
    if (n.op === 'cidr') return paren(n.v.map(v => `ipv4_is_in_range(${f}, "${v}")`), ' or ');
    if (n.op === 're') return paren(n.v.map(v => `${f} matches regex ${kqlQ(v)}`), ' or ');
    if (n.op === 'wild') { note(rule, 'info', 'KQL has no * wildcards inside a value, so the pattern became a regular expression.'); return paren(n.v.map(v => `${f} matches regex ${kqlQ((n.cs ? '' : '(?i)') + '^' + wildToRegex(v) + '$')}`), ' or '); }
    if (f === 'RegistryKey') {
      note(rule, 'warn', 'Defender keeps the value name apart, in RegistryValueName, and writes HKEY_LOCAL_MACHINE instead of HKLM. If your rule names a value or a short root key, adjust those parts.');
      // Sysmon puts "key\\value" in one field, but RegistryKey stops at the key, so there is no final backslash
      if (n.op === 'contains' && n.v.some(v => /[^\\]\\$/.test(v))) return paren(n.v.flatMap(v => [`${f} contains${n.cs ? '_cs' : ''} ${kqlQ(v)}`, ...(/[^\\]\\$/.test(v) ? [`${f} endswith${n.cs ? '_cs' : ''} ${kqlQ(v.slice(0, -1))}`] : [])]), ' or ');
    }
    return paren(n.v.map(v => `${f} ${n.op}${n.cs ? '_cs' : ''} ${kqlQ(String(v))}`), ' or ');
  }
  function emitKql(rule) {
    const c = CATS[rule.category], F = mapper(rule, 'kql');
    let out = c ? c.kql : 'YourTable';
    if (!c) note(rule, 'warn', 'Replace "YourTable" with the table that holds these logs.');
    if (!rule.cond) throw new RuleError('There is nothing to search for in this query.');
    if (rule.category === 'system') out += '\n| where EventLog == "System"';
    if (rule.category === 'ps_script') out += '\n| where EventLog == "Microsoft-Windows-PowerShell/Operational" and EventID == 4104';
    if (rule.category === 'image_load' || (c && /^Device/.test(c.kql))) note(rule, 'info', `${c.kql} is a Microsoft Defender XDR table. If your Sentinel workspace does not have it, use the table that holds your Sysmon or security logs.`);
    const all = rule.cond.t === 'and' ? rule.cond.k : [rule.cond], time = c && /^Device/.test(c.kql) ? 'Timestamp' : 'TimeGenerated';
    all.filter(n => !madeBy(rule, n)).forEach(n => out += `\n| where ${kqlTree(n, F, rule, true)}`);
    (rule.derive || []).forEach(d => {
      if (!d.ast) { const names = [...d.re.replace(/\\[\s\S]|\[(?:\\[\s\S]|[^\]])*\]/g, '__').matchAll(/\((?:\?P?<([A-Za-z_]\w*)>|(?!\?))/g)].map(m => m[1]), n = names.indexOf(d.g) + 1; out += `\n| extend ${d.name} = extract(${kqlQ(d.re.replace(/\(\?<([A-Za-z_])/g, '(?P<$1'))}, ${n}, ${F(d.field)})`; if (/\(\?(?:=|!|<=|<!)|\\[1-9]/.test(d.re)) note(rule, 'warn', 'The rex pattern uses lookaround or a back-reference, which KQL does not support, so rewrite that part.'); return; }
      try { out += `\n| extend ${d.name} = ${CF.spl.kql(d.ast, f => f === '_time' ? time : F(f))}`; } catch (e) { if (madeBy(rule, rule.cond) || (rule.agg && rule.agg.by.includes(d.name))) throw e; note(rule, 'warn', `eval ${d.name}: ${e.message}`); rule.fields = rule.fields.filter(f => f !== d.name); }
    });
    all.filter(n => madeBy(rule, n)).forEach(n => out += `\n| where ${kqlTree(n, F, rule, true)}`);
    let re = false; walk(rule.cond, n => { if (n.op === 're') re = n.v.some(v => /\(\?[=!<](?!\w+>)|\\[1-9]/.test(v)) || re; });
    if (re) note(rule, 'warn', 'The regex uses lookaround or a back-reference. KQL uses the RE2 engine, which does not support those, so rewrite that part.');
    if (rule.agg) {
      const a = rule.agg, by = a.by.map(F); if (a.window) by.push(`bin(${time}, ${a.window})`);
      out += `\n| summarize total = ${a.func === 'dc' ? `dcount(${F(a.field)})` : 'count()'}${by.length ? ' by ' + by.join(', ') : ''}\n| where total ${a.op === '=' ? '==' : a.op} ${a.value}`;
    } else if (rule.fields.length) out += `\n| project ${[time, ...rule.fields.map(F)].join(', ')}`;
    return out;
  }

  /* ---------- EQL ---------- */
  function eqlLeaf(c) {
    c.eat('?');
    const t = c.next();
    if (t.k === 'end') throw new RuleError('The query ends too early.', 'EQL looks like: process where process.name == "cmd.exe"');
    if (t.k === 'w' && t.v === 'true' && !c.is('(')) return null;
    if (c.is('(')) {
      const ci = t.v.endsWith('~'), fn = t.v.replace('~', '').toLowerCase(); c.next(); c.eat('?');
      const a = list(c, ')').filter(x => x !== '?'), v = a.slice(1);
      if (fn === 'endswith') return cmp(a[0], 'endswith', v, !ci);
      if (fn === 'startswith') return cmp(a[0], 'startswith', v, !ci);
      if (fn === 'stringcontains') return cmp(a[0], 'contains', v, !ci);
      if (fn === 'cidrmatch') return cmp(a[0], 'cidr', v);
      throw new RuleError(`The function ${t.v}() is not supported by this app.`, 'Supported: startsWith, endsWith, stringContains, cidrMatch.');
    }
    const f = t.v, neg = c.eat('not'), o = c.next(), op = o.k === 'str' ? '' : o.v.toLowerCase();
    const many = () => { if (c.eat('(')) return list(c, ')'); const x = c.next(); if (x.k === 'end') throw new RuleError(`"${f} ${o.v}" has no value after it.`); return [x]; };
    let v = many(), isNull = v.length === 1 && v[0].k === 'w' && v[0].v === 'null';
    v = v.map(x => x && x.k ? x.v : x);
    const letters = v.some(x => /[a-z]/i.test(x)); let n;
    if (isNull && (op === '==' || op === ':')) return cmp(f, 'null', true);
    if (isNull && op === '!=') return cmp(f, 'exists', true);
    if (FLIP[op]) n = cmp(f, FLIP[op], Number(v[0]));
    else if (op === '==' || op === '!=') { n = cmp(f, 'eq', v, letters); if (op === '!=') n = not(n); }
    else if (op === ':') n = wildCmp(f, v);
    else if (op === 'in' || op === 'in~') n = cmp(f, 'eq', v, op === 'in' && letters);
    else if (op === 'like' || op === 'like~') n = wildCmp(f, v, op === 'like');
    else if (op === 'regex' || op === 'regex~') n = cmp(f, 're', v.map(x => (op === 'regex~' ? '(?i)' : '') + '^(?:' + x + ')$'), true);
    else throw new RuleError(`"${o.v || 'the end'}" after "${f}" is not an EQL operator this app knows.`, op === '=' ? 'EQL compares with == (exact) or : (ignores case). A single = is not valid.' : 'Common ones: ==, :, in~, like~, regex~.');
    return neg ? not(n) : n;
  }
  function eqlEvent(rule, s) {
    const m = /^\s*("[^"]+"|\w+)\s+where\s+([\s\S]+)$/i.exec(s);
    if (!m) throw new RuleError('An EQL query needs an event category and the word "where".', 'Example: process where process.name == "cmd.exe"');
    return { cat: m[1].replace(/"/g, '').toLowerCase(), node: boolExpr(new Cur(lex('eql', m[2])), eqlLeaf) };
  }
  function parseEql(text) {
    const rule = newRule('eql');
    text = text.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/^\s*\/\/.*$/gm, ' ').trim();
    const stages = splitPipes(text);
    stages.slice(1).forEach(s => dropped(rule, s, 'It only trims the results.'));
    let ev;
    if (/^(sequence|sample)\b/i.test(stages[0])) {
      const s = stages[0], head = s.slice(0, s.indexOf('[')), steps = [];
      const re = /\[((?:"(?:[^"\\]|\\.)*"|[^\]"])*)\](\s*by\s+[\w.,\s]+?(?=\[|with|until|$))?(?:\s*with\s+runs\s*=\s*(\d+))?/gi; let m;
      while ((m = re.exec(s))) steps.push({ s: m[1], by: m[2], runs: m[3] ? +m[3] : 1 });
      if (steps.length !== 1) throw new RuleError(`This sequence has ${steps.length} different steps in order. A single Sigma rule, SPL search or KQL filter cannot say "first A, then B".`, 'Read the explanation, then convert one step at a time. In SPL look at transaction or streamstats, and in KQL look at join or scan.');
      ev = eqlEvent(rule, steps[0].s);
      const by = /\bby\s+([\w.,\s]+?)(?=\s+with\b|$)/i.exec(head.trim()), span = /maxspan\s*=\s*(\w+)/i.exec(head);
      rule.agg = { func: 'count', field: null, by: ((by && by[1]) || (steps[0].by || '').replace(/^\s*by/i, '')).split(',').map(x => x.trim()).filter(Boolean), op: '>=', value: steps[0].runs, window: span ? span[1] : null };
    } else ev = eqlEvent(rule, stages[0]);
    rule.cond = ev.node;
    const names = []; walk(rule.cond, n => n.t === 'cmp' && names.push(n.f));
    const by = { process: 'process_creation', file: 'file_event', registry: 'registry_set', library: 'image_load', dns: 'dns_query', network: names.some(n => n.startsWith('dns.')) ? 'dns_query' : 'network_connection' };
    rule.category = by[ev.cat] || null;
    if (!rule.category) {
      let code; walk(rule.cond, n => { if (n.f === 'event.code' && n.op === 'eq') code = +n.v[0]; });
      rule.category = code === 4104 || names.some(n => n.startsWith('powershell.')) ? 'ps_script' : code === 7045 ? 'system' : code ? 'security' : null;
      if (names.some(n => /^(url|http)\./.test(n))) rule.category = 'webserver';
    }
    // drop the "this is a start event" part: it is implied by the category
    const start = (n) => n.t === 'cmp' && (/^event\.(type|action|category|kind)$/.test(n.f) || /^host\.os\./.test(n.f));
    let os = ''; let top = rule.cond ? (rule.cond.t === 'and' ? rule.cond.k : [rule.cond]) : [];
    top = top.filter(n => { if (!start(n)) return true; if (/^host\.os/.test(n.f)) os = n.v[0]; return false; });
    if (/linux|macos/.test(os)) rule.product = os;
    if (rule.category === 'ps_script') top = top.filter(n => n.f !== 'event.code');
    rule.cond = and(top);
    if (!rule.cond) throw new RuleError('The query matches every event, so there is nothing to convert.');
    return toModel(rule, 'eql');
  }
  const eqlQ = (v) => '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n') + '"';
  function eqlTree(n, F, rule, top) {
    if (n.t === 'kw') { const v = n.v.map(x => eqlQ(`*${x}*`)); return `message : ${v.length === 1 ? v[0] : `(${v.join(', ')})`}`; }
    if (n.t === 'not') { const x = eqlTree(n.k, F, rule); return `not ${x.startsWith('(') ? x : `(${x})`}`; }
    if (n.t !== 'cmp') return paren(n.k.map(x => eqlTree(x, F, rule)), n.t === 'and' ? ' and ' : ' or ', top);
    const f = F(n.f), S = { gt: '>', gte: '>=', lt: '<', lte: '<=' }[n.op], W = { eq: v => v, contains: v => `*${v}*`, startswith: v => `${v}*`, endswith: v => `*${v}` };
    if (n.op === 'exists') return `${f} != null`;
    if (n.op === 'null') return `${f} == null`;
    if (S) return `${f} ${S} ${n.v[0]}`;
    if (n.op === 'cidr') return `cidrMatch(${f}, ${n.v.map(eqlQ).join(', ')})`;
    if (n.op === 're') {
      note(rule, 'warn', 'EQL regex must match the whole field and uses the Lucene engine. It has no lookaround and, on many versions, no \\d, \\w or \\s. The pattern was wrapped in .* and the common shortcuts were expanded, so test it.');
      const ci = n.v.every(v => /^\(\?i\)/.test(v));
      const conv = (v) => { v = String(v).replace(/^\(\?i\)/, ''); const a = /^\^/.test(v), z = /(^|[^\\])\$$/.test(v); v = v.replace(/^\^/, '').replace(/\$$/, ''); return eqlQ((a ? '' : '.*') + v.replace(/\(\?:/g, '(').replace(/\[([^\]]*)\]|\\([dws])/g, (m, cls, s) => { const X = { d: '0-9', w: 'A-Za-z0-9_', s: ' \\t' }; return cls !== undefined ? '[' + cls.replace(/\\([dws])/g, (q, k) => X[k]) + ']' : '[' + X[s] + ']'; }) + (z ? '' : '.*')); };
      return `${f} ${ci ? 'regex~' : 'regex'} ${n.v.length === 1 ? conv(n.v[0]) : `(${n.v.map(conv).join(', ')})`}`;
    }
    const num = n.f !== 'EventID' && n.v.every(v => typeof v === 'number') && ['DestinationPort', 'SourcePort', 'ProcessId', 'ParentProcessId', 'sc-status'].includes(n.f);
    if (num) return n.v.length === 1 ? `${f} == ${n.v[0]}` : `${f} in (${n.v.join(', ')})`;
    if (n.cs) {
      const v = n.v.map(x => eqlQ(n.op === 'wild' ? wildStr(x) : W[n.op](x)));
      if (n.op === 'eq') return v.length === 1 ? `${f} == ${v[0]}` : `${f} in (${v.join(', ')})`;
      return `${f} like ${v.length === 1 ? v[0] : `(${v.join(', ')})`}`;
    }
    if (n.op !== 'wild' && n.v.some(v => /[*?]/.test(v))) note(rule, 'warn', 'A value holds a real * or ?. In EQL the ":" operator reads those as wildcards, so the query can match a little more.');
    const v = n.v.map(x => eqlQ(n.op === 'wild' ? wildStr(x) : W[n.op](x)));
    return `${f} : ${v.length === 1 ? v[0] : `(${v.join(', ')})`}`;
  }
  function emitEql(rule) {
    const c = CATS[rule.category], F = mapper(rule, 'eql'), cat = c ? c.eql : 'any';
    if (!rule.cond) throw new RuleError('There is nothing to search for in this query.');
    noDerive(rule, 'EQL');
    if (!c) note(rule, 'warn', 'The event category could not be detected, so "any" was used. It is slower than naming one, such as process.');
    let extra = rule.category === 'ps_script' ? 'event.code == "4104" and ' : rule.category === 'process_creation' ? 'event.type == "start" and ' : '';
    const top = rule.cond.t === 'and', body = extra + (extra && !top ? eqlTree(rule.cond, F, rule) : eqlTree(rule.cond, F, rule, true));
    const base = `${cat} where ${body}`;
    if (!rule.agg) return base.replace(/ and (?=(?:[^"]|"(?:[^"\\]|\\.)*")*$)/g, (m, off) => depthAt(base, off) ? m : '\n  and ');
    const a = rule.agg, runs = a.op === '>' ? a.value + 1 : a.op === '>=' ? a.value : null;
    if (a.func === 'dc' || runs === null) { note(rule, 'warn', 'EQL cannot count different values or check "fewer than". Only the event filter was written. Use an Elastic threshold rule for the counting.'); return base; }
    if (runs > 100) { note(rule, 'warn', `EQL allows at most 100 runs, but this rule needs ${runs}. Use an Elastic threshold rule for the counting.`); return base; }
    note(rule, 'info', `EQL has no count(). "with runs=${runs}" asks for ${runs} matching events inside maxspan, which is the closest match. An Elastic threshold rule is often the better choice.`);
    if (!a.window) note(rule, 'warn', 'The original has no time window. A maxspan of 1h was added, so change it to suit your search.');
    return `sequence${a.by.length ? ' by ' + a.by.map(F).join(', ') : ''} with maxspan=${a.window || '1h'}\n  [${base}] with runs=${runs}`;
  }
  function depthAt(s, off) { let d = 0, q = false; for (let i = 0; i < off; i++) { if (q) { if (s[i] === '\\') i++; else if (s[i] === '"') q = false; } else if (s[i] === '"') q = true; else if (s[i] === '(') d++; else if (s[i] === ')') d--; } return d; }

  /* ---------- public ---------- */
  CF.LANGS = {
    sigma: { name: 'Sigma', tool: 'Sigma', by: 'Any SIEM (shared YAML rules)', parse: (t) => CF.sigma.parse(t), emit: (r) => { noDerive(r, 'Sigma'); return CF.sigma.emit(r); } },
    spl: { name: 'SPL', tool: 'Splunk', by: 'Splunk', parse: parseSpl, emit: emitSpl },
    kql: { name: 'KQL', tool: 'Microsoft', by: 'Microsoft Sentinel and Defender', parse: parseKql, emit: emitKql },
    eql: { name: 'EQL', tool: 'Elastic', by: 'Elastic Security', parse: parseEql, emit: emitEql }
  };
  CF.parseRule = (lang, text) => {
    if (!text.trim()) throw new RuleError('Paste a rule first.');
    return CF.LANGS[lang].parse(text.replace(/\r\n/g, '\n').replace(/[\u201c\u201d]/g, '"').replace(/[\u2018\u2019]/g, "'"));
  };
  CF.convert = (rule, to) => {
    const r = { ...JSON.parse(JSON.stringify(rule)), notes: [] };
    if (r.agg && r.agg.window && !/^\d+[smhd]$/.test(r.agg.window)) { const s = CF.model.secs(r.agg.window); if (s) r.agg.window = s % 86400 === 0 ? s / 86400 + 'd' : s % 3600 === 0 ? s / 3600 + 'h' : s % 60 === 0 ? s / 60 + 'm' : s + 's'; }
    const text = CF.LANGS[to].emit(r);
    return { text, notes: r.notes };
  };
  CF.splSearch = (s) => splSearch(lex('spl', s)); CF.splitPipes = splitPipes;
  CF.detectLang = (t) => {
    t = t.trim();
    if (/^(title|logsource|detection|id|status)\s*:/m.test(t) && /^\s*detection\s*:/m.test(t)) return 'sigma';
    if (/^(sequence|sample)\b/i.test(t) || /^("[^"]+"|[a-z_]+)\s+where\s/i.test(t.replace(/^\s*\/\/.*$/gm, '').trim())) return 'eql';
    if (/^\s*(index|sourcetype|source|search|EventCode)\b/i.test(t) || /\|\s*(stats|table|rex|regex|eval|bin|bucket|rename|dedup|timechart)\b/i.test(t)) return 'spl';
    if (/^(\s*\/\/.*\n)*\s*\w+\s*(\n\s*)?\|\s*(where|summarize|project|extend|take)\b/i.test(t)) return 'kql';
    return null;
  };
})(globalThis);
