/* Sigma <-> model */
(function (root) {
  const CF = root.CF;
  const { and, or, not, cmp, kw, wildCmp, fromWild, newRule, note, RuleError, isNum, mapTree } = CF.model;

  const b64 = (bytes) => btoa(String.fromCharCode(...bytes));
  const utf8 = (s) => [...new TextEncoder().encode(s)];
  const utf16 = (s) => [...s].flatMap(c => [c.charCodeAt(0) & 255, c.charCodeAt(0) >> 8]);
  function b64offsets(bytes) {
    const start = [0, 2, 3], end = [undefined, -3, -2];
    return [0, 1, 2].map(i => b64([...Array(i).fill(32), ...bytes]).slice(start[i], end[(bytes.length + i) % 3]));
  }

  function logsource(rule, ls) {
    ls = ls || {};
    rule.product = ls.product || null;
    const cat = ls.category, svc = ls.service;
    if (cat === 'registry_event' || cat === 'registry_add' || cat === 'registry_delete') rule.category = 'registry_set';
    else if (CF.fields.CATS[cat]) rule.category = cat;
    else if (svc === 'security' || svc === 'system') rule.category = svc;
    else if (svc === 'powershell') rule.category = 'ps_script';
    else if (ls.product === 'linux' && /^(auth|sshd|sudo|syslog)$/.test(svc || '')) rule.category = 'linux_auth';
    else if (cat || svc || ls.product) note(rule, 'warn', `Log source "${[ls.product, cat, svc].filter(Boolean).join(' / ')}" has no built-in mapping, so field names and tables are passed through as they are. Check them in your SIEM.`);
    else note(rule, 'warn', 'The rule has no logsource, so the right log or table could not be chosen.');
    rule.logsource = ls;
  }

  function item(rule, key, val) {
    const [f, ...mods] = String(key).split('|');
    let vals = Array.isArray(val) ? val : [val];
    const has = (m) => mods.includes(m);
    const known = ['contains', 'startswith', 'endswith', 'all', 're', 'i', 'm', 's', 'cidr', 'lt', 'lte', 'gt', 'gte', 'base64', 'base64offset', 'windash', 'cased', 'exists', 'wide', 'utf16', 'utf16le', 'neq'];
    mods.forEach(m => { if (!known.includes(m)) throw new RuleError(`The modifier "|${m}" is not supported by this app.`, 'Supported: ' + known.join(', ')); });
    if (vals.length === 1 && vals[0] === null) return cmp(f, 'null', true);
    const cs = has('cased');
    if (has('exists')) return vals[0] === false ? not(cmp(f, 'exists', true)) : cmp(f, 'exists', true);
    if (has('windash')) vals = [...new Set(vals.flatMap(v => [v, String(v).replace(/(^|\s)[-/](?=\w)/g, '$1-'), String(v).replace(/(^|\s)[-/](?=\w)/g, '$1/')]))];
    const enc = has('wide') || has('utf16') || has('utf16le') ? utf16 : utf8;
    if (has('base64offset')) vals = vals.flatMap(v => b64offsets(enc(String(v))));
    else if (has('base64')) vals = vals.map(v => b64(enc(String(v))));
    let make;
    if (has('re')) make = (a) => cmp(f, 're', a.map(v => (has('i') ? '(?i)' : '') + v), true);
    else if (has('cidr')) make = (a) => cmp(f, 'cidr', a);
    else {
      const num = ['lt', 'lte', 'gt', 'gte'].find(has);
      if (num) make = (a) => cmp(f, num, a.map(Number));
      else {
        const mod = ['contains', 'startswith', 'endswith'].find(has);
        const pre = mod === 'contains' || mod === 'endswith', post = mod === 'contains' || mod === 'startswith';
        make = (a) => {
          const vals = a.filter(x => x !== null);
          if (!mod) return or([vals.length < a.length ? cmp(f, 'null', true) : null, vals.length ? wildCmp(f, vals, cs, true) : null]);
          const plain = [], wild = [];
          vals.forEach(v => { const r = fromWild(String(v), true); r.op === 'eq' ? plain.push(r.v) : wild.push((pre && !/^\*/.test(v) ? '*' : '') + v + (post && !/\*$/.test(v) ? '*' : '')); });
          return or([plain.length ? cmp(f, mod, plain, cs) : null, wild.length ? wildCmp(f, wild, cs, true) : null]);
        };
      }
    }
    let node = has('all') ? and(vals.map(v => make([v]))) : make(vals);
    return has('neq') ? not(node) : node;
  }

  function selection(rule, sel) {
    if (sel === null || sel === undefined) throw new RuleError('A selection in "detection" is empty.');
    if (Array.isArray(sel)) {
      const words = sel.filter(x => typeof x !== 'object' || x === null), maps = sel.filter(x => x && typeof x === 'object');
      return or([words.length ? kw(words.map(String)) : null, ...maps.map(m => selection(rule, m))]);
    }
    if (typeof sel !== 'object') return kw([String(sel)]);
    return and(Object.entries(sel).map(([k, v]) => {
      if (k === '|all') return and([].concat(v).map(x => kw([String(x)])));
      if (k.startsWith('|')) return kw([].concat(v).map(String));
      if (Array.isArray(v) && v.length === 0) throw new RuleError(`The list under "${k}" is empty.`);
      return item(rule, k, v);
    }));
  }

  function condition(rule, text, sels) {
    const parts = text.split('|');
    if (parts[1]) {
      const m = /^\s*(count)\(\s*([\w.-]*)\s*\)\s*(?:by\s+([\w.,\s-]+?))?\s*(>=|<=|>|<|=|==)\s*(\d+)\s*$/.exec(parts[1]);
      if (!m) throw new RuleError(`Could not read the aggregation "${parts[1].trim()}".`);
      rule.agg = { func: m[2] ? 'dc' : 'count', field: m[2] || null, by: (m[3] || '').split(',').map(s => s.trim()).filter(Boolean), op: m[4] === '==' ? '=' : m[4], value: +m[5], window: rule.timeframe || null };
      note(rule, 'info', 'The "| count() by" style in Sigma conditions is deprecated. New rules use a separate correlation rule instead.');
    }
    const toks = parts[0].match(/\(|\)|[^\s()]+/g) || [];
    let i = 0;
    const names = Object.keys(sels);
    const get = (n) => { if (!(n in sels)) throw new RuleError(`The condition uses "${n}", but there is no selection with that name.`, 'Selections in this rule: ' + names.join(', ')); return selection(rule, sels[n]); };
    function orE() { const k = [andE()]; while ((toks[i] || '').toLowerCase() === 'or') { i++; k.push(andE()); } return or(k); }
    function andE() { const k = [notE()]; while ((toks[i] || '').toLowerCase() === 'and') { i++; k.push(notE()); } return and(k); }
    function notE() {
      const t = toks[i++];
      if (t === undefined) throw new RuleError('The condition ends too early.');
      if (t.toLowerCase() === 'not') return not(notE());
      if (t === '(') { const n = orE(); if (toks[i++] !== ')') throw new RuleError('A closing bracket ")" is missing in the condition.'); return n; }
      if (/^(1|any|all)$/i.test(t) && (toks[i] || '').toLowerCase() === 'of') {
        const pat = toks[i + 1]; i += 2;
        if (!pat) throw new RuleError('"of" needs a selection name after it.');
        const re = new RegExp('^' + pat.split('*').map(CF.model.reEsc).join('.*') + '$');
        const list = pat === 'them' ? names.filter(n => !n.startsWith('_')) : names.filter(n => re.test(n));
        if (!list.length) throw new RuleError(`No selection matches "${pat}".`);
        return (t.toLowerCase() === 'all' ? and : or)(list.map(get));
      }
      return get(t);
    }
    const n = orE();
    if (i < toks.length) throw new RuleError(`Unexpected "${toks[i]}" in the condition.`, 'Join selections with and / or / not.');
    return n;
  }

  function parse(text) {
    const rule = newRule('sigma');
    let docs;
    try { docs = root.jsyaml.loadAll(text).filter(Boolean); }
    catch (e) { throw new RuleError('The YAML is not valid: ' + (e.reason || e.message), e.mark ? `Look at line ${e.mark.line + 1}.` : ''); }
    const base = docs.find(d => d && d.detection);
    if (!base) throw new RuleError('No "detection" section was found.', 'A Sigma rule needs title, logsource and detection.');
    rule.title = base.title || '';
    rule.meta = { id: base.id, status: base.status, description: base.description, level: base.level, tags: base.tags || [], falsepositives: base.falsepositives || [], author: base.author, references: base.references };
    logsource(rule, base.logsource);
    const { condition: c, timeframe, ...sels } = base.detection;
    if (!c) throw new RuleError('The "detection" section has no condition.', 'Add a line such as  condition: selection');
    rule.timeframe = timeframe;
    rule.cond = or([].concat(c).map(x => condition(rule, String(x), sels)));
    rule.fields = base.fields || [];
    const cor = docs.find(d => d && d.correlation);
    if (cor) {
      const k = cor.correlation, e = Object.entries(k.condition || {}).find(([o]) => ['gt', 'gte', 'lt', 'lte', 'eq'].includes(o));
      if ((k.type !== 'event_count' && k.type !== 'value_count') || !e) throw new RuleError(`Correlation type "${k.type}" is not supported by this app.`, 'Supported: event_count and value_count with gt, gte, lt, lte or eq.');
      rule.agg = { func: k.type === 'value_count' ? 'dc' : 'count', field: (k.condition || {}).field || null, by: [].concat(k['group-by'] || []), op: { gt: '>', gte: '>=', lt: '<', lte: '<=', eq: '=' }[e[0]], value: +e[1], window: k.timespan || null };
      if (cor.title) rule.title = cor.title;
    }
    if (docs.filter(d => d.detection).length > 1) note(rule, 'warn', 'The file holds more than one rule. Only the first one was converted.');
    return rule;
  }

  /* ---------- writing Sigma ---------- */
  const q = (v) => typeof v === 'number' ? String(v) : "'" + String(v).replace(/'/g, "''") + "'";
  const escW = (s) => String(s).replace(/\\\\+|\\(?=[*?])/g, m => m + m).replace(/[*?]/g, '\\$&');
  const SUF = { eq: '', contains: '|contains', startswith: '|startswith', endswith: '|endswith', re: '|re', cidr: '|cidr', gt: '|gt', gte: '|gte', lt: '|lt', lte: '|lte', wild: '' };
  function entry(n) { // -> [key, values]
    if (n.op === 'null') return [n.f, null];
    if (n.op === 'exists') return [n.f + '|exists', true];
    let mod = SUF[n.op], vals = n.v;
    if (n.op === 're' && vals.every(v => String(v).startsWith('(?i)'))) { mod = '|re|i'; vals = vals.map(v => v.slice(4)); }
    if (n.cs && !['re', 'gt', 'gte', 'lt', 'lte', 'cidr'].includes(n.op)) mod += '|cased';
    const plain = ['re', 'cidr', 'gt', 'gte', 'lt', 'lte', 'wild'].includes(n.op);
    return [n.f + mod, vals.map(v => typeof v === 'number' || (CF.fields.NUMERIC.has(n.f) && isNum(v)) ? Number(v) : plain ? (['gt', 'gte', 'lt', 'lte'].includes(n.op) ? Number(v) : n.op === 'wild' ? CF.model.wildStr(v, x => escW(x) + (/(^|[^\\])\\$/.test(x) ? '\\' : '')) : v) : escW(v))];
  }
  function asMap(n) { // node -> list of [key, vals] or null
    if (n.t === 'cmp') return [entry(n)];
    if (n.t !== 'and' || !n.k.every(x => x.t === 'cmp')) return null;
    const out = [];
    for (const x of n.k) {
      const [k, v] = entry(x), old = out.find(o => o[0] === k || o[0] === k + '|all');
      if (!old) out.push([k, v]);
      else if (Array.isArray(v) && v.length === 1 && Array.isArray(old[1]) && (old[1].length === 1 || old[0].endsWith('|all'))) { old[0] = k + '|all'; old[1].push(v[0]); }
      else return null;
    }
    return out;
  }
  function lines(map, ind) {
    return map.flatMap(([k, v]) => v === null ? [`${ind}${k}: null`] : v === true ? [`${ind}${k}: true`]
      : v.length === 1 ? [`${ind}${k}: ${q(v[0])}`] : [`${ind}${k}:`, ...v.map(x => `${ind}    - ${q(x)}`)]);
  }
  function emit(rule) {
    const out = [], sels = [], count = {};
    const add = (base, body) => { count[base] = (count[base] || 0) + 1; const s = { base, i: count[base], body }; sels.push(s); return s; };
    const nm = (s) => count[s.base] > 1 ? `${s.base}_${s.i}` : s.base;
    function build(n, base) { // returns function giving the condition text (names known at the end)
      if (n.t === 'not') { const f = build(n.k, 'filter'); return () => 'not ' + wrap(f(), n.k, f); }
      if (n.t === 'kw') { const s = add(base === 'filter' ? 'filter' : 'keywords', n.v.map(v => `        - ${q(v)}`)); return single(s); }
      const m = asMap(n);
      if (m) return single(add(base, lines(m, '        ')));
      if (n.t === 'or') {
        const maps = n.k.map(asMap);
        if (maps.every(Boolean)) return single(add(base, maps.flatMap(mm => lines(mm, '          ').map((l, i) => i ? l : '        - ' + l.trim()))));
        const fs = n.k.map(x => build(x, base));
        return () => fs.map((f, i) => wrap(f(), n.k[i], f)).join(' or ');
      }
      const flat = n.k.filter(x => x.t === 'cmp'), rest = n.k.filter(x => x.t !== 'cmp');
      let groups = [flat];
      if (flat.length && !asMap(and(flat))) groups = flat.map(x => [x]);
      const fs = [...groups.filter(g => g.length).map(g => build(and(g), base)), ...rest.map(x => build(x, base))];
      const nodes = [...groups.filter(g => g.length).map(g => g[0]), ...rest];
      return () => fs.map((f, i) => wrap(f(), nodes[i], f)).join(' and ');
    }
    function single(s) { const f = () => nm(s); f.single = true; return f; }
    const wrap = (txt, n, f) => f.single || n.t === 'not' ? txt : `(${txt})`;
    if (!rule.cond) throw new RuleError('There is nothing to search for in this query.');
    const f = build(rule.cond, 'selection'), cond = f();
    const m = rule.meta || {}, c = CF.fields.CATS[rule.category];
    const S = (s) => /^[A-Za-z][\w ,.()/-]*$/.test(s) && !/^(true|false|yes|no|null)$/i.test(s) ? s : q(s);
    out.push(`title: ${S(rule.title || 'My converted rule')}`);
    if (m.id) out.push(`id: ${m.id}`);
    if (rule.agg) out.push('name: base_event');
    out.push(`status: ${m.status || 'experimental'}`);
    if (m.description) out.push(`description: ${S(String(m.description).trim().replace(/\s+/g, ' '))}`);
    if (m.tags && m.tags.length) out.push('tags:', ...m.tags.map(t => '    - ' + t));
    out.push('logsource:');
    const cat = rule.category, prod = rule.product || (cat === 'linux_auth' ? 'linux' : cat === 'webserver' ? null : 'windows');
    if (cat === 'security' || cat === 'system') out.push('    product: windows', '    service: ' + cat);
    else if (cat === 'linux_auth') out.push('    product: linux', '    service: auth');
    else if (cat === 'webserver') out.push('    category: webserver');
    else if (c) out.push('    category: ' + cat, '    product: ' + prod);
    else { out.push('    product: windows  # check this: the log source could not be detected'); note(rule, 'warn', 'The log source could not be detected, so check the "logsource" section.'); }
    out.push('detection:');
    sels.forEach(s => out.push(`    ${nm(s)}:`, ...s.body));
    out.push(`    condition: ${cond}`);
    if (rule.fields && rule.fields.length) out.push('fields:', ...rule.fields.map(x => '    - ' + x));
    out.push('falsepositives:', ...(m.falsepositives && m.falsepositives.length ? m.falsepositives.map(x => '    - ' + S(String(x))) : ['    - Unknown']));
    out.push(`level: ${m.level || 'medium'}`);
    if (rule.agg) {
      const a = rule.agg;
      out.push('---', `title: ${S((rule.title || 'My converted rule') + ' (threshold)')}`, `status: ${m.status || 'experimental'}`, 'correlation:', `    type: ${a.func === 'dc' ? 'value_count' : 'event_count'}`, '    rules:', '        - base_event');
      if (a.by.length) out.push('    group-by:', ...a.by.map(b => '        - ' + b));
      out.push(`    timespan: ${a.window || '1h'}`, '    condition:', `        ${{ '>': 'gt', '>=': 'gte', '<': 'lt', '<=': 'lte', '=': 'eq' }[a.op]}: ${a.value}`);
      if (a.func === 'dc') out.push(`        field: ${a.field}`);
      out.push(`level: ${m.level || 'medium'}`);
      note(rule, 'info', 'Counting in Sigma lives in a second "correlation" document. It follows the "---" line.');
      if (!a.window) note(rule, 'warn', 'The original query has no time window. Sigma correlation needs one, so 1h was used. Change it to suit your search.');
    }
    return out.join('\n');
  }
  CF.sigma = { parse, emit };
})(globalThis);
