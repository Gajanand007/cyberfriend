/* Run with:  node tests/run.js */
const CF = require('./load.js'), assert = require('assert');
let n = 0, bad = 0; const t = (name, fn) => { n++; try { fn(); } catch (e) { bad++; console.log('FAIL', name, '\n   ', e.message.split('\n').slice(0, 12).join('\n    '), e.hint || ''); } };
const at = async (name, fn) => { n++; try { await fn(); } catch (e) { bad++; console.log('FAIL', name, e.message); } };
const L = ['sigma', 'spl', 'kql', 'eql'], ids = (r) => r.hits.map(e => e._id).sort().join();
const allEvents = Object.values(CF.DATASETS);

// 1. every example converts to every language and still finds the same events after a round trip
CF.EXAMPLES.forEach(x => {
  t('detect ' + x.name, () => assert.equal(CF.detectLang(x.text), x.lang));
  if (/two steps/.test(x.name)) return t(x.name, () => assert.throws(() => CF.parseRule(x.lang, x.text), /different steps/));
  const r = CF.parseRule(x.lang, x.text);
  t('explain ' + x.name, () => { const e = CF.explainRule(x.lang, x.text, r); assert(e.steps.length && e.logic && e.where); });
  L.forEach(to => t(`${x.name} -> ${to}`, () => {
    const out = CF.convert(r, to), back = CF.parseRule(to, out.text);
    assert.equal(back.category, r.category);
    if (!(to === 'eql' && r.agg && r.agg.func === 'dc')) { assert.equal(!!back.agg, !!r.agg); allEvents.filter(d => d.category === r.category).forEach(d => assert.equal(ids(CF.runRule(back, d.events)), ids(CF.runRule(r, d.events)))); }
  }));
});
// 2. every practice answer is accepted, and the answers mean the same in each language
CF.PRACTICE.forEach(p => {
  if (p.kind === 'query') Object.entries(p.solution).forEach(([l, s]) => {
    const ev = CF.DATASETS[p.data].events, want = ev.filter(p.expect).map(e => e._id).sort().join();
    t(`practice ${p.id} ${l}`, () => { const r = CF.parseRule(l, s); assert.equal(ids(CF.runRule(r, ev)), want); assert(want); assert.equal(CF.detectLang(s), l);
      L.forEach(to => { if (to === 'eql' && r.agg) return; assert.equal(ids(CF.runRule(CF.parseRule(to, CF.convert(r, to).text), ev)), want, 'via ' + to); }); });
  });
  if (p.kind === 'regex') t('practice ' + p.id, () => { p.yes.forEach((s, i) => { const m = CF.matchSync(p.solution, '', s); assert(m.length, s); if (p.group) Object.entries(p.group).forEach(([g, v]) => assert.equal(m[0].named[g], v[i])); }); p.no.forEach(s => assert(!CF.matchSync(p.solution, '', s).length, s)); });
  if (p.kind === 'fix') t('practice ' + p.id, () => { const c = CF.checkFormat(p.text); assert(!c.ok && c.kind.includes(p.must)); });
  if (p.kind === 'spot') t('practice ' + p.id, () => { assert(p.text.split('\n').length >= p.answer); assert(CF.explainScript(p.lang, p.text).risks.some(r => r.line === p.answer), 'risk not flagged on the answer line'); });
  if (p.kind === 'quiz') t('practice ' + p.id, () => assert(p.options[p.answer]));
  t('id ' + p.id, () => assert.equal(CF.PRACTICE.filter(x => x.id === p.id).length, 1));
});
// 3. tricky parsing
t('SPL: OR before AND in search', () => { const c = CF.parseRule('spl', 'a=1 OR b=2 c=3').cond; assert.equal(c.t, 'and'); assert.equal(c.k[0].t, 'or'); });
t('SPL: AND before OR in where', () => assert.equal(CF.parseRule('spl', 'x=1 | where a=1 OR b=2 AND c=3').cond.k[1].t, 'or'));
t('Sigma: base64offset', () => { const c = CF.parseRule('sigma', "title: x\nlogsource: {category: process_creation, product: windows}\ndetection:\n  s:\n    CommandLine|base64offset|contains: 'http://'\n  condition: s").cond; assert.deepEqual(c.v, ['aHR0cDovL', 'h0dHA6Ly', 'odHRwOi8v']); });
t('Sigma: escaped wildcard is a real star', () => { const c = CF.parseRule('sigma', "title: x\nlogsource: {category: process_creation}\ndetection:\n  s:\n    CommandLine|contains: 'a\\*b'\n  condition: s").cond; assert.equal(c.v[0], 'a*b'); });
t('Sigma: 1 of / all of', () => { const c = CF.parseRule('sigma', 'title: x\nlogsource: {category: process_creation}\ndetection:\n  a_1:\n    User: x\n  a_2:\n    Image: y\n  f:\n    Computer: z\n  condition: 1 of a_* and not f').cond; assert.equal(c.t, 'and'); assert.equal(c.k[0].k.length, 2); });
t('KQL: verbatim strings and comments', () => { const c = CF.parseRule('kql', 'DeviceProcessEvents // all\n| where Timestamp > ago(1d) and FolderPath endswith @"\\a.exe" // http://x').cond; assert.equal(c.v[0], '\\a.exe'); });
t('KQL: has_any(dynamic([]))', () => assert.deepEqual(CF.parseRule('kql', 'DeviceProcessEvents | where ProcessCommandLine has_any (dynamic(["a","b"]))').cond.v, ['a', 'b']));
t('KQL: = gives a helpful error', () => assert.throws(() => CF.parseRule('kql', 'SecurityEvent | where EventID = 4625'), e => /== or =~/.test(e.hint)));
t('case-sensitive survives', () => { const r = CF.parseRule('kql', 'DeviceProcessEvents | where AccountName == "Bob"'); L.forEach(l => { const b = CF.parseRule(l, CF.convert(r, l).text); assert.equal(b.cond.cs, true, l); assert.equal(b.cond.v[0], 'Bob', l); }); });
['', '|', 'index=', 'title: x', 'SecurityEvent | where', 'process where', 'foo bar (', 'x where y', '"'].forEach(s => L.forEach(l => t(`bad input ${l} ${s}`, () => { try { CF.parseRule(l, s); } catch (e) { assert(e instanceof CF.model.RuleError, e.stack); } })));
// 4. scripts
CF.SCRIPT_EXAMPLES.forEach(x => t('script ' + x.name, () => { assert.equal(CF.detectScript(x.text), x.lang); const r = CF.explainScript(x.lang, x.text); const blank = r.lines.filter(l => !l.text.length).map(l => l.code); assert.equal(blank.length, 0, 'no note for: ' + blank.join(' // ')); assert.equal(r.risks.length > 0, !/normal|report|parser|count/.test(x.name), JSON.stringify(r.risks)); }));
CF.TASKS.forEach(k => Object.entries(k.code).forEach(([l, c]) => t(`task ${k.id} ${l}`, () => { assert.equal((c.match(/\{\{(\w+)\}\}/g) || []).filter(p => !(p.slice(2, -2) in k.params)).length, 0); CF.explainScript(l, c); })));
// 5. regex library compiles, decoders
CF.REGEX_LIB.forEach(r => t('regex ' + r.n, () => { CF.matchSync(r.p, '', 'x'); assert(CF.explainRegex(r.p).length); assert.equal(CF.explainRegex(r.p).map(x => x.code).join(''), r.p); }));
t('good files pass the checker', () => CF.EXAMPLES.filter(x => x.lang === 'sigma').forEach(x => { const c = CF.checkFormat(x.text); assert(c.ok, JSON.stringify(c)); }));
require('./soc.js')(CF, t, assert);
require('./malware.js')(CF, t, assert);
(async () => {
  for (const p of CF.PRACTICE.filter(p => p.kind === 'decode')) await at('practice ' + p.id, async () => { const r = await CF.peel(p.text); assert(p.answer.includes(r.final), r.final); });
  const c = require('crypto');
  for (const s of [0, 55, 56, 64, 119, 1000]) await at('hash ' + s, async () => { const b = c.randomBytes(s), h = await CF.hashAll(new Uint8Array(b)); Object.entries(h).forEach(([k, v]) => assert.equal(v, c.createHash(k.replace('-', '').toLowerCase()).update(b).digest('hex'), k)); });
  console.log(`${n - bad} of ${n} checks passed`); process.exit(bad ? 1 : 0);
})();
