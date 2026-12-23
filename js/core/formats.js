/* YAML and XML checking, with extra rules for Sigma, Wazuh and Sysmon files */
(function (root) {
  const CF = root.CF;
  const issue = (sev, line, text, fix) => ({ sev, line, text, fix });

  function yaml(text) {
    const out = [], lines = text.split('\n');
    lines.forEach((l, i) => { if (/^\s*\t/.test(l)) out.push(issue('error', i + 1, 'This line is indented with a tab.', 'YAML allows only spaces. Use 4 spaces for each level.')); });
    let docs = null;
    try { docs = root.jsyaml.loadAll(text); }
    catch (e) {
      const line = e.mark ? e.mark.line + 1 : null, r = e.reason || e.message;
      const say = { 'bad indentation of a mapping entry': ['The indentation is wrong, or a value has a ":" that needs quotes.', 'Line this key up with the ones beside it, or put the value in single quotes.'], 'bad indentation of a sequence entry': ['A list item is not lined up with the others.', 'Give every "- " in the list the same indentation.'], 'duplicated mapping key': ['The same key appears twice at this level.', 'Rename one, or join the values into a list.'], 'can not read a block mapping entry; a multiline key may not be an implicit key': ['A key has no ":" after it.', 'Write  key: value  with a space after the colon.'], 'unexpected end of the stream within a single quoted scalar': ['A single quote is never closed.', 'Add the missing quote at the end of the value.'], 'unexpected end of the stream within a double quoted scalar': ['A double quote is never closed.', 'Add the missing quote at the end of the value.'], 'unknown escape sequence': ['A backslash inside double quotes is read as a special character.', "Use single quotes for Windows paths, such as 'C:\\Windows'."], 'end of the stream or a document separator is expected': ['This line does not fit the structure above it.', 'Check its indentation.'] };
      const k = Object.keys(say).find(x => r.startsWith(x)); if (!out.some(x => x.line === line)) out.push(issue('error', line, k ? say[k][0] : r, k ? say[k][1] : 'Check this line and the one above it.'));
    }
    return { docs, out };
  }
  const at = (text, re) => { const i = text.split('\n').findIndex(l => re.test(l)); return i < 0 ? null : i + 1; };
  function sigma(text, docs, out) {
    const TAG = /^(attack\.(t\d{4}(\.\d{3})?|[gs]\d{4}|[a-z]+(?:[-_][a-z]+)*)|car\.\d{4}-\d{2}-\d{3}|cve\.\d{4}[-.]\d+|tlp\.\w+|detection\.[\w-]+|d3fend\.[\w-]+|stp\.\w+)$/;
    docs.filter(Boolean).forEach(d => {
      if (d.correlation) return;
      if (typeof d !== 'object' || Array.isArray(d)) return out.push(issue('error', 1, 'A Sigma rule must start with keys such as title: and detection:.'));
      ['title', 'logsource', 'detection'].forEach(k => { if (!d[k]) out.push(issue('error', null, `"${k}" is missing.`, `Every Sigma rule needs ${k}:`)); });
      if (d.title && String(d.title).length > 256) out.push(issue('warn', at(text, /^title:/), 'The title is longer than 256 characters.'));
      if (!d.id) out.push(issue('info', null, 'There is no id.', 'Shared rules need a UUID. In PowerShell, New-Guid makes one.'));
      else if (!/^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(d.id)) out.push(issue('error', at(text, /^id:/), 'The id is not a valid UUID.', 'It looks like 8-4-4-4-12 hex characters.'));
      if (d.status && !['stable', 'test', 'experimental', 'deprecated', 'unsupported'].includes(d.status)) out.push(issue('error', at(text, /^status:/), `"${d.status}" is not a valid status.`, 'Use stable, test, experimental, deprecated or unsupported.'));
      if (!d.level) out.push(issue('info', null, 'There is no level.', 'Add level: medium, or another level.'));
      else if (!['informational', 'low', 'medium', 'high', 'critical'].includes(d.level)) out.push(issue('error', at(text, /^level:/), `"${d.level}" is not a valid level.`, 'Use informational, low, medium, high or critical.'));
      if (!d.description) out.push(issue('info', null, 'There is no description.', 'Say what it finds and why it matters.'));
      [].concat(d.tags || []).forEach(t => { if (!TAG.test(t)) out.push(issue('warn', at(text, new RegExp(CF.model.reEsc(String(t)))), `The tag "${t}" does not look right.`, 'Tags are lower case, such as attack.t1059.001 or attack.execution.')); });
      if (d.logsource && !d.logsource.category && !d.logsource.product && !d.logsource.service) out.push(issue('error', at(text, /^logsource:/), 'logsource needs a category, product or service.'));
      if (d.detection) {
        const { condition, timeframe, ...sel } = d.detection;
        if (!condition) out.push(issue('error', at(text, /^detection:/), 'The detection has no condition.', 'Add  condition: selection'));
        else {
          const c = [].concat(condition).join(' ');
          Object.keys(sel).forEach(n => { const used = new RegExp('(^|[\\s(])' + CF.model.reEsc(n) + '($|[\\s)])').test(c) || /of them/.test(c) || (c.match(/of\s+(\S+\*)/g) || []).some(p => n.startsWith(p.replace(/of\s+/, '').replace('*', ''))); if (!used) out.push(issue('warn', at(text, new RegExp('^\\s+' + CF.model.reEsc(n) + ':')), `The selection "${n}" is never used in the condition.`)); });
          if (/\b(AND|OR|NOT)\b/.test(c)) out.push(issue('warn', at(text, /condition:/), 'Write and, or, not in lower case.'));
        }
        text.split('\n').forEach((l, i) => { if (/:\s*"[^"]*\\[^"\\][^"]*"/.test(l)) out.push(issue('warn', i + 1, 'A backslash inside double quotes can change the value.', 'Use single quotes for Windows paths.')); });
        if (!out.some(x => x.sev === 'error')) try { CF.sigma.parse(text); } catch (e) { out.push(issue('error', null, e.message, e.hint)); }
      }
    });
  }

  /* small XML reader that remembers line numbers */
  function xml(text) {
    const out = [], stack = [], rootEl = { name: '#root', attrs: {}, kids: [], text: '', line: 1 }; let i = 0, line = 1, cur = rootEl;
    const adv = (n) => { for (let k = 0; k < n; k++) if (text[i + k] === '\n') line++; i += n; };
    const err = (t, f, l) => { out.push(issue('error', l || line, t, f)); };
    const ent = (s) => { let m; const re = /&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-f]+);)/gi; while ((m = re.exec(s))) err('There is a bare & here.', 'Write &amp; instead.', line + (s.slice(0, m.index).match(/\n/g) || []).length); };
    while (i < text.length) {
      const r = text.slice(i); let m;
      if (r.startsWith('<!--')) { const e = r.indexOf('-->'); if (e < 0) { err('A comment is never closed.', 'Add --> at the end.'); break; } if (r.slice(4, e).includes('--')) err('"--" is not allowed inside a comment.'); adv(e + 3); }
      else if (r.startsWith('<![CDATA[')) { const e = r.indexOf(']]>'); if (e < 0) { err('A CDATA block is never closed.', 'Add ]]> at the end.'); break; } cur.text += r.slice(9, e); adv(e + 3); }
      else if (r.startsWith('<?')) { const e = r.indexOf('?>'); if (e < 0) { err('The <?xml line is never closed.', 'It must end with ?>'); break; } if (i > 0 && /^<\?xml\s/.test(r)) err('The <?xml ... ?> line must be the very first thing in the file.', 'Remove any blank line or space before it.'); adv(e + 2); }
      else if (/^<!DOCTYPE/i.test(r)) { const e = r.indexOf('>'); adv(e < 0 ? r.length : e + 1); }
      else if ((m = /^<\/([\w:.-]+)\s*>/.exec(r))) {
        if (!stack.length) { err(`</${m[1]}> closes something that was never opened.`); }
        else if (cur.name !== m[1]) {
          err(`<${cur.name}> from line ${cur.line} is closed with </${m[1]}>.`, cur.name.toLowerCase() === m[1].toLowerCase() ? 'XML is case-sensitive, so the names must match exactly.' : `Add </${cur.name}> first.`);
          const k = stack.map(x => x.name).lastIndexOf(m[1]); if (k > 0 || (k === 0 && stack[0].name === m[1])) { while (cur.name !== m[1]) cur = stack.pop(); cur = stack.pop() || rootEl; } else cur = stack.pop() || rootEl;
          adv(m[0].length); continue;
        } else cur = stack.pop();
        adv(m[0].length);
      } else if ((m = /^<([A-Za-z_][\w:.-]*)((?:\s+[^<>"']*(?:"[^"]*"|'[^']*')?)*?)\s*(\/?)>/.exec(r))) {
        const el = { name: m[1], attrs: {}, kids: [], text: '', line }; let a = m[2];
        const re = /\s*([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g; let x;
        while ((x = re.exec(a))) { if (x[1] in el.attrs) err(`The attribute ${x[1]} appears twice.`); el.attrs[x[1]] = x[2] !== undefined ? x[2] : x[3]; ent(el.attrs[x[1]]); }
        const left = a.replace(re, '').trim(); if (left) err(`Could not read this part of <${m[1]}>: ${left.slice(0, 30)}`, 'Attributes look like  name="value"  with quotes.');
        cur.kids.push(el); adv(m[0].length); if (!m[3]) { stack.push(cur); cur = el; }
      } else if (r[0] === '<') { err('A tag is not finished, or a bare < is used in text.', 'Close the tag with >, check its quotes, or write &lt; for a real <.'); const e = r.slice(1).search(/[<>]/); adv(e < 0 ? r.length : r[e + 1] === '>' ? e + 2 : e + 1); }
      else { const e = r.indexOf('<'), t = e < 0 ? r : r.slice(0, e); ent(t); if (cur === rootEl && t.trim()) err('There is text outside the main tag.'); cur.text += t; adv(t.length); }
    }
    while (cur !== rootEl) { err(`<${cur.name}> is never closed.`, `Add </${cur.name}>`, cur.line); cur = stack.pop() || rootEl; }
    if (!rootEl.kids.length && !out.length) err('No XML tags were found.');
    return { root: rootEl, out };
  }
  const each = (el, fn, up) => { fn(el, up); el.kids.forEach(k => each(k, fn, el)); };
  function wazuh(tree, out) {
    const ids = {};
    each(tree, (e, up) => {
      if (e.name === 'group' && up.name === '#root' && !e.attrs.name) out.push(issue('error', e.line, '<group> needs a name.', '<group name="local,">'));
      if (e.name !== 'rule') return;
      const id = e.attrs.id, lv = e.attrs.level;
      if (!id) out.push(issue('error', e.line, 'The rule has no id.', 'Use a number from 100000 to 120000 for your own rules.'));
      else { if (ids[id] && e.attrs.overwrite !== 'yes') out.push(issue('error', e.line, `Rule id ${id} is already used on line ${ids[id]}.`)); ids[id] = e.line; if (!/^\d+$/.test(id)) out.push(issue('error', e.line, 'The rule id must be a number.')); else if ((+id < 100000 || +id > 120000) && e.attrs.overwrite !== 'yes') out.push(issue('warn', e.line, `Rule id ${id} is outside the range for your own rules.`, 'Use 100000 to 120000, so updates do not clash with it.')); }
      if (lv === undefined) out.push(issue('error', e.line, 'The rule has no level.', 'Add level="0" to "16".')); else if (!/^\d+$/.test(lv) || +lv > 16) out.push(issue('error', e.line, `Level "${lv}" is not valid.`, 'Levels go from 0 (ignore) to 16 (most severe).'));
      if (!e.kids.some(k => k.name === 'description')) out.push(issue('error', e.line, 'The rule has no <description>.', 'It is the text people see in the alert.'));
      if (e.attrs.frequency && !e.attrs.timeframe) out.push(issue('error', e.line, 'frequency is set without a timeframe.', 'Add timeframe="120" (seconds).'));
      if (e.attrs.frequency && !e.kids.some(k => /^if_matched_/.test(k.name))) out.push(issue('warn', e.line, 'frequency only works with <if_matched_sid> or <if_matched_group>.'));
      if (!e.kids.some(k => /^(if_|match|regex|decoded_as|field|srcip|dstip|user|program_name|category|url|id|hostname|location|action|status|data|extra_data|system_name|protocol|srcport|dstport|time|weekday)/.test(k.name))) out.push(issue('warn', e.line, 'The rule has no condition, so it could match far too much.', 'Add <if_sid>, <match> or <field>.'));
    });
  }
  const SYSMON = ['ProcessCreate', 'FileCreateTime', 'NetworkConnect', 'ProcessTerminate', 'DriverLoad', 'ImageLoad', 'CreateRemoteThread', 'RawAccessRead', 'ProcessAccess', 'FileCreate', 'RegistryEvent', 'FileCreateStreamHash', 'PipeEvent', 'WmiEvent', 'DnsQuery', 'FileDelete', 'ClipboardChange', 'ProcessTampering', 'FileDeleteDetected', 'FileBlockExecutable', 'FileBlockShredding', 'FileExecutableDetected'];
  const COND = ['is', 'is any', 'is not', 'contains', 'contains any', 'contains all', 'excludes', 'excludes any', 'excludes all', 'begin with', 'not begin with', 'end with', 'not end with', 'less than', 'more than', 'image'];
  function sysmon(tree, out) {
    const top = tree.kids[0];
    if (!top.attrs.schemaversion) out.push(issue('error', top.line, '<Sysmon> needs a schemaversion.', 'Run  sysmon -s  to see the version for your Sysmon.'));
    if (!top.kids.some(k => k.name === 'EventFiltering')) out.push(issue('error', top.line, 'There is no <EventFiltering> section.'));
    each(top, (e, up) => {
      if (up && (up.name === 'EventFiltering' || up.name === 'RuleGroup') && e.name !== 'RuleGroup') {
        if (!SYSMON.includes(e.name)) { const near = SYSMON.find(s => s.toLowerCase() === e.name.toLowerCase()); out.push(issue('error', e.line, `<${e.name}> is not a Sysmon event type.`, near ? `Write it as <${near}>.` : 'Examples: ProcessCreate, NetworkConnect, FileCreate, DnsQuery.')); }
        if (!/^(include|exclude)$/.test(e.attrs.onmatch || '')) out.push(issue('error', e.line, `<${e.name}> needs onmatch="include" or onmatch="exclude".`));
        else if (e.attrs.onmatch === 'exclude' && !e.kids.length) out.push(issue('info', e.line, `An empty "exclude" logs every ${e.name} event.`, 'This is allowed, but it can create a lot of data.'));
        else if (e.attrs.onmatch === 'include' && !e.kids.length) out.push(issue('info', e.line, `An empty "include" logs no ${e.name} events at all.`));
      }
      if (e.name === 'RuleGroup' && e.attrs.groupRelation && !/^(and|or)$/.test(e.attrs.groupRelation)) out.push(issue('error', e.line, 'groupRelation must be "and" or "or".'));
      if (e.attrs.condition !== undefined && !COND.includes(e.attrs.condition)) out.push(issue('error', e.line, `"${e.attrs.condition}" is not a Sysmon condition.`, /start/.test(e.attrs.condition) ? 'Sysmon says "begin with".' : /end/.test(e.attrs.condition) ? 'Sysmon says "end with".' : 'Use one of: ' + COND.join(', ') + '.'));
    });
  }
  CF.checkFormat = (text) => {
    text = text.replace(/\r\n/g, '\n');
    if (!text.trim()) return null;
    let kind, out;
    if (/^\s*</.test(text)) {
      const x = xml(text); out = x.out; kind = 'XML';
      const t = x.root.kids[0];
      if (t && t.name === 'Sysmon') { kind = 'Sysmon config (XML)'; sysmon(x.root, out); }
      else if (t && (t.name === 'group' || t.name === 'rule')) { kind = 'Wazuh rules (XML)'; wazuh(x.root, out); }
      if (!/Wazuh/.test(kind) && x.root.kids.length > 1) out.push(issue('error', x.root.kids[1].line, 'An XML file can have only one main tag.', 'Wrap everything in a single outer tag.'));
    } else {
      const y = yaml(text); out = y.out; kind = 'YAML';
      if (/^\s*(detection|logsource)\s*:/m.test(text)) { kind = 'Sigma rule (YAML)'; if (y.docs) sigma(text, y.docs, out); }
      else if (y.docs && y.docs.every(d => typeof d === 'string')) out.push(issue('warn', 1, 'This is valid YAML, but it is only plain text with no keys.'));
    }
    const rank = { error: 0, warn: 1, info: 2 };
    out.sort((a, b) => rank[a.sev] - rank[b.sev] || (a.line || 0) - (b.line || 0));
    return { kind, issues: out, ok: !out.some(x => x.sev === 'error') };
  };
})(globalThis);
