/* Run a rule against sample events, explain it in English, and suggest ATT&CK techniques */
(function (root) {
  const CF = root.CF;
  const { wildToRegex, wildStr, walk, secs } = CF.model;

  /* ---------- does it fire? ---------- */
  function toRe(p) { let f = 's'; p = String(p); if (/^\(\?i\)/.test(p)) { p = p.slice(4); f += 'i'; } return new RegExp(p.replace(/\(\?P</g, '(?<'), f); }
  const ip = (s) => { const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(s); return m ? ((+m[1] << 24) | (+m[2] << 16) | (+m[3] << 8) | +m[4]) >>> 0 : null; };
  function inCidr(a, c) { const [n, b] = c.split('/'), x = ip(a), y = ip(n); if (x === null || y === null) return false; const m = +b === 0 ? 0 : (0xffffffff << (32 - +b)) >>> 0; return ((x & m) >>> 0) === ((y & m) >>> 0); }
  function test(n, ev) {
    if (!n) return false;
    if (n.t === 'and') return n.k.every(x => test(x, ev));
    if (n.t === 'or') return n.k.some(x => test(x, ev));
    if (n.t === 'not') return !test(n.k, ev);
    if (n.t === 'kw') { const all = Object.entries(ev).filter(([k]) => k === '_raw' || k[0] !== '_').map(([, v]) => v).join('\n').toLowerCase(); return n.v.some(v => new RegExp(v.split('*').map(CF.model.reEsc).join('[^\\n]*'), 'i').test(all)); }
    const key = n.f in ev ? n.f : Object.keys(ev).find(k => k.toLowerCase() === n.f.toLowerCase()), raw = ev[key], has = raw !== undefined && raw !== null && raw !== '';
    if (n.op === 'exists') return has;
    if (n.op === 'null') return !has;
    if (raw === undefined || raw === null) return false;
    const a = n.cs ? String(raw) : String(raw).toLowerCase();
    return n.v.some(v => {
      const b = n.cs ? String(v) : String(v).toLowerCase();
      switch (n.op) {
        case 'eq': return a === b;
        case 'contains': return a.includes(b);
        case 'startswith': return a.startsWith(b);
        case 'endswith': return a.endsWith(b);
        case 're': return toRe(v).test(String(raw));
        case 'wild': return new RegExp('^' + wildToRegex(v) + '$', n.cs ? 's' : 'si').test(String(raw));
        case 'cidr': return inCidr(String(raw), v);
        case 'gt': return +raw > v; case 'gte': return +raw >= v; case 'lt': return +raw < v; case 'lte': return +raw <= v;
      }
      return false;
    });
  }
  /* returns the ids of the events that make the rule fire, and the groups if it counts */
  CF.runRule = (rule, events) => {
    // fields made by rex and eval, worked out for each event
    if ((rule.derive || []).length) events = events.map(e => { const x = { _raw: Object.entries(e).filter(([k]) => k[0] !== '_').map(([, v]) => v).join(' '), ...e }; rule.derive.forEach(d => { if (d.ast) { let v = null; v = CF.spl.run(d.ast, x); if (v !== null && v !== undefined) x[d.name] = v; } else { const t = { ...x }; CF.spl.runRex({ field: d.field, max: 1, re: d.re, names: [d.g] }, t); if (t[d.g] !== undefined && t[d.g] !== x[d.g]) x[d.name] = t[d.g]; } }); Object.defineProperty(x, '_from', { value: e }); return x; });
    const r = runOn(rule, events); if ((rule.derive || []).length) r.hits = r.hits.map(e => e._from); return r;
  };
  const runOn = (rule, events) => {
    const hits = events.filter(e => test(rule.cond, e));
    if (!rule.agg) return { hits, fired: hits.length > 0 };
    const a = rule.agg, win = secs(a.window), groups = {};
    hits.forEach(e => { const k = a.by.map(b => e[b] === undefined ? '-' : e[b]).join(' / ') || 'all events'; (groups[k] = groups[k] || []).push(e); });
    const cmp = (n) => ({ '>': n > a.value, '>=': n >= a.value, '<': n < a.value, '<=': n <= a.value, '=': n === a.value })[a.op];
    const size = (l) => a.func === 'dc' ? new Set(l.map(e => e[a.field])).size : l.length;
    const out = Object.entries(groups).map(([key, l]) => {
      let best = l;
      if (win) { best = []; const at = (e) => Date.parse(e._time) / 1000; l.forEach(s => { const w = l.filter(e => at(e) >= at(s) && at(e) < at(s) + win); if (size(w) > size(best)) best = w; }); }
      return { key, n: size(best), events: best, fired: cmp(size(best)) };
    });
    return { hits: out.filter(g => g.fired).flatMap(g => g.events), groups: out, fired: out.some(g => g.fired) };
  };
  CF.testEvent = test;

  /* ---------- the logic in plain English ---------- */
  const OPS = { eq: 'is', contains: 'contains', startswith: 'starts with', endswith: 'ends with', re: 'matches the regex', cidr: 'is in the network range', wild: 'fits the pattern', gt: 'is more than', gte: 'is at least', lt: 'is less than', lte: 'is at most' };
  const MEAN = {
    Image: 'the program that ran (full path)', OriginalFileName: "the program's original name, which stays the same if an attacker renames the file", CommandLine: 'the full command that was typed', ParentImage: 'the program that started it', ParentCommandLine: 'the command line of the program that started it', User: 'the account', TargetUserName: 'the account being signed in to or changed', SubjectUserName: 'the account that did the action', IpAddress: 'the address the sign-in came from', LogonType: 'how the person signed in (2 = at the keyboard, 3 = over the network, 10 = Remote Desktop)', EventID: 'the Windows event number', TargetFilename: 'the file that was created', TargetObject: 'the registry key', Details: 'the value written to the registry', DestinationIp: 'the address being contacted', DestinationPort: 'the port being contacted', DestinationHostname: 'the host name being contacted', QueryName: 'the domain being looked up', ScriptBlockText: 'the PowerShell code that ran', ImageLoaded: 'the DLL that was loaded', IntegrityLevel: 'the privilege level of the process', TicketEncryptionType: 'the Kerberos encryption used', 'cs-uri-query': 'the part of the web address after ?', 'c-uri': 'the requested web address', 'cs-user-agent': 'the browser or tool that made the request', 'sc-status': 'the HTTP response code', 'c-ip': "the visitor's address"
  };
  const EID = { 1102: 'the audit log was cleared', 4624: 'a successful sign-in', 4625: 'a failed sign-in', 4634: 'a sign-out', 4648: 'a sign-in using explicit credentials', 4672: 'special privileges given at sign-in', 4688: 'a new process', 4697: 'a service was installed', 4698: 'a scheduled task was created', 4702: 'a scheduled task was changed', 4720: 'a user account was created', 4722: 'a user account was enabled', 4724: 'a password reset attempt', 4726: 'a user account was deleted', 4728: 'a member was added to a global security group', 4732: 'a member was added to a local security group', 4740: 'an account was locked out', 4756: 'a member was added to a universal security group', 4768: 'a Kerberos ticket (TGT) was requested', 4769: 'a Kerberos service ticket was requested', 4771: 'Kerberos pre-authentication failed', 4776: 'an NTLM credential check', 5140: 'a network share was accessed', 7045: 'a new service was installed', 4104: 'a PowerShell script block' };
  function say(n) {
    if (n.t === 'kw') return `the event text contains ${n.v.map(v => `"${v}"`).join(' or ')}`;
    if (n.op === 'exists') return `${n.f} has a value`;
    if (n.op === 'null') return `${n.f} is empty`;
    const v = n.v.map(x => n.op === 'wild' ? wildStr(x) : x).map(x => typeof x === 'number' ? x : `"${x}"`);
    const ev = n.f === 'EventID' && n.v.length === 1 && EID[n.v[0]];
    return `${n.f} ${OPS[n.op]} ${v.length > 1 ? 'any of ' : ''}${v.join(', ')}${ev ? ` (${ev})` : ''}${n.cs && n.op !== 're' ? ' (upper and lower case must match)' : ''}`;
  }
  function tree(n) {
    if (n.t === 'and' || n.t === 'or') return { head: n.t === 'and' ? 'All of these are true:' : 'At least one of these is true:', kids: n.k.map(tree) };
    if (n.t === 'not') return n.k.k ? { head: 'But not when:', kids: [tree(n.k)] } : { text: 'NOT: ' + say(n.k) };
    return { text: say(n), mean: n.t === 'cmp' ? MEAN[n.f] : null };
  }
  function aggText(a) {
    const o = { '>': 'more than', '>=': 'at least', '<': 'fewer than', '<=': 'at most', '=': 'exactly' }[a.op];
    return `Then ${a.func === 'dc' ? `count how many different ${a.field} values appear` : 'count the matching events'}${a.by.length ? ' for each ' + a.by.join(' + ') : ''}, and alert when there are ${o} ${a.value}${a.window ? ` within ${a.window}` : ''}.`;
  }

  /* ---------- the source, step by step ---------- */
  const STEP = {
    spl: {
      search: 'Keep only events that match. A space between two conditions means AND.', where: 'Filter with an expression. Unlike search, text comparison with = is case-sensitive here.', regex: 'Keep events where the field matches this regular expression.', rex: 'Pull a new field out of the text with a regex. The name comes from (?<name>...).',
      stats: 'Group and calculate. This turns many events into a summary table, and only the fields named here survive.', eventstats: 'Calculate like stats, but add the result to every event instead of replacing them.', streamstats: 'Calculate a running total, event by event.', bin: 'Round the time into equal blocks, so counting happens per block.', bucket: 'Same as bin: round the time into equal blocks.', table: 'Show only these columns.', fields: 'Keep or remove fields. It also makes the search faster.', eval: 'Create or change a field.', sort: 'Order the results. A minus sign means largest first.', head: 'Keep the first results only.', dedup: 'Keep one event for each different value.', rename: 'Give a field a new name.', lookup: 'Add information from a lookup table.', timechart: 'Count over time, ready for a chart.', transaction: 'Join related events into one.', top: 'Show the most common values.', rare: 'Show the least common values, which is useful for spotting odd things.'
    },
    kql: {
      where: 'Keep only rows that match. Several where lines act like AND.', filter: 'Same as where.', summarize: 'Group and calculate, like stats in Splunk.', project: 'Choose the columns to show.', extend: 'Create a new column.', order: 'Sort the results.', sort: 'Sort the results.', take: 'Show a few rows, in no fixed order.', limit: 'Same as take.', top: 'Sort and keep the first rows.', distinct: 'Show each different combination once.', join: 'Combine with another table on a matching column.', parse: 'Pull fields out of text by its shape.', 'mv-expand': 'Turn a list into one row per item.', render: 'Draw a chart.'
    }
  };
  const SIGMA = {
    title: 'A short name for the rule.', id: 'A unique ID (UUID) so the rule can be tracked.', status: 'How mature the rule is: experimental, test or stable.', name: 'A short name that a correlation rule can refer to.', description: 'What the rule finds and why it matters.', references: 'Links to the research behind the rule.', author: 'Who wrote it.', date: 'When it was written.', modified: 'When it last changed.', tags: 'Labels, usually MITRE ATT&CK tactics and techniques.', logsource: 'Which logs to search. The converter uses this to pick the right index or table.', category: 'The type of event, such as process_creation.', product: 'The system that made the log, such as windows or linux.', service: 'The specific log, such as security or sshd.', definition: 'Setup that is needed before these logs exist.', detection: 'The heart of the rule: what to look for.', condition: 'How the selections combine to make an alert.', timeframe: 'The time window for counting (older style).', falsepositives: 'Normal activity that can also trigger the rule.', level: 'How serious an alert is: informational, low, medium, high or critical.', fields: 'Useful fields to look at when investigating.', correlation: 'Counts or links events found by another rule.', type: 'The kind of correlation, such as event_count.', rules: 'Which rules feed this correlation.', 'group-by': 'Count separately for each value of these fields.', timespan: 'The time window for the count.'
  };
  const MOD = { contains: 'appears anywhere in the field', startswith: 'is at the start of the field', endswith: 'is at the end of the field', all: 'every value in the list must match, not just one', re: 'the value is a regular expression', cidr: 'the value is a network range', cased: 'upper and lower case must match', base64: 'look for the Base64 form of the value', base64offset: 'look for the Base64 form at any of three positions', wide: 'the text is UTF-16, as PowerShell uses', windash: 'match both - and / before an option', exists: 'the field must exist', gt: 'more than', gte: 'at least', lt: 'less than', lte: 'at most' };

  /* say what this exact rex or eval does */
  function stepDetail(cmd, p) {
    const body = p.slice(cmd.length).trim();
    try {
      if (cmd === 'eval') return CF.spl.parseEval(body).map(a => `Make ${a.name}: ${CF.spl.say(a.ast)}.`).join(' ');
      if (cmd === 'rex') { const r = CF.spl.parseRex(body); if (r.sed) return `Change the text of ${r.field} with a find-and-replace pattern.`;
        const parts = CF.explainRegex(r.re), each = r.names.map(n => { const i = parts.findIndex(x => /saved as "(.*)"$/.exec(x.text)?.[1] === n); let j = i + 1; const w = []; while (j < parts.length && parts[j].depth > parts[i].depth) w.push(parts[j++]); return `${n} is ${w.map(x => `${x.code} (${x.text})`).join(', then ')}.`; });
        return `Pull ${r.names.join(', ')} out of ${r.field === '_raw' ? 'the raw log line' : r.field} with a regex. ${each.join(' ')}`; }
    } catch (e) { return `${STEP.spl[cmd]} This app could not read it: ${e.message}`; }
    return null;
  }

  CF.explainRule = (lang, text, rule) => {
    const steps = [];
    if (lang === 'sigma') {
      let inDet = 0;
      text.split('\n').forEach(l => {
        if (!l.trim() || /^\s*#/.test(l)) return;
        if (l.trim() === '---') { inDet = 0; return steps.push({ code: l, text: 'A new YAML document starts here in the same file.' }); }
        const m = /^(\s*)(-\s+)?([\w.|-]+)\s*:\s*(.*)$/.exec(l), ind = l.length - l.trimStart().length;
        if (ind === 0) inDet = /^detection:/.test(l) ? 1 : 0;
        if (!m) return steps.push({ code: l, text: inDet ? 'One value in the list. Any one of them can match, unless the field says |all.' : '' });
        const key = m[3], known = SIGMA[key];
        if (inDet && ind > 0 && key !== 'condition' && key !== 'timeframe') {
          if (!m[4] && ind <= 4 && !key.includes('|')) return steps.push({ code: l, text: `A selection named "${key}". ${/filter/i.test(key) ? 'A filter usually removes normal activity.' : 'All fields inside it must match.'}` });
          const [f, ...mods] = key.split('|');
          return steps.push({ code: l, text: [MEAN[f] ? `${f} is ${MEAN[f]}.` : f ? `Checks the field ${f}.` : 'Searches the whole event text.', ...mods.map(x => MOD[x] ? `|${x}: ${MOD[x]}.` : '')].join(' ') });
        }
        steps.push({ code: l, text: known || '' });
      });
    } else if (lang === 'eql') {
      const t = text.trim(), m = /^\s*(sequence[^[]*)/i.exec(t);
      if (m) steps.push({ code: m[1].trim(), text: 'Look for events in this order. "by" means they must share the same value, and maxspan is the longest time allowed between the first and last.' });
      const bits = m ? t.match(/\[(?:"(?:[^"\\]|\\.)*"|[^\]"])*\][^[]*/g) || [] : [t];
      bits.forEach((b, i) => { const c = /^\[?\s*("[^"]+"|\w+)\s+where/i.exec(b.trim()); steps.push({ code: b.trim(), text: `${m ? `Step ${i + 1}: ` : ''}look at ${c && c[1] !== 'any' ? c[1] + ' events' : 'any kind of event'} where the conditions are true.${/with runs/.test(b) ? ' "with runs" means it must repeat that many times.' : ''}${/ : /.test(b) ? ' The ":" operator ignores case and allows * wildcards, while "==" is exact.' : ''}` }); });
    } else {
      let depth = 0, q = null, cur = ''; const parts = [];
      for (let i = 0; i < text.length; i++) { const c = text[i]; if (q) { if (c === '\\' && !q.raw) { cur += c + (text[++i] || ''); continue; } if (c === q.c) q = null; } else if (c === '"' || (c === "'" && lang === 'kql')) q = { c, raw: text[i - 1] === '@' }; else if ('(['.includes(c)) depth++; else if (')]'.includes(c)) depth--; else if (c === '|' && !depth) { parts.push(cur); cur = ''; continue; } cur += c; }
      parts.push(cur);
      parts.forEach((p, i) => {
        p = p.trim(); if (!p) return;
        if (i === 0 && lang === 'kql') return steps.push({ code: p, text: `Start with the ${p.replace(/\/\/.*\n/g, '').trim()} table.` });
        const cmd = i === 0 ? 'search' : (/^[\w-]+/.exec(p) || [''])[0].toLowerCase();
        steps.push({ code: (i ? '| ' : '') + p, text: (lang === 'spl' && stepDetail(cmd, p)) || (STEP[lang][cmd] || `The ${cmd} command. This app has no note for it yet.`) + (i === 0 ? ' index, source and sourcetype choose which logs to read.' : '') });
      });
    }
    return { steps, logic: rule && rule.cond ? tree(rule.cond) : null, agg: rule && rule.agg ? aggText(rule.agg) : null, where: rule && rule.category ? CF.fields.CATS[rule.category].label : null };
  };

  /* ---------- ATT&CK ---------- */
  const T = `T1059.001|PowerShell|powershell|pwsh|scriptblock
T1027.010|Command Obfuscation|-enc|encodedcommand|frombase64
T1105|Ingress Tool Transfer|downloadstring|downloadfile|invoke-webrequest|urlcache|bitsadmin|curl |wget 
T1003.001|OS Credential Dumping: LSASS Memory|lsass|sekurlsa|mimikatz|comsvcs
T1003.002|OS Credential Dumping: SAM|hklm\\sam|\\config\\sam
T1003.003|OS Credential Dumping: NTDS|ntds.dit|ntdsutil
T1053.005|Scheduled Task|schtasks|4698
T1053.003|Cron|crontab|/etc/cron
T1543.003|Windows Service|7045|sc create|4697
T1547.001|Registry Run Keys / Startup Folder|currentversion\\run|\\startup\\
T1110|Brute Force|4625|failed password|4771
T1021.001|Remote Desktop Protocol|"3389"|mstsc
T1021.002|SMB/Windows Admin Shares|admin$|psexec|5140
T1070.001|Clear Windows Event Logs|1102|wevtutil
T1136.001|Create Local Account|4720|net user
T1098|Account Manipulation|4728|4732|4756
T1558.003|Kerberoasting|4769|0x17
T1218.005|Mshta|mshta
T1218.010|Regsvr32|regsvr32
T1218.011|Rundll32|rundll32
T1047|Windows Management Instrumentation|wmic|wmiprvse
T1490|Inhibit System Recovery|vssadmin|shadowcopy|bcdedit|wbadmin
T1566.001|Spearphishing Attachment|winword|excel.exe|outlook
T1190|Exploit Public-Facing Application|union select|../|etc/passwd|\${jndi
T1140|Deobfuscate/Decode Files or Information|certutil|-decode
T1087|Account Discovery|whoami|net group|net localgroup
T1562.001|Disable or Modify Tools|set-mppreference|disablerealtimemonitoring
T1071.004|DNS (command and control)|queryname`.split('\n').map(l => { const p = l.split('|'); return { id: p[0], name: p[1], k: p.slice(2) }; });
  const TECH = Object.fromEntries(T.map(t => [t.id, t.name]));
  CF.attack = (rule) => {
    const own = ((rule.meta && rule.meta.tags) || []).map(t => /^attack\.(t\d+(?:\.\d+)?)$/i.exec(t)).filter(Boolean).map(m => m[1].toUpperCase());
    const words = []; walk(rule.cond, n => { if (n.t === 'not') return; if (n.v && n.op !== 'exists' && n.op !== 'null') { words.push(...n.v.map(v => String(n.op === 'wild' ? wildStr(v) : v).toLowerCase())); if (n.f) words.push('"' + n.v[0] + '"', n.f.toLowerCase()); } });
    const hay = words.join('\n');
    const guess = T.filter(t => t.k.some(k => hay.includes(k)) && !own.includes(t.id));
    const link = (id) => 'https://attack.mitre.org/techniques/' + id.replace('.', '/') + '/';
    return [...own.map(id => ({ id, name: TECH[id] || 'Tagged in the rule', sure: true, url: link(id) })), ...guess.map(t => ({ id: t.id, name: t.name, sure: false, url: link(t.id) }))];
  };
  CF.EID = EID;
})(globalThis);
