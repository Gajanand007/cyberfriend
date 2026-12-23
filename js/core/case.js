/* Timeline and incident notes */
(function (root) {
  const CF = root.CF;
  const pick = (o, ks) => { for (const k of ks) if (o[k] && o[k] !== '-') return String(o[k]); return ''; };
  /* one short line for an event */
  CF.brief = (raw, t) => {
    const e = CF.toEvents(raw)[0] || {}, id = pick(e, ['EventCode', 'EventID', 'event.code', 'winlog.event_id']);
    if (id && (raw[0] === '<' || raw[0] === '{' || /\n/.test(raw) || /EventCode=/.test(raw))) {
      const chan = pick(e, ['Channel', 'LogName', 'Provider', 'winlog.channel']), sys = /sysmon/i.test(raw), ev = CF.EVENTS.find(x => String(x.id) === id && (sys ? x.log === 'Sysmon' : x.log !== 'Sysmon')), f = /\n/.test(raw) && raw[0] !== '{' && raw[0] !== '<' ? ((CF.readFields(raw) || {}).rows || [{}])[0] : e;
      const bits = [['user', ['TargetUserName', 'Target_Account_Name', 'User', 'user.name', 'SubjectUserName']], ['from', ['IpAddress', 'Source_Network_Address', 'source.ip', 'SourceIp']], ['program', ['Image', 'NewProcessName', 'process.executable']], ['command', ['CommandLine', 'process.command_line']], ['to', ['DestinationIp', 'destination.ip']], ['name', ['QueryName', 'ServiceName', 'TaskName', 'TargetFilename', 'TargetObject']], ['computer', ['Computer', 'ComputerName', 'host.name']]].map(([n, k]) => [n, pick({ ...e, ...f }, k)]).filter(x => x[1]).map(([n, v]) => `${n} ${v}`);
      return `Event ${id}${ev ? ': ' + ev.name : ''}${bits.length ? ' (' + bits.join(', ') + ')' : chan ? ' (' + chan + ')' : ''}`;
    }
    let s = raw.split('\n')[0]; if (t) s = (s.slice(0, t.at) + s.slice(t.at + t.len)); return s.replace(/(^|\s)[\w@.-]+=(?=\s|$)/, '$1').replace(/\[\s*\]|"\s*"(?=\s|$)/g, ' ').replace(/^[\s,;|:\-]+/, '').replace(/\s+/g, ' ').trim();
  };
  /* sources: [{name, text, offset, dmy, year}] */
  CF.timeline = (sources) => {
    const items = [], missing = []; let vague = 0, guessed = 0;
    sources.forEach((s, si) => { let head = null; CF.splitEvents(s.text || '').slice(0, 5000).forEach((raw, i) => { if (/^#/.test(raw)) { if (/^#Fields:/.test(raw)) head = raw; return; } const t = CF.findTime(raw, { offset: s.offset, dmy: s.dmy, year: s.year }); if (!t) { missing.push({ src: si, raw }); return; } if (t.vague && !s.dmy) vague++; if (!t.zone) guessed++; items.push({ ms: t.ms, src: si, name: s.name, raw, text: CF.brief(raw, t), zone: t.zone, order: i }); }); });
    items.sort((a, b) => a.ms - b.ms || a.src - b.src || a.order - b.order); items.forEach((x, i) => { x.id = i; x.gap = i ? x.ms - items[i - 1].ms : 0; }); return { items, missing, vague, guessed };
  };
  const p2 = (n, w) => String(n).padStart(w || 2, '0');
  CF.showTime = (ms, offset, frac) => { const d = offset === null || offset === undefined ? new Date(ms - new Date(ms).getTimezoneOffset() * 6e4) : new Date(ms + offset * 6e4); return `${d.getUTCFullYear()}-${p2(d.getUTCMonth() + 1)}-${p2(d.getUTCDate())} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}${frac && ms % 1000 ? '.' + p2(((ms % 1000) + 1000) % 1000, 3) : ''}`; };
  CF.showGap = (ms) => { const s = Math.round(ms / 1000); return s < 60 ? `${s} s` : s < 3600 ? `${Math.floor(s / 60)} min ${s % 60} s` : s < 86400 ? `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min` : `${Math.floor(s / 86400)} d ${Math.floor(s % 86400 / 3600)} h`; };
  CF.zoneName = (o) => { if (o === null || o === undefined) o = -new Date().getTimezoneOffset(); return o === 0 ? 'UTC' : `UTC${o < 0 ? '-' : '+'}${p2(Math.floor(Math.abs(o) / 60))}:${p2(Math.abs(o) % 60)}`; };

  /* ---------- notes ---------- */
  CF.VERDICTS = { open: 'Still investigating', tp: 'True positive (a real attack)', btp: 'Benign true positive (real, but allowed activity)', fp: 'False positive (the rule was wrong)', unknown: 'Not enough evidence' };
  /* make addresses safe to paste, but leave names such as asha.rao alone */
  const TLD = /\.(?:com|net|org|info|biz|io|in|co|uk|us|de|fr|nl|ru|cn|br|eu|au|ca|jp|top|xyz|site|online|shop|club|live|app|dev|cloud|link|click|icu|cc|me|tv|ws|su|pw|tk|ml|ga|cf|gq|zip|mov|example|test|gov|edu)$/i;
  const safe = (s) => s.replace(/\bhttps?:\/\/[^\s"'<>]+|[^\s"'<>,;()]+/gi, w => /^https?:/i.test(w) || /@/.test(w) || /\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(w) || TLD.test(w.replace(/[\/:?#].*$|[.:]+$/g, '')) ? CF.defang(w) : w);
  CF.noteIocs = (n) => { const own = (n.own || []).map(d => CF.regDomain(d)), mine = (d) => own.includes(CF.regDomain(d)) || !!CF.brandOf(d); const t = [n.found, n.ips, n.hosts, n.what].join('\n'); return CF.iocs(t || '').map(([k, v]) => [k, (k === 'Domains' ? v.filter(d => TLD.test(d) && !mine(d)) : k === 'IP addresses' ? v.filter(x => !CF.privateHost(x)) : k === 'Email addresses' ? v.filter(x => !mine(x.split('@')[1])) : k === 'Files' ? v.filter(x => !/\.(?:php|js)$/i.test(x) && !/^(?:powershell|cmd|explorer|svchost|rundll32|lsass|services|winword|excel|outlook|chrome|msedge)\.exe$/i.test(x)) : v).slice(0, 50)]).filter(x => x[1].length); };
  const lines = (s) => (s || '').split('\n').map(x => x.trim().replace(/^[-*\u2022]\s*/, '')).filter(Boolean), bul = (s) => lines(s).map(x => '- ' + x).join('\n'), one = (s) => lines(s).join(', '), def = (s) => safe(s || '');
  CF.NOTE_KINDS = { ticket: 'Ticket note', escalate: 'Escalation message', close: 'Closing note', handover: 'Shift handover' };
  CF.noteGaps = (n, kind) => [[!n.alert, 'the alert name'], [!n.when, 'the time'], [!(n.users || n.hosts || n.ips), 'who or what is affected'], [!n.what, 'what happened'], [!n.checked, 'what you checked'], [kind === 'close' && (!n.verdict || n.verdict === 'open'), 'the result (true or false positive)'], [kind === 'close' && !n.why, 'the reason for the result'], [kind === 'escalate' && !n.next, 'what you need from them'], [kind === 'handover' && !n.next, 'the next step']].filter(x => x[0]).map(x => x[1]);
  CF.writeNote = (n, kind) => {
    const out = [], sec = (t, b) => { if (b && b.trim()) out.push(`${t}\n${b.trim()}`); }, row = (t, v) => v && v.trim() ? `${t}: ${v.trim()}` : null, top = (...r) => { const x = r.filter(Boolean); if (x.length) out.push(x.join('\n')); }, io = CF.noteIocs(n), iocs = io.map(([k, v]) => `${k}: ${v.map(x => k === 'Files' ? x : CF.defang(x)).join(', ')}`).join('\n'), verdict = n.verdict ? CF.VERDICTS[n.verdict] : '', sev = n.sev || '';
    if (kind === 'escalate') {
      out.push(`Subject: ${[sev && `[${sev}]`, n.alert || 'Security alert', one(n.hosts) || one(n.users)].filter(Boolean).join(' ')}`, 'Hello,'); sec('What happened', def(n.what)); top(row('Time', n.when), row('Severity', sev), row('Ticket', n.ticket), row('Users', one(n.users)), row('Computers', one(n.hosts)), row('Addresses', def(one(n.ips)))); sec('What I found', bul(def(n.found))); sec('What I checked', bul(def(n.checked))); sec('Already done', bul(def(n.done)) || '- Nothing yet'); sec('What I need from you', bul(def(n.next))); sec('Indicators (made safe, so nobody can click them)', iocs); out.push(['Thank you', n.by].filter(Boolean).join(',\n'));
    } else if (kind === 'close') {
      top(`Closed: ${n.alert || 'Alert'}`, row('Result', verdict), row('Time of the alert', n.when), row('Ticket', n.ticket), row('Users', one(n.users)), row('Computers', one(n.hosts)), row('Addresses', def(one(n.ips)))); sec('What happened', def(n.what)); sec('Why I chose this result', def(n.why)); sec('What I checked', bul(def(n.checked))); sec('What was done', bul(def(n.done))); sec(n.verdict === 'fp' ? 'Idea to improve the rule' : 'Follow-up', bul(def(n.next))); top(row('Analyst', n.by));
    } else if (kind === 'handover') {
      top(`Handover: ${n.alert || 'Alert'}${sev ? ` (${sev})` : ''}`, row('Status', verdict || CF.VERDICTS.open), row('Ticket', n.ticket), row('Time of the alert', n.when), row('Affected', [one(n.users), one(n.hosts), def(one(n.ips))].filter(Boolean).join(', '))); sec('In short', def(n.what)); sec('Already checked', bul(def(n.checked))); sec('Already done', bul(def(n.done))); sec('Next step', bul(def(n.next))); top(row('From', n.by));
    } else {
      top(n.alert || 'Security alert', row('Time', n.when), row('Severity', sev), row('Ticket', n.ticket), row('Status', verdict || CF.VERDICTS.open), row('Analyst', n.by)); sec('Summary', def(n.what)); top(row('Users', one(n.users)), row('Computers', one(n.hosts)), row('Addresses', def(one(n.ips)))); sec('Checks', bul(def(n.checked))); sec('Findings', bul(def(n.found))); sec('Indicators (made safe, so nobody can click them)', iocs); sec('Reason for the result', def(n.why)); sec('Actions taken', bul(def(n.done))); sec('Next steps', bul(def(n.next)));
    }
    return out.join('\n\n');
  };
})(globalThis);
