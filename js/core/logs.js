/* Reading raw logs: times, events, fields, and the rex that pulls a field out */
(function (root) {
  const CF = root.CF, esc = CF.model.reEsc;

  /* ---------- times ---------- */
  const MON = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 }, M = '(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*', HMS = '(\\d{1,2}):(\\d{2}):(\\d{2})(?:(?:\\.(?=\\d)|,(?=\\d{3}(?![\\d.,])))(\\d{1,9}))?', Z = '(Z\\b|UTC\\b|GMT\\b|[+-]\\d{2}:?\\d{2}(?!\\d))';
  const frac = (f) => f ? Math.floor(+('0.' + f) * 1000) : 0;
  const TIMES = [
    { kind: 'ISO', re: new RegExp(`(?<!\\d)(\\d{4})[-/](\\d{2})[-/](\\d{2})(?:[T ]|\\s+|"?,?\\s*time="?)${HMS}\\s?${Z}?`, 'i'), get: m => [+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6], frac(m[7]), m[8]] },
    { kind: 'web server', re: new RegExp(`(?<!\\d)(\\d{1,2})/${M}/(\\d{4}):${HMS}\\s?${Z}?`, 'i'), get: m => [+m[3], MON[m[2].slice(0, 3).toLowerCase()], +m[1], +m[4], +m[5], +m[6], frac(m[7]), m[8]] },
    { kind: 'email', re: new RegExp(`(?<!\\d)(\\d{1,2})[ -]${M}[ -](\\d{4})\\s+${HMS}\\s?${Z}?`, 'i'), get: m => [+m[3], MON[m[2].slice(0, 3).toLowerCase()], +m[1], +m[4], +m[5], +m[6], frac(m[7]), m[8]] },
    { kind: 'syslog', re: new RegExp(`\\b${M}\\s+(\\d{1,2})(?:,?\\s+(\\d{4}))?\\s+${HMS}(?:\\s+(\\d{4}))?`, 'i'), get: (m, o) => [+(m[3] || m[8] || o.year), MON[m[1].slice(0, 3).toLowerCase()], +m[2], +m[4], +m[5], +m[6], frac(m[7]), null], noYear: m => !m[3] && !m[8] },
    { kind: 'Windows', re: new RegExp(`(?<!\\d)(\\d{1,2})([/.-])(\\d{1,2})\\2(\\d{4}),?\\s+(\\d{1,2}):(\\d{2})(?::(\\d{2}))?(?:[.,](\\d{1,9}))?\\s*([AP]M\\b)?`, 'i'), get: (m, o) => { let h = +m[5]; if (m[9]) h = h % 12 + (/p/i.test(m[9]) ? 12 : 0); const dmy = +m[1] > 12 || (+m[3] <= 12 && (o.dmy || m[2] === '.')); return [+m[4], (dmy ? m[3] : m[1]) - 1, +(dmy ? m[1] : m[3]), h, +m[6], +(m[7] || 0), frac(m[8]), null]; }, vague: m => +m[1] <= 12 && +m[3] <= 12 && m[1] !== m[3] && m[2] !== '.' },
    { kind: 'epoch', re: /(?:^|time\w*"?\s*[=:]\s*"?|audit\()(1[4-9]\d{8}|2[01]\d{8})(?:\.(\d{1,9})|(\d{3}))?(?!\d)/i, epoch: m => +m[1] * 1000 + (m[3] ? +m[3] : frac(m[2])) }
  ];
  /* o: {offset: minutes east of UTC for times that name no zone (null = this computer), dmy, year} */
  CF.findTime = (s, o) => {
    const auto = !(o && o.year); o = { ...o, year: (o && o.year) || new Date().getFullYear() }; let best = null; s = s.slice(0, 2000);
    for (const t of TIMES) {
      const m = t.re.exec(s); if (!m || (best && best.at <= m.index)) continue; let ms, zone = false;
      if (t.epoch) { ms = t.epoch(m); zone = true; } else {
        const g = t.get(m, o), z = g[7]; if (g[1] < 0 || g[1] > 11 || g[2] < 1 || g[2] > 31 || g[3] > 23 || g[4] > 59 || g[5] > 60) continue; zone = !!z;
        const a = g.slice(0, 7); if (z) { const q = /([+-])(\d\d):?(\d\d)/.exec(z); ms = Date.UTC(...a) - (q ? (q[1] + '1') * (q[2] * 60 + +q[3]) * 6e4 : 0); } else ms = o.offset === null || o.offset === undefined ? new Date(...a).getTime() : Date.UTC(...a) - o.offset * 6e4;
      }
      if (isNaN(ms)) continue; if (auto && t.noYear && t.noYear(m) && ms > Date.now() + 864e5) { const d = new Date(ms); d.setFullYear(d.getFullYear() - 1); ms = +d; } const lead = t.epoch ? m[0].length - m[1].length - (m[2] ? m[2].length + 1 : 0) - (m[3] ? 3 : 0) : 0;
      best = { at: m.index + lead, len: m[0].trimEnd().length - lead, ms, zone, kind: t.kind, noYear: !!(t.noYear && t.noYear(m)), vague: !!(t.vague && t.vague(m)) };
    }
    return best;
  };

  /* ---------- fields that are already labelled ---------- */
  const KV = /(^|[\s,;|[({<>])([A-Za-z_][\w.\-]*)=("((?:[^"\\]|\\.)*)"|'([^']*)'|[^\s,;|"']+)/g;
  const kvList = (s) => [...s.matchAll(KV)].map(m => ({ k: m[2], v: m[4] ?? m[5] ?? m[3].replace(/[\])}>]+$/, ''), q: m[4] !== undefined ? '"' : m[5] !== undefined ? "'" : '' }));
  CF.readKv = (s) => { const o = {}; kvList(s).forEach(x => { if (!(x.k in o)) o[x.k] = x.v; }); return o; };
  CF.flatJson = (o, p, out) => { out = out || {}; if (o === null || typeof o !== 'object') return out; Object.entries(o).forEach(([k, v]) => { const n = Array.isArray(o) ? p : p ? p + '.' + k : k; if (Array.isArray(o) && !(v && typeof v === 'object')) { const key = p + '{}'; out[key] = out[key] === undefined ? v : [].concat(out[key], v); } else if (v && typeof v === 'object') CF.flatJson(v, Array.isArray(o) ? p + '{}' : n, out); else if (out[n] !== undefined) out[n] = [].concat(out[n], v); else out[n] = v; }); return out; };
  const xmlFields = (s) => { const o = {}, un = (x) => x.replace(/&(lt|gt|quot|apos|amp);/g, (m, n) => ({ lt: '<', gt: '>', quot: '"', apos: "'", amp: '&' }[n])); for (const m of s.matchAll(/<Data Name=['"]([^'"]+)['"]>([^<]*)</g)) o[m[1]] = un(m[2]); for (const m of s.matchAll(/<(EventID|Computer|Channel|Level|EventRecordID)\b[^>]*>([^<]*)</g)) o[m[1]] = un(m[2]); let m = /<TimeCreated SystemTime=['"]([^'"]+)/.exec(s); if (m) o.SystemTime = m[1]; m = /<Provider Name=['"]([^'"]+)/.exec(s); if (m) o.Provider = m[1]; return o; };

  /* ---------- text -> events ---------- */
  function jsonObjects(t) { // objects one after another, on one line or many
    const out = []; let i = 0; while (i < t.length) { if (/[\s,\[\]]/.test(t[i])) { i++; continue; } if (t[i] !== '{') return null; let d = 0, q = false, j = i; for (; j < t.length; j++) { const c = t[j]; if (q) { if (c === '\\') j++; else if (c === '"') q = false; } else if (c === '"') q = true; else if (c === '{') d++; else if (c === '}' && !--d) break; } if (d) return null; const raw = t.slice(i, j + 1); try { JSON.parse(raw); } catch (e) { return null; } out.push(raw); i = j + 1; } return out.length ? out : null;
  }
  CF.splitEvents = (text) => {
    const t = text.replace(/\r\n?/g, '\n').trim(); if (!t) return [];
    if (/^[[{]/.test(t)) { const j = jsonObjects(t); if (j) return j; }
    if (/<Event[\s>]/.test(t) && /<\/Event>/.test(t)) return t.match(/<Event[\s>][\s\S]*?<\/Event>/g);
    const lines = t.split('\n'), full = lines.filter(l => l.trim()); if (full.length < 2) return full;
    const winKv = /^(LogName|EventCode)=/m.test(t) && /^Message=/m.test(t); const starts = (l) => { const x = CF.findTime(l); return x && x.at < 3; };
    if (winKv) { const out = []; lines.forEach((l, i) => { if (!out.length || (starts(l) && /^(LogName|SourceName)=/.test(lines[i + 1] || '')) || (/^LogName=/.test(l) && !starts(out[out.length - 1].split('\n').pop()))) out.push(l); else out[out.length - 1] += '\n' + l; }); return out.map(x => x.trim()); }
    const paras = t.split(/\n\s*\n/), labelled = full.filter(l => /^\s*[A-Z][\w ()\/-]{1,40}:(\s|$)/.test(l)).length; if (labelled > full.length * 0.6) { const out = []; paras.forEach(p => { if (!out.length || /^(Log Name|An account|A |The |Special |Process Create|Network connection)/.test(p) || starts(p)) out.push(p); else out[out.length - 1] += '\n\n' + p; }); return out.map(x => x.trim()); }
    if (starts(full[0]) && full.some(l => !starts(l) && /^\s+\S/.test(l))) { const out = []; full.forEach(l => { if (starts(l) || !/^\s/.test(l)) out.push(l); else out[out.length - 1] += '\n' + l; }); return out; }
    return full;
  };
  CF.toEvents = (text) => {
    const raw = CF.splitEvents(text).slice(0, 5000); let head = null;
    return raw.map(r => {
      if (/^#Fields:/.test(r)) head = r.slice(8).trim().split(/\s+/); if (/^#(Software|Version|Date|Fields|Remark):?/.test(r)) return null;
      const t = CF.findTime(r), e = { _raw: r }; if (t) e._time = t.ms / 1000; let f = {};
      if (r[0] === '{') { try { f = CF.flatJson(JSON.parse(r)); } catch (x) { /* not JSON */ } } else if (/^<Event/.test(r)) f = xmlFields(r); else if (head && r.split(' ').length === head.length) r.split(' ').forEach((v, i) => { f[head[i].replace(/[^\w]+/g, '_').replace(/^_|_$/g, '')] = v; }); else f = CF.readKv(r);
      Object.entries(f).forEach(([k, v]) => { if (k[0] !== '_' && v !== null) e[k] = v; }); return e;
    }).filter(Boolean);
  };

  /* ---------- one field: write the regex from a highlighted value ---------- */
  const clean = (n) => { n = String(n).trim().replace(/[^\w]+/g, '_').replace(/^_+|_+$/g, ''); return !n ? 'field' : /^\d/.test(n) ? 'f_' + n : n; }; CF.fieldName = clean;
  const IP = '\\d{1,3}(?:\\.\\d{1,3}){3}', first = (re, s) => { const m = re.exec(s); return m && m.groups ? { at: m.index + m[0].indexOf(Object.values(m.groups)[0], 0), v: Object.values(m.groups)[0], m } : null; };
  const posOf = (re, s) => { const r = new RegExp(re.source, re.flags.includes('d') ? re.flags : re.flags + 'd'), m = r.exec(s); if (!m) return null; const k = Object.keys(m.groups)[0]; return m.indices.groups[k] ? { s: m.indices.groups[k][0], e: m.indices.groups[k][1], v: m.groups[k] } : null; };
  function valueClass(v, next) {
    if (new RegExp(`^${IP}$`).test(v)) return [IP]; if (/^\d+$/.test(v)) return ['\\d+', '\\S+']; if (/^[0-9a-f]{32,64}$/i.test(v)) return [`[0-9A-Fa-f]{${v.length}}`];
    const n = next && next !== '\n' ? next : '', out = [];
    if (/\d/.test(v) && /^[\d\s:\/.,T-]+$/.test(v) && /[\s:\/-]/.test(v)) out.push(esc(v).replace(/\\\//g, '/').replace(/\d+/g, '\\d+').replace(/\s+/g, '\\s+'));
    if (/\s/.test(v)) { if (n && !/\s/.test(n) && !v.includes(n)) out.push(`[^${n === ']' || n === '\\' || n === '^' ? '\\' + n : n}\\r\\n]+`); else if (!n) out.push('.+'); out.push('.+?'); return out; }
    if (n && !/\s/.test(n) && !v.includes(n)) out.push(`[^${n === ']' || n === '\\' || n === '^' || n === '-' ? '\\' + n : n}\\s]+`); else if (/^\w+$/.test(v) && n && !/\s/.test(n)) out.push('\\w+'); out.push('\\S+'); return out;
  }
  const gen = (t) => /^\s+$/.test(t) ? '\\s+' : /^\d+$/.test(t) ? '\\d+' : esc(t).replace(/\\\//g, '/');
  CF.makeRex = (line, s, e, name, lines) => {
    while (s < e && /\s/.test(line[s])) s++; while (e > s && /\s/.test(line[e - 1])) e--; const v = line.slice(s, e); if (!v) return null; name = clean(name);
    const pre = line.slice(0, s), toks = pre.match(/\s+|\w+|[^\w\s]/g) || [], tail = line.slice(e), tries = [], add = (ctx) => valueClass(v, line[e]).forEach(c => { const end = c === '.+?' ? (tail ? gen((tail.match(/^(\s+\S+|\S+)/) || [' '])[0].replace(/^\s+/, ' ')).replace(/^ /, '\\s+') : '$') : ''; tries.push(ctx + `(?<${name}>${c})` + end); });
    if (!toks.length) add('^');
    for (let n = 1; n <= Math.min(toks.length, 14); n++) { const t = toks.slice(-n); if (/^\s+$/.test(t[0]) && n < toks.length) continue; const ctx = t.map(gen).join(''); if (/^(\\s\+|["'\[(<:]|\\[\[("])$/.test(ctx)) continue; add((/^\w/.test(t[0]) ? '\\b' : '') + ctx); }
    const words = pre.split(/\s+/).length - 1; if (words > 0 && words < 40 && /\s$/.test(pre)) add(`^(?:\\S+\\s+){${words}}`);
    let best = null; tries.forEach((p, i) => { let re; try { re = new RegExp(p, 'd'); } catch (x) { return; } const m = posOf(re, line); if (!m || m.s !== s || m.e !== e) return; const hits = lines.filter(l => re.test(l)).length, score = hits * 100 - i - (/^\^\(\?:/.test(p) ? 30 : 0) + (/[A-Za-z]{2}/.test(p.split('(?<')[0].replace(/\\[a-z]/g, '')) ? 12 : 0); if (!best || score > best.score) best = { re: p, score, hits }; });
    return best && { name, re: best.re, hits: best.hits };
  };

  /* ---------- known line shapes ---------- */
  const SECTION = { Subject: 'Subject_', 'Account For Which Logon Failed': 'Target_', 'New Logon': 'Target_', 'Target Account': 'Target_', 'New Account': 'Target_', 'Failure Information': '', 'Logon Information': '', 'Process Information': '', 'Network Information': '', 'Detailed Authentication Information': '', 'Service Information': '' };
  const HDR = '(?<time>\\w{3}\\s+\\d+ (?:\\d{4} )?[\\d:]+) (?<host>\\S+)(?: :)? ', SHAPES = [
    { name: 'SSH sign-in (Linux)', st: 'linux_secure', re: `sshd\\[(?<pid>\\d+)\\]: (?<result>Failed|Accepted) (?<method>\\S+) for (?:invalid user )?(?<user>\\S+) from (?<src_ip>\\S+) port (?<src_port>\\d+)` },
    { name: 'Web server access log', st: 'access_combined', re: `^(?<clientip>\\S+) \\S+ (?<user>\\S+) \\[(?<time>[^\\]]+)\\] "(?<method>\\S+) (?<uri>\\S+)[^"]*" (?<status>\\d{3}) (?<bytes>\\S+)(?: "(?<referer>[^"]*)" "(?<useragent>[^"]*)")?` },
    { name: 'sudo command (Linux)', st: 'linux_secure', re: `sudo(?:\\[\\d+\\])?:\\s+(?<user>\\S+) : .*?PWD=(?<folder>\\S+) ; USER=(?<run_as>\\S+) ; COMMAND=(?<command>.+)` },
    { name: 'Cisco ASA: connection denied', st: 'cisco:asa', re: `%ASA-(?<level>\\d)-(?<message_id>\\d+): (?<action>Deny) (?<protocol>\\S+) src (?<src_zone>[^:\\s]+):(?<src_ip>[^/\\s]+)(?:/(?<src_port>\\d+))? dst (?<dest_zone>[^:\\s]+):(?<dest_ip>[^/\\s]+)(?:/(?<dest_port>\\d+))?` },
    { name: 'Cisco ASA: connection built', st: 'cisco:asa', re: `%ASA-(?<level>\\d)-(?<message_id>\\d+): (?<action>Built) (?<direction>\\w+) (?<protocol>\\w+) connection (?<session>\\d+) for (?<zone1>[^:\\s]+):(?<ip1>[^/\\s]+)/(?<port1>\\d+).*? to (?<zone2>[^:\\s]+):(?<ip2>[^/\\s]+)/(?<port2>\\d+)` },
    { name: 'Squid proxy', st: 'squid', re: `^(?<time>\\d+\\.\\d+)\\s+(?<duration_ms>\\d+) (?<src_ip>\\S+) (?<result>[A-Z_]+)/(?<status>\\d+) (?<bytes>\\d+) (?<method>\\S+) (?<url>\\S+) (?<user>\\S+)` }
  ];
  const PAN = { TRAFFIC: 'x,receive_time,serial,type,subtype,x,time,src_ip,dest_ip,nat_src_ip,nat_dest_ip,rule,src_user,dest_user,app,vsys,src_zone,dest_zone,in_interface,out_interface,log_action,x,session_id,repeat_count,src_port,dest_port,nat_src_port,nat_dest_port,flags,protocol,action,bytes,bytes_out,bytes_in,packets,start_time,elapsed,category', THREAT: 'x,receive_time,serial,type,subtype,x,time,src_ip,dest_ip,nat_src_ip,nat_dest_ip,rule,src_user,dest_user,app,vsys,src_zone,dest_zone,in_interface,out_interface,log_action,x,session_id,repeat_count,src_port,dest_port,nat_src_port,nat_dest_port,flags,protocol,action,url_or_file,threat,category,severity,direction' };
  const cells = (l) => { const o = [], re = /("(?:[^"]|"")*"|[^,]*)(,|$)/y; let m; re.lastIndex = 0; while ((m = re.exec(l))) { o.push(m[1]); if (!m[2]) break; } return o; };
  const groupsIn = (p) => [...p.matchAll(/\(\?<([A-Za-z_]\w*)>/g)].map(m => m[1]);
  /* keep only the chosen groups; the others still match but save nothing */
  const keepGroups = (p, keep) => p.replace(/\(\?<([A-Za-z_]\w*)>/g, (m, n) => keep[n] ? `(?<${keep[n]}>` : '(?:');
  const table = (events, f) => events.map(f);

  /* what follows the syslog header, or any unlabelled text */
  const HINTS = [
    ['src_ip', `(?:from|src|source|client|srcip)[ =:]+["\\[]?(?<x>${IP})`], ['dest_ip', `(?:to|dst|dest|destination|dstip|server)[ =:]+["\\[]?(?<x>${IP})`], ['ip', `(?<![\\d.])(?<x>${IP})(?![\\d.])`], ['port', `(?:[Pp]ort)[ =:]+(?<x>\\d+)`],
    ['user', `(?:invalid user|for user|[Uu]ser(?:name)?|[Aa]ccount|login)[ =:]+["']?(?!(?:failed|failure|name|was|has|is|for|from|to|on|of|in|not|and|or|with|unknown|session|account|user)\\b)(?<x>[\\w.\\\\@$-]+)`], ['email', `(?<x>[\\w.+-]+@[\\w-]+(?:\\.[\\w-]+)+)`], ['url', `(?<x>https?://[^\\s"'<>]+)`], ['sha256', `\\b(?<x>[A-Fa-f0-9]{64})\\b`], ['sha1', `\\b(?<x>[A-Fa-f0-9]{40})\\b`], ['md5', `\\b(?<x>[A-Fa-f0-9]{32})\\b`], ['mac', `\\b(?<x>(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})\\b`], ['file_path', `(?<x>[A-Za-z]:\\\\[^\\s"',;]+)`], ['status', `(?:[Ss]tatus|[Cc]ode)[ =:]+(?<x>\\d{3})\\b`]
  ];
  /* returns {kind, name, note, st, events, fields:[{name, values, hits, re}], build(chosen)} ; chosen = {original: newName} */
  CF.readFields = (text) => {
    let ev = CF.splitEvents(text).slice(0, 5000); if (!ev.length) return null; const n0 = ev.length;
    const pack = (names, rows, ex) => ({ events: ev, total: ev.length, rows, fields: names.map(k => { const v = rows.map(r => r[k]).filter(x => x !== undefined && x !== null && x !== ''); return { name: k, hits: v.length, values: [...new Set(v.map(x => Array.isArray(x) ? x.join(', ') : String(x)))].slice(0, 4), distinct: new Set(v.map(String)).size }; }).filter(f => f.hits), ...ex });
    const names = (rows) => [...new Set(rows.flatMap(r => Object.keys(r)))];
    // JSON
    const js = ev.filter(l => /^\s*\{/.test(l)).map(l => { try { return CF.flatJson(JSON.parse(l)); } catch (e) { return null; } });
    if (js.length && js.every(Boolean) && js.length >= ev.length * 0.8) return pack(names(js), js, { kind: 'json', name: 'JSON', note: 'Splunk reads JSON by itself when the sourcetype is set to JSON. If the fields are missing, spath reads them.', build: (c) => { const e = Object.entries(c), rn = e.filter(([a, b]) => a !== b); return `| spath\n${rn.length ? '| rename ' + rn.map(([a, b]) => `${/^\w+$/.test(a) ? a : `"${a}"`} AS ${b}`).join(', ') + '\n' : ''}| table _time, ${e.map(([a, b]) => b).map(b => /^\w+$/.test(b) ? b : `"${b}"`).join(', ')}`; } });
    if (js.filter(Boolean).length === 0 && ev.every(l => /^<Event/.test(l))) { const rows = ev.map(xmlFields); return pack(names(rows), rows, { kind: 'xml', name: 'Windows event in XML', note: 'The Splunk Add-on for Microsoft Windows reads these fields by itself. Use this rex only when they are missing.', build: (c) => Object.entries(c).map(([a, b]) => `| rex "${CF.spl.reQ(a === 'SystemTime' ? `<TimeCreated SystemTime=['"](?<${b}>[^'"]+)` : a === 'Provider' ? `<Provider Name=['"](?<${b}>[^'"]+)` : /^(EventID|Computer|Channel|Level|EventRecordID)$/.test(a) ? `<${a}[^>]*>(?<${b}>[^<]*)` : `<Data Name=['"]${a}['"]>(?<${b}>[^<]*)`)}"`).join('\n') + `\n| table _time, ${Object.values(c).join(', ')}` }); }
    // Windows event as text, with sections
    if (ev.some(l => /^(LogName|EventCode)=/m.test(l) && /^Message=/m.test(l)) || ev.filter(l => /\n/.test(l) && (l.match(/^\s*[A-Z][\w ()\/-]{1,40}:(\s|$)/gm) || []).length > 3).length >= ev.length * 0.6) {
      const res = {}, read = (l) => { const o = {}; let sec = ''; l.split('\n').forEach(x => { const m = /^\s*([A-Za-z][\w ()\/.-]{1,40}?):[ \t]*(.*)$/.exec(x), k = /^([A-Za-z]\w+)=(.*)$/.exec(x); if (k && k[1] !== 'Message') { if (k[2]) { o[k[1]] = k[2]; res[k[1]] = `(?m)^${k[1]}=(?<x>[^\\r\\n]+)`; } return; } if (!m) return; if (!m[2]) { if (!/^\s/.test(x)) sec = m[1]; return; } const key = clean((sec && /^\s/.test(x) ? (SECTION[sec] ?? sec + '_') : '') + m[1]); if (o[key] === undefined) { o[key] = m[2].trim(); res[key] = sec && /^\s/.test(x) ? `(?s)${esc(sec)}:.*?${esc(m[1])}:\\s+(?-s)(?<x>[^\\r\\n]+)` : `${esc(m[1])}:\\s+(?<x>[^\\r\\n]+)`; } }); return o; };
      const rows = ev.map(read); return pack(names(rows), rows, { kind: 'wintext', name: 'Windows event as text', note: 'The same label, such as Account Name, can appear twice in one event. The section name is part of the regex, so you get the right one.', build: (c) => Object.entries(c).map(([a, b]) => `| rex "${CF.spl.reQ(res[a].replace('(?-s)', '').replace('?<x>', `?<${b}>`))}"`).join('\n') + `\n| table _time, ${Object.values(c).join(', ')}` });
    }
    // IIS and other W3C logs
    const w3 = ev.find(l => /^#Fields:/.test(l));
    if (w3) { const cols = w3.slice(8).trim().split(/\s+/).map(clean); ev = ev.filter(l => l[0] !== '#'); return pack(cols, ev.map(l => Object.fromEntries(l.split(' ').map((v, i) => [cols[i] || 'extra' + i, v]))), { kind: 'w3c', name: 'Web server log with a #Fields line (IIS)', note: 'The names come from the #Fields line. If the server settings change, the order can change too.', build: (c) => positional(cols, c, '\\S+', '\\s+') }); }
    // comma separated
    const cs = ev.map(cells), w = cs[0].length;
    if ((w >= 4 && cs.filter(c => c.length === w).length >= ev.length * 0.9 && !cs[0].slice(1).some(c => /^\s/.test(c)) && kvList(ev[0]).length < 3) || (w === 3 && ev.length > 1 && cs.every(c => c.length === 3 && !c.some(x => /^\s/.test(x)))) || (cs.filter(c => /^(TRAFFIC|THREAT)$/.test(c[3])).length > ev.length * 0.8)) {
      const pan = /^(TRAFFIC|THREAT)$/.exec(cs[0][3] || ''); let cols, note, nm = 'Comma-separated values';
      if (pan && cs.every(c => c[3] === pan[1])) { cols = PAN[pan[1]].split(','); nm = `Palo Alto firewall (${pan[1].toLowerCase()} log)`; note = 'The names follow the order in the Palo Alto documentation. Check one event, because an older or newer version can add columns at the end.'; }
      else if (ev.length > 1 && cs[0].every(c => /^"?[A-Za-z_][\w .()\/-]*"?$/.test(c)) && new Set(cs[0]).size === w) { cols = cs[0].map(c => clean(c.replace(/"/g, ''))); ev = ev.slice(1); cs.shift(); note = 'The names come from the first line.'; } else { cols = cs[0].map((_, i) => 'column_' + (i + 1)); note = 'There is no line with names, so the columns are numbered. Give the ones you need a name.'; }
      cols = cols.map((c, i) => c === 'x' ? 'unused_' + (i + 1) : c); const r = pack(cols, cs.map(c => Object.fromEntries(c.map((v, i) => [cols[i] || 'column_' + (i + 1), v.replace(/^"|"$/g, '')]))), { kind: 'csv', name: nm, note, build: (c) => positional(cols, c, '(?:"[^"]*"|[^,]*)', ',') }); r.fields = r.fields.filter(f => !/^unused_/.test(f.name)); return r;
    }
    // CEF and LEEF
    const cef = ev.filter(l => /\b(CEF:\d|LEEF:\d)/.test(l)).length;
    if (cef >= ev.length * 0.8) {
      const read = (l) => { const m = /\bCEF:\d+\|((?:\\.|[^|\\])*)\|((?:\\.|[^|\\])*)\|((?:\\.|[^|\\])*)\|((?:\\.|[^|\\])*)\|((?:\\.|[^|\\])*)\|((?:\\.|[^|\\])*)\|([\s\S]*)$/.exec(l), o = {}; if (!m) { const q = /\bLEEF:[\d.]+\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([\s\S]*)$/.exec(l); if (q) { ['vendor', 'product', 'version', 'event_id'].forEach((k, i) => { o[k] = q[i + 1]; }); q[5].split(/\t|\^/).forEach(p => { const z = p.indexOf('='); if (z > 0) o[p.slice(0, z).trim()] = p.slice(z + 1); }); } return o; } ['vendor', 'product', 'version', 'signature_id', 'event_name', 'severity'].forEach((k, i) => { o[k] = m[i + 1]; }); for (const x of m[7].matchAll(/([\w.]+)=((?:(?!\s+[\w.]+=)[\s\S])*)/g)) o[x[1]] = x[2].trim(); return o; };
      const rows = ev.map(read), H = ['vendor', 'product', 'version', 'signature_id', 'event_name', 'severity'], leef = /LEEF:/.test(ev[0]); return pack(names(rows), rows, { kind: 'cef', name: leef ? 'LEEF (security device format)' : 'CEF (security device format)', note: 'The parts before the last | are always in the same order. After it, every field has a short label such as src or act.', build: (c) => { const hd = Object.keys(c).filter(k => (leef ? ['vendor', 'product', 'version', 'event_id'] : H).includes(k)), out = []; if (hd.length) { const L = leef ? ['vendor', 'product', 'version', 'event_id'] : H; out.push(`${leef ? 'LEEF:[\\d.]+' : 'CEF:\\d+'}${L.slice(0, Math.max(...hd.map(k => L.indexOf(k))) + 1).map(k => `\\|${c[k] ? `(?<${c[k]}>[^|]*)` : '[^|]*'}`).join('')}`); } Object.entries(c).filter(([k]) => !hd.includes(k)).forEach(([k, b]) => out.push(leef ? `\\b${esc(k)}=(?<${b}>[^\\t^]*)` : `[|\\s]${esc(k)}=(?<${b}>.*?)(?=\\s+[\\w.]+=|$)`)); return out.map(p => `| rex "${CF.spl.reQ(p)}"`).join('\n') + `\n| table _time, ${Object.values(c).join(', ')}`; } });
    }
    // lines this app knows
    const known = SHAPES.map(s => ({ s, re: new RegExp(s.re) })).map(x => ({ ...x, n: ev.filter(l => x.re.test(l)).length })).sort((a, b) => b.n - a.n)[0];
    if (known.n && known.n >= ev.length * 0.5) { const withHdr = !groupsIn(known.s.re).includes('time') && ev.filter(l => new RegExp('^' + HDR + known.s.re).test(l)).length === known.n, p = withHdr ? '^' + HDR + known.s.re : known.s.re, re = new RegExp(p), rows = ev.map(l => ({ ...((re.exec(l) || {}).groups || {}) })); return pack(groupsIn(p), rows, { kind: 'known', name: known.s.name, st: known.s.st, note: known.n < ev.length ? `${ev.length - known.n} of ${ev.length} lines have a different shape, so this rex does not fit them.` : `If the sourcetype is ${known.s.st}, a Splunk add-on may already read some of these fields.`, build: (c) => { let q = keepGroups(p, c); if (withHdr && !c.time && !c.host) q = keepGroups(known.s.re, c); return `| rex "${CF.spl.reQ(q)}"\n| table _time, ${groupsIn(p).filter(k => c[k]).map(k => c[k]).join(', ')}`; } }); }
    // labelled values plus hints from the words around a value
    const cand = {}, put = (name, re) => { let k = clean(name), i = 2; if (cand[k] && cand[k] === re) return; while (cand[k]) { if (cand[k] === re) return; k = clean(name) + '_' + i++; } cand[k] = re; };
    const hdr = '^(?:<\\d+>)?\\w{3}\\s+\\d+ [\\d:]+ (?<x>\\S+) '; if (ev.filter(l => new RegExp(hdr).test(l)).length > ev.length / 2) { put('host', hdr); put('process', '^(?:<\\d+>)?\\w{3}\\s+\\d+ [\\d:]+ \\S+ (?<x>[^\\s:\\[]+)'); if (ev.some(l => /^\S+\s+\d+ [\d:]+ \S+ [^\s:[]+\[\d+\]/.test(l))) put('pid', '^(?:<\\d+>)?\\w{3}\\s+\\d+ [\\d:]+ \\S+ [^\\s:\\[]+\\[(?<x>\\d+)\\]'); }
    const seen = {}; ev.slice(0, 500).forEach(l => { const inLine = {}; kvList(l).forEach(x => { if (inLine[x.k]) return; inLine[x.k] = 1; const s = seen[x.k] = seen[x.k] || { q: new Set() }; s.q.add(x.q); }); });
    const kvn = Object.keys(seen).length; Object.entries(seen).forEach(([k, s]) => { const e = esc(k), pre = Object.keys(seen).some(o => o !== k && new RegExp('[.-]' + e + '$').test(o)) ? '(?<![\\w.-])' : '\\b'; put(k, s.q.size > 1 ? `${pre}${e}=["']?(?<x>[^"'\\s,;|]+)` : s.q.has('"') ? `${pre}${e}="(?<x>[^"]*)"` : s.q.has("'") ? `${pre}${e}='(?<x>[^']*)'` : `${pre}${e}=(?<x>[^\\s,;|]+)`); });
    const covered = (re) => ev.every(l => { const m = posOf(new RegExp(re), l); if (!m) return true; return Object.values(cand).some(c => { const o = posOf(new RegExp(c), l); return o && o.s <= m.s && o.e >= m.e; }); });
    HINTS.forEach(([k, re]) => { if (ev.some(l => new RegExp(re).test(l)) && !covered(re)) put(k, re); });
    const R = Object.fromEntries(Object.entries(cand).map(([k, re]) => [k, new RegExp(re)])), rows = ev.map(l => { const o = {}; for (const k in R) { const m = R[k].exec(l); if (m) o[k] = m.groups.x; } return o; });
    const mostKv = kvn >= 3; return pack(Object.keys(cand), rows, { kind: mostKv ? 'kv' : 'text', name: mostKv ? 'Labelled values (name=value)' : 'Plain text', note: mostKv ? 'Splunk finds name=value pairs by itself when you search. Use the rex when a field is missing or needs a better name.' : 'These are the values this app could recognise. For anything else, highlight it in a line and give it a name.', res: cand, build: (c) => CF.joinRex(ev, Object.entries(c).map(([a, b]) => ({ name: b, re: cand[a].replace('?<x>', `?<${b}>`) }))) });
  };
  function positional(cols, c, cell, sep) { let p = '^', skip = 0, any = false; cols.forEach(k => { if (!c[k]) { skip++; return; } if (any) p += sep; if (skip) p += `(?:${cell}${sep}){${skip}}`; p += `(?<${c[k]}>${cell.replace(/^\(\?:(.*)\)$/, '$1')})`; skip = 0; any = true; }); return `| rex "${CF.spl.reQ(p)}"\n| table _time, ${cols.filter(k => c[k]).map(k => c[k]).join(', ')}`; }
  /* several small patterns -> one rex when that works on every line, else one rex each */
  CF.joinRex = (lines, list) => {
    const tab = `\n| table _time, ${list.map(x => x.name).join(', ')}`, sep = list.map(x => `| rex "${CF.spl.reQ(x.re)}"`).join('\n') + tab; if (list.length < 2) return sep;
    const L = lines.find(l => list.every(x => new RegExp(x.re).test(l))); if (!L) return sep;
    const at = list.map(x => ({ ...x, p: posOf(new RegExp(x.re), L).s })).sort((a, b) => a.p - b.p), one = at.map((x, i) => i ? x.re.replace(/^(\^|\\b)/, '') : x.re).join('.*?');
    if (one.length > 420) return sep; let re; try { re = new RegExp(one); } catch (e) { return sep; }
    const same = lines.every(l => { const m = re.exec(l), each = list.map(x => { const q = new RegExp(x.re).exec(l); return q ? q.groups[x.name] : undefined; }); return each.some(v => v === undefined) ? each.every(v => v === undefined) && !m : m && list.every((x, i) => m.groups[x.name] === each[i]); });
    return same ? `| rex "${CF.spl.reQ(one)}"` + tab : sep;
  };
  /* for props.conf, so the field is always there */
  CF.toProps = (spl, st) => { const l = [...spl.matchAll(/^\| rex "([\s\S]*?)"$/gm)].map(m => CF.spl.unq(m[1])); return l.length ? `[${st || 'your_sourcetype'}]\n` + l.map((p, i) => `EXTRACT-${(/\(\?<(\w+)>/.exec(p) || [0, 'field'])[1]}${i ? '_' + (i + 1) : ''} = ${p}`).join('\n') : null; };
})(globalThis);
