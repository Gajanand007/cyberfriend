/* Investigate: URL, raw logs, email header */
(function (root) {
  const CF = root.CF, UI = CF.ui, { h, set } = UI, T = UI.inv = {};
  const PILL = { high: 'bad', medium: 'warn', low: '', good: 'ok', none: '' }, NAME = { high: 'High', medium: 'Medium', low: 'Low', good: 'Good', none: 'Nothing found' };
  UI.level = (l) => h('span', { class: 'pill ' + PILL[l] }, NAME[l]);
  UI.table = (heads, rows, cls) => h('div', { class: 'scroll' }, h('table', {}, heads && h('thead', {}, h('tr', {}, heads.map(x => h('th', {}, x)))), h('tbody', {}, rows.filter(Boolean).map(r => h('tr', {}, r.map((c, i) => h(!heads && i === 0 ? 'th' : 'td', { class: (cls && cls[i]) || (!heads && i === 0 ? 'tight' : '') }, c)))))));
  UI.flags = (l) => h('ul', { class: 'notes' }, l.map(f => h('li', {}, UI.level(f.level), h('span', {}, h('strong', {}, f.name), f.where && h('span', { class: 'dim' }, ` in ${f.where}`), h('br'), f.why))));
  const ext = (href, t) => h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, t);
  UI.lookups = (hosts) => { const l = [...new Set(hosts)].filter(x => x && !CF.privateHost(x) && !/\.(?:example|test|invalid)$|^example\.(?:com|net|org)$/.test(x)).slice(0, 8); return l.length > 0 && h('div', { class: 'stack' }, h('h2', {}, 'Look it up outside'), h('p', { class: 'small dim' }, 'Nothing is sent until you click. A link opens the other site and gives it only this name or address, never the full URL or your logs.'), UI.table(null, l.map(x => { const ip = /^\d+(\.\d+){3}$/.test(x); return [h('span', { class: 'mono' }, CF.defang(x)), h('span', { class: 'row' }, ext(`https://www.virustotal.com/gui/${ip ? 'ip-address' : 'domain'}/${encodeURIComponent(x)}`, 'VirusTotal'), ip ? ext('https://www.abuseipdb.com/check/' + x, 'AbuseIPDB') : ext('https://urlscan.io/search/#' + encodeURIComponent('domain:' + x), 'urlscan.io'))]; }))); };
  const src = () => UI.store.get('sources', {}), spl = (t, v) => UI.code(CF.fillGuide(t, v, src())), addBtn = (get) => h('button', { onclick: () => UI.addNote(get()) }, 'Add to my note');

  /* ---------- URL ---------- */
  const u = { text: '', pick: 0 };
  UI.openUrl = (t) => { u.text = t; u.pick = 0; location.hash = '#investigate/url'; };
  T.url = (box) => {
    const out = h('div', { class: 'stack', style: 'gap:18px' });
    const EX = [['Web attack in a server log', '203.0.113.45 - - [20/Dec/2026:09:20:11 +0530] "GET /item.php?id=1%27%20UNION%20SELECT%20user,password%20FROM%20users--%20- HTTP/1.1" 200 48211 "-" "sqlmap/1.7"\n203.0.113.45 - - [20/Dec/2026:09:20:14 +0530] "GET /search?q=%253Cscript%253Ealert(1)%253C%252Fscript%253E HTTP/1.1" 403 512 "-" "sqlmap/1.7"\n198.51.100.7 - - [20/Dec/2026:09:21:02 +0530] "GET /item.php?id=88 HTTP/1.1" 200 5120 "-" "Mozilla/5.0"'], ['Phishing link', 'hxxps://micros0ft-login.example[.]top/verify?user=YXNoYUBjb3JwLmV4YW1wbGU=&next=https%3A%2F%2Foffice.com'], ['Link changed by Safe Links', 'https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Ffiles.evil.example%2Finvoice.pdf.exe&data=05%7C01&reserved=0']];
    const ed = UI.editor(u.text, v => { u.text = v; u.pick = 0; later(); }, { rows: 5, class: '', 'aria-label': 'Web addresses or log lines', placeholder: 'Paste one address, many addresses, or lines from a web server or proxy log' });
    const parts = (r) => UI.table(null, [r.host && ['Site', h('span', { class: 'mono' }, r.host, r.unicode && ` (${r.unicode})`)], r.host && !/^\d|^\[/.test(r.host) && ['Real owner', h('span', { class: 'mono' }, CF.regDomain(r.host))], r.realHost && ['Really', h('span', { class: 'mono' }, r.realHost)], r.user && ['Text before @', h('span', { class: 'mono' }, r.user)], r.port && ['Port', r.port], ['Path', h('span', { class: 'mono' }, r.pathLast || '/')], r.frag && !/=/.test(r.frag) && ['After #', h('span', { class: 'mono' }, r.fragLayers && r.fragLayers.length ? r.fragLayers[r.fragLayers.length - 1].out : r.frag)]]);
    const detail = (r, m) => {
      const bad = r.level === 'high', where = (n) => r.flags.filter(f => f.where === n);
      return [h('section', { class: 'panel' }, UI.msg({ high: 'bad', medium: 'warn', low: 'info', none: 'info' }[r.level], bad ? (r.attack ? 'This looks like an attack on a web site.' : 'Do not open this. It has strong warning signs.') : r.level === 'medium' ? 'Suspicious. Check it before you trust it.' : r.level === 'low' ? 'Only weak signs.' : 'No known warning sign was found.', bad && r.attack && m.status ? (m.status < 300 ? `The server answered ${m.status}, so it may have worked. Compare the size (${m.bytes.toLocaleString()} bytes) with a normal answer from the same page.` : m.status >= 500 ? `The server answered ${m.status}. An error after an attack can mean the text reached the program, so look closer.` : m.status < 400 ? `The server answered ${m.status}, which sends the visitor to another page. Check where it went.` : `The server answered ${m.status}, so this request was probably refused.`) : r.level === 'none' || r.level === 'low' ? 'That does not prove it is safe. A new phishing site has no signs in its address.' : ''),
        h('pre', {}, r.host && r.level !== 'none' ? CF.defang(r.raw) : r.raw), r.flags.length > 0 && UI.flags(r.flags), h('div', { class: 'row' }, addBtn(() => `${CF.defang(r.raw).slice(0, 400)}${m.ip ? ` (from ${m.ip}${m.status ? ', answer ' + m.status : ''})` : ''}: ${r.flags.map(f => f.name + (f.where ? ' in ' + f.where : '')).join('; ') || 'no known warning sign'}`), h('button', { class: 'quiet', onclick: () => UI.copy(CF.defang(r.raw)) }, 'Copy the safe version'))),
        r.inner && h('section', { class: 'panel' }, h('h2', {}, 'The real link inside'), h('p', {}, `${r.inner.by} changed this link. The original is below.${r.inner.note ? ' Some characters are shown as *, because the filter replaced them.' : ''}`), r.inner.res ? [h('pre', {}, CF.defang(r.inner.res.raw)), r.inner.res.flags.length ? UI.flags(r.inner.res.flags) : h('p', {}, 'No known warning sign was found in it.'), h('div', { class: 'row' }, h('button', { onclick: () => { ed.value = u.text = r.inner.res.raw; u.pick = 0; run(); } }, 'Analyze the real link'))] : h('p', {}, 'It could not be read.')),
        h('section', { class: 'panel' }, h('h2', {}, 'Parts'), parts(r), r.params.length > 0 && [h('h2', {}, r.params.length === 1 ? '1 value' : `${r.params.length} values`), UI.table(['Name', 'As it was sent', 'What it really says', 'Signs'], r.params.map(p => [h('span', { class: 'mono' }, p.name, p.where === '#' && ' (after #)'), h('span', { class: 'mono' }, p.raw), p.layers.length ? h('div', { class: 'stack' }, h('span', { class: 'mono' }, p.last), h('span', { class: 'small dim' }, 'Decoded: ' + p.layers.map(l => l.name).join(', then '))) : h('span', { class: 'dim' }, 'The same'), h('span', { class: 'row' }, where(p.name).map(f => h('span', { class: 'pill ' + PILL[f.level] }, f.name)))]), ['tight', 'long', 'long', ''])]),
        h('section', { class: 'panel' }, h('h2', {}, 'Search it in Splunk'), r.attack || !r.host ? [m.ip && [h('p', {}, 'Everything this address did:'), spl('{web} clientip="{ip}"\n| stats count values(status) as status by uri_path\n| sort - count', { ip: m.ip })], h('p', {}, 'Everyone who asked for this page with a value:'), UI.code(CF.fillGuide(`{web} uri_path="${(r.pathLast || '/').replace(/["|\\]/g, '')}" uri_query=*\n| stats count values(status) as status by clientip\n| sort - count`, {}, src()))] : [h('p', {}, 'Who opened this site, and when:'), spl('{proxy} url="*{domain}*"\n| stats count values(http_method) as methods values(status) as status min(_time) as first by user, src\n| sort first', { domain: (r.inner && r.inner.res && r.inner.res.host) || r.host }), h('p', {}, 'Who got it by email:'), spl('{mail} url="*{domain}*"\n| stats count values(subject) as subjects by recipient, src_user', { domain: (r.inner && r.inner.res && r.inner.res.host) || r.host })], h('p', { class: 'small dim' }, 'Field names depend on your add-ons. Set your own index names under Alert guides, Your log names.'), UI.lookups([r.realHost || r.host, r.inner && r.inner.res && r.inner.res.host, m.ip]))];
    };
    function run() {
      const l = CF.findUrls(u.text).map(m => ({ m, r: CF.analyzeUrl(m.url) })).filter(x => x.r);
      if (!u.text.trim()) return set(out, h('section', { class: 'panel' }, h('p', { class: 'dim' }, 'The result appears here. The app only reads the text. It never opens the address.')));
      if (!l.length) return set(out, UI.msg('warn', 'No web address was found.', 'Paste a full address such as https://example.com/page?id=1, or a path that starts with /.'));
      const cur = l[Math.min(u.pick, l.length - 1)]; if (l.length === 1) return set(out, detail(cur.r, cur.m));
      const o = l.map((x, i) => ({ ...x, i })).sort((a, b) => CF.LEVEL[a.r.level] - CF.LEVEL[b.r.level]); if (!u.touched && u.pick === 0) u.pick = o[0].i; const c = l[u.pick] || cur, logs = o.some(x => x.m.status), cnt = (k) => l.filter(x => x.r.level === k).length;
      set(out, h('section', { class: 'panel' }, h('h2', {}, `${l.length} addresses: ${cnt('high')} high, ${cnt('medium')} medium, ${cnt('low')} low`), UI.table(['Level', 'Address', logs && 'From', logs && 'Answer', 'Signs', ''].filter(x => x !== false), o.slice(0, 200).map(x => [UI.level(x.r.level), h('span', { class: 'mono' }, CF.defang(x.r.raw).slice(0, 140), x.m.times > 1 && ` (${x.m.times} times)`), logs && h('span', { class: 'mono' }, x.m.ip || ''), logs && (x.m.status || ''), x.r.flags.map(f => f.name).join(', '), h('button', { class: x.i === u.pick ? 'main' : '', onclick: () => { u.pick = x.i; u.touched = true; run(); } }, x.i === u.pick ? 'Shown' : 'Show')].filter(y => y !== false)), logs ? ['tight', 'long', 'tight', 'tight', '', 'tight'] : ['tight', 'long', '', 'tight']), o.length > 200 && h('p', { class: 'small dim' }, 'The first 200 are shown.')), detail(c.r, c.m));
    }
    const later = UI.debounce(() => { u.touched = false; run(); }, 250);
    set(box, h('section', { class: 'panel' }, ed, h('div', { class: 'row' }, h('span', { class: 'small dim' }, 'Try:'), EX.map(([n, t]) => h('button', { onclick: () => { ed.value = u.text = t; u.pick = 0; u.touched = false; run(); } }, n)))), out); run();
  };

  /* ---------- raw logs ---------- */
  const LOGS = [['SSH sign-ins (Linux)', `Dec 20 09:14:02 web01 sshd[2211]: Failed password for root from 203.0.113.45 port 52144 ssh2
Dec 20 09:14:05 web01 sshd[2211]: Failed password for invalid user admin from 203.0.113.45 port 52150 ssh2
Dec 20 09:14:09 web01 sshd[2211]: Failed password for analyst1 from 203.0.113.45 port 52161 ssh2
Dec 20 09:15:30 web01 sshd[2290]: Accepted password for analyst1 from 10.0.0.12 port 40022 ssh2`], ['Firewall (name=value)', `date=2026-12-20 time=09:14:02 devname="FW-01" type="traffic" srcip=10.0.0.5 srcport=51515 dstip=198.51.100.9 dstport=443 action="accept" sentbyte=5120 rcvdbyte=88211 user="asha"
date=2026-12-20 time=09:14:09 devname="FW-01" type="traffic" srcip=10.0.0.8 srcport=51880 dstip=203.0.113.45 dstport=4444 action="deny" sentbyte=0 rcvdbyte=0 user="ravi"
date=2026-12-20 time=09:14:31 devname="FW-01" type="traffic" srcip=10.0.0.8 srcport=51902 dstip=203.0.113.45 dstport=4444 action="deny" sentbyte=0 rcvdbyte=0 user="ravi"`], ['Your own application', `2026-12-20 09:14:02,123 ERROR [auth-service] Login failed: customer 8841 (asha@example.com) at 198.51.100.7 reason 'bad pin' took 32ms
2026-12-20 09:14:09,001 ERROR [auth-service] Login failed: customer 1702 (ravi@example.com) at 203.0.113.45 reason 'locked' took 8ms
2026-12-20 09:15:44,517 ERROR [auth-service] Login failed: customer 1702 (ravi@example.com) at 203.0.113.45 reason 'locked' took 9ms`], ['Windows event', `12/20/2026 09:14:02 AM
LogName=Security
EventCode=4625
ComputerName=DC01.corp.example
Message=An account failed to log on.

Subject:
	Security ID:		S-1-0-0
	Account Name:		-

Account For Which Logon Failed:
	Security ID:		S-1-0-0
	Account Name:		admin
	Account Domain:		CORP

Failure Information:
	Failure Reason:		Unknown user name or bad password.
	Status:			0xC000006D
	Sub Status:		0xC000006A

Network Information:
	Workstation Name:	KALI
	Source Network Address:	203.0.113.45
	Source Port:		52144`], ['JSON', `{"time":"2026-12-20T09:14:02Z","event":"login","user":{"name":"asha","mfa":false},"src_ip":"203.0.113.45","result":"failure"}
{"time":"2026-12-20T09:14:40Z","event":"login","user":{"name":"asha","mfa":false},"src_ip":"203.0.113.45","result":"success"}`]];
  const l = { text: LOGS[0][1], view: 'fields', off: {}, names: {}, own: [], sel: null, spl: '' };
  l.spl = 'index=main "Failed password"\n| rex "for (?:invalid user )?(?<user>\\S+) from (?<src_ip>\\S+)"\n| stats count dc(user) as accounts values(user) as names by src_ip\n| where count > 1\n| sort - count';
  const cell = (v, c) => c === '_time' && CF.spl.isN(v) ? CF.showTime(v * 1000, null) : Array.isArray(v) ? v.map(x => h('div', {}, String(x))) : v === undefined || v === null ? '' : String(v);
  const grid = (p, n) => p.cols.length ? h('div', { class: 'stack' }, h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, p.cols.map(c => h('th', {}, c)))), h('tbody', {}, p.rows.slice(0, n).map(r => h('tr', {}, p.cols.map(c => h('td', { class: 'mono' + (c === '_raw' ? ' long' : c === '_time' ? ' tight' : '') }, cell(r[c], c)))))))), p.rows.length > n && h('p', { class: 'small dim' }, `The first ${n} of ${p.rows.length} rows are shown.`)) : h('p', { class: 'dim' }, 'No rows are left.');
  T.logs = (box) => {
    const out = h('div', { class: 'stack', style: 'gap:18px' }); let turn = 0;
    const reset = () => { l.off = {}; l.names = {}; l.own = []; l.sel = null; };
    const ed = UI.editor(l.text, v => { l.text = v; reset(); later(); }, { rows: 9, 'aria-label': 'Raw logs', placeholder: 'Paste raw log lines here. A few lines are enough, and 5,000 is the most.' });
    const ex = UI.select([['', 'Load an example'], ...LOGS.map((x, i) => [String(i), x[0]])], '', v => { if (v === '') return; ed.value = l.text = LOGS[v][1]; ex.value = ''; reset(); draw(); }); ex.setAttribute('aria-label', 'Examples');
    function draw() { const body = h('div', { class: 'stack', style: 'gap:18px' }); set(out, UI.tabs([['fields', 'Find the fields'], ['run', 'Run a Splunk search on these logs']], l.view, v => { l.view = v; draw(); }, 'What to do with the logs'), body); if (!l.text.trim()) return set(body, h('section', { class: 'panel' }, h('p', { class: 'dim' }, 'Paste some log lines first.'))); (l.view === 'fields' ? fields : search)(body); }
    function fields(body) {
      const r = CF.readFields(l.text); if (!r) return; const res = h('section', { class: 'panel' }), many = r.fields.length > 14; r.fields.forEach((f, i) => { if (!(f.name in l.off)) l.off[f.name] = many && i >= 14; });
      const nm = (f) => CF.fieldName(l.names[f.name] ?? f.name);
      function result() {
        const chosen = {}, used = new Set(); let dup = false; r.fields.filter(f => !l.off[f.name]).forEach(f => { let n = nm(f); if (used.has(n)) { dup = true; let i = 2; while (used.has(n + '_' + i)) i++; n = n + '_' + i; } used.add(n); chosen[f.name] = n; });
        let q = Object.keys(chosen).length ? r.build(chosen) : ''; if (l.own.length) { const own = l.own.map(o => `| rex "${CF.spl.reQ(o.re)}"`).join('\n'), tb = /\n?\| table ([^\n]*)$/.exec(q), cols = [tb ? tb[1] : '_time', ...l.own.map(o => o.name)].join(', '); q = [tb ? q.slice(0, tb.index) : q, own, '| table ' + cols].filter(Boolean).join('\n'); }
        if (!q) return set(res, h('p', { class: 'dim' }, 'Choose at least one field.')); const p = CF.spl.pipeline(q, CF.toEvents(l.text)), props = CF.toProps(q, r.st);
        set(res, h('h2', {}, 'Add this to your Splunk search'), dup && UI.msg('warn', 'Two fields had the same name.', 'One got a number at the end.'), UI.code(q), h('div', { class: 'row' }, h('button', { onclick: () => { l.spl = q; l.view = 'run'; draw(); } }, 'Continue with a search'), addBtn(() => 'Splunk extraction:\n' + q)), p.error ? UI.msg('bad', 'The test on your lines failed.', p.error.text) : [h('h2', {}, 'Tested on your lines'), grid(p, 10)],
          props && h('details', {}, h('summary', {}, 'Make the fields permanent'), h('div', { class: 'stack' }, h('p', {}, 'A Splunk admin can put this in props.conf. In Splunk Web it is Settings, Fields, Field extractions, New.'), UI.code(props))));
      }
      const val = h('input', { type: 'text', class: 'mono', value: l.sel ? l.sel.v : '', placeholder: 'Highlight it in a line, or type it', oninput: e => { l.sel = null; val.value = e.target.value; } }), name = h('input', { type: 'text', placeholder: 'Example: customer_id' }), say = h('div'), lines = r.events.slice(0, 25);
      const add = () => { const n = name.value.trim(), v = val.value.trim(); let s = l.sel; if (!v || !n) return set(say, UI.msg('warn', 'Fill in both boxes.', 'Highlight a value in a line above, then give it a name.')); if (!s) { const i = r.events.findIndex(x => x.includes(v)); if (i < 0) return set(say, UI.msg('warn', 'That value is not in your lines.')); s = { i, s: r.events[i].indexOf(v), v }; } const x = CF.makeRex(r.events[s.i], s.s, s.s + s.v.length, n, r.events); if (!x) return set(say, UI.msg('warn', 'No safe pattern was found for this value.', 'Highlight a little more or less, for example the whole word.')); l.own = [...l.own.filter(o => o.name !== x.name), x]; l.sel = null; fields(body); };
      const grab = () => { const g = getSelection(); if (!g.rangeCount || g.isCollapsed) return; const a = g.getRangeAt(0), d = a.startContainer.parentElement, i = d && d.dataset ? d.dataset.i : undefined; if (i === undefined || a.startContainer !== a.endContainer) { if (d && d.closest && d.closest('.picker')) set(say, UI.msg('warn', 'Highlight inside one line only.')); return; } l.sel = { i: +i, s: a.startOffset, v: a.toString() }; const lead = l.sel.v.length - l.sel.v.trimStart().length; l.sel.s += lead; l.sel.v = l.sel.v.trim(); val.value = l.sel.v; set(say, l.sel.v && h('p', { class: 'small' }, 'Now give it a name and choose Add.')); };
      name.addEventListener('keydown', e => { if (e.key === 'Enter') add(); });
      set(body, h('section', { class: 'panel' }, h('div', { class: 'row' }, h('h2', {}, r.name), h('span', { class: 'small dim' }, `${r.total} event${r.total === 1 ? '' : 's'}`)), r.note && h('p', {}, r.note),
        r.fields.length > 0 && [h('div', { class: 'row' }, h('button', { class: 'quiet', onclick: () => { r.fields.forEach(f => { l.off[f.name] = false; }); fields(body); } }, 'Choose all'), h('button', { class: 'quiet', onclick: () => { r.fields.forEach(f => { l.off[f.name] = true; }); fields(body); } }, 'Choose none')), UI.table(['Use', 'Field name', 'Values', 'Found in'], r.fields.map(f => [h('input', { type: 'checkbox', checked: !l.off[f.name], 'aria-label': 'Use ' + f.name, onchange: e => { l.off[f.name] = !e.target.checked; result(); } }), h('input', { type: 'text', class: 'mono', value: nm(f), 'aria-label': 'New name for ' + f.name, oninput: e => { l.names[f.name] = e.target.value; soon(); } }), h('span', { class: 'mono' }, f.values.slice(0, 3).map(v => v.length > 60 ? v.slice(0, 60) + '...' : v).join(', ') + (f.distinct > 3 ? ` and ${f.distinct - 3} more` : '')), `${f.hits} of ${r.total}`]), ['tight', 'tight', 'long', 'tight'])],
        l.own.length > 0 && [h('h3', {}, 'Your own fields'), UI.table(['Field name', 'Regex', 'Found in', ''], l.own.map(o => [h('span', { class: 'mono' }, o.name), h('span', { class: 'mono' }, o.re), `${o.hits} of ${r.total}`, h('button', { class: 'quiet', onclick: () => { l.own = l.own.filter(x => x !== o); fields(body); } }, 'Remove')]), ['tight', 'long', 'tight', 'tight'])],
        h('h2', {}, 'Something missing? Highlight it'), h('p', {}, 'Highlight a value in one of your lines, give it a name, and the app writes the rex.'), h('div', { class: 'picker', onmouseup: () => setTimeout(grab, 0), ontouchend: () => setTimeout(grab, 300) }, lines.map((x, i) => h('div', { 'data-i': i }, x))), h('div', { class: 'row', style: 'align-items:end' }, UI.field('Value', val), UI.field('Name for it', name), h('button', { class: 'main', onclick: add }, 'Add')), say), res);
      const soon = UI.debounce(result, 250); result();
    }
    function search(body) {
      const res = h('section', { class: 'panel' }), SX = [['Count failures by address', LOGS[0][1], 'index=main "Failed password"\n| rex "for (?:invalid user )?(?<user>\\S+) from (?<src_ip>\\S+)"\n| stats count dc(user) as accounts values(user) as names by src_ip\n| sort - count'], ['Upload size in KB', LOGS[1][1], 'index=fw action="accept"\n| eval kb=round(sentbyte/1024, 1), size=if(kb > 4, "large", "small")\n| table _time, user, srcip, dstip, kb, size'], ['Pull out the mail domain', LOGS[2][1], 'index=app "Login failed"\n| rex "\\((?<email>[^)]+)\\) at (?<src_ip>\\S+)"\n| eval domain=mvindex(split(email, "@"), 1)\n| stats count by src_ip, domain']];
      const q = UI.editor(l.spl, v => { l.spl = v; soon(); }, { rows: 7, 'aria-label': 'Splunk search' });
      async function run() {
        const me = ++turn, ev = CF.toEvents(l.text); if (!l.spl.trim()) return set(res, h('p', { class: 'dim' }, 'Write a search.'));
        try { for (const p of CF.spl.patterns(l.spl)) await CF.matchSafe(p, '', l.text.slice(0, 50000)); } catch (e) { if (me === turn) set(res, UI.msg('bad', 'A regex in this search does not work.', e.message)); return; } if (me !== turn) return;
        let p; try { p = CF.spl.pipeline(l.spl, ev); } catch (e) { return set(res, UI.msg('bad', e.message, e.hint)); }
        set(res, p.error && UI.msg('bad', p.error.text, p.error.hint), h('h2', {}, p.error ? 'Result up to that step' : p.rows.length === 1 ? '1 row' : `${p.rows.length} rows`), grid(p, 200), h('h2', {}, 'What each step did'), UI.lines(p.steps.map(s => ({ code: s.code, text: [s.before === s.after ? `${s.after} row${s.after === 1 ? '' : 's'}, as before.` : `${s.before} row${s.before === 1 ? '' : 's'} went in and ${s.after} came out.`, s.info].filter(Boolean) })).concat(p.error ? [{ code: p.error.code, text: ['The search stopped here.'], sev: 'high' }] : [])), h('div', { class: 'row' }, h('button', { onclick: () => { UI.openRule(l.spl, 'spl'); location.hash = '#convert'; } }, 'Explain and convert this search')));
      }
      const soon = UI.debounce(run, 300);
      set(body, h('section', { class: 'panel' }, h('p', {}, 'This is a small copy of Splunk. It runs your search on the lines above, so you can test rex, eval, where and stats without touching the real system.'), q, h('div', { class: 'row' }, h('span', { class: 'small dim' }, 'Try:'), SX.map(([n, t, s]) => h('button', { onclick: () => { ed.value = l.text = t; q.value = l.spl = s; reset(); run(); } }, n)))), res); run();
    }
    const later = UI.debounce(draw, 300); set(box, h('section', { class: 'panel' }, h('div', { class: 'row' }, ex), ed, h('div', { class: 'row between' }, h('span', { class: 'small dim' }, 'Your logs stay on this computer.'), h('button', { class: 'quiet', onclick: () => { ed.value = l.text = ''; reset(); draw(); ed.focus(); } }, 'Clear'))), out); draw();
  };

  /* ---------- email ---------- */
  const m = { text: '' };
  const MAIL = `Return-Path: <bounce@mail.billing-help.example>
Received: from mx.corp.example (10.0.0.5) by inbox.corp.example with ESMTPS; Sun, 20 Dec 2026 09:14:10 +0530
Received: from smtp7.billing-help.example (smtp7.billing-help.example [203.0.113.45])
 by mx.corp.example (Postfix) with ESMTPS id 4F2A1
 for <asha@corp.example>; Sun, 20 Dec 2026 09:14:02 +0530 (IST)
Received: from laptop (unknown [192.168.1.4]) by smtp7.billing-help.example; Sun, 20 Dec 2026 03:43:55 +0000
Authentication-Results: mx.corp.example; spf=fail smtp.mailfrom=mail.billing-help.example;
 dkim=none; dmarc=fail (p=REJECT) header.from=microsoft.com
From: =?UTF-8?B?TWljcm9zb2Z0IFN1cHBvcnQ=?= <security@microsoft.com>
Reply-To: helpdesk@account-fix.example
To: asha@corp.example
Subject: =?utf-8?Q?Action_required:_your_password_expires_today?=
Date: Sun, 20 Dec 2026 09:13:50 +0530
Message-ID: <123@smtp7.billing-help.example>
Content-Type: text/html

<p>Keep your password: <a href="https://micros0ft-login.example.top/?e=YXNoYUBjb3JwLmV4YW1wbGU=">https://login.microsoftonline.com</a></p>`;
  T.email = (box) => {
    const out = h('div', { class: 'stack', style: 'gap:18px' }), own = UI.store.get('domains', '');
    const ed = UI.editor(m.text, v => { m.text = v; later(); }, { rows: 10, 'aria-label': 'Email headers', placeholder: 'Paste the full headers, or the whole email source' });
    const RESULT = { pass: 'ok', fail: 'bad', softfail: 'warn', permerror: 'warn', temperror: 'warn', none: 'warn', neutral: 'warn' };
    function run() {
      if (!m.text.trim()) return set(out, h('section', { class: 'panel' }, h('p', { class: 'dim' }, 'The result appears here.'))); const r = CF.readMail(m.text, UI.store.get('domains', '').split(/[\s,;]+/).filter(Boolean)); if (!r) return set(out, UI.msg('warn', 'These do not look like email headers.', 'They have lines such as Received:, From: and Authentication-Results:. See below how to copy them.'));
      const who = (a) => a.addr ? h('span', { class: 'mono' }, (a.name ? a.name + ' ' : '') + '<' + a.addr + '>') : h('span', { class: 'dim' }, 'Not there'), hi = r.level === 'high';
      set(out, h('section', { class: 'panel' }, UI.msg({ high: 'bad', medium: 'warn', low: 'info', none: 'info' }[r.level], hi ? 'Strong signs of a fake or harmful email.' : r.level === 'medium' ? 'Suspicious. Check the points below.' : r.level === 'low' ? 'Only weak signs.' : 'No warning sign was found in the headers.', hi || r.level === 'medium' ? '' : 'That does not prove it is safe. A stolen real account passes every check, so also look at the content.'), r.flags.length > 0 && UI.flags(r.flags), h('div', { class: 'row' }, addBtn(() => `Email from ${CF.defang(r.from.addr)}${r.origin ? ` (sent from ${CF.defang(r.origin.ip)})` : ''}, subject "${r.subject}": ${r.flags.filter(f => f.level !== 'good').map(f => f.name).join('; ') || 'no warning sign in the headers'}`))),
        h('div', { class: 'two' }, h('section', { class: 'panel' }, h('h2', {}, 'Who sent it'), UI.table(null, [['From (what the reader sees)', who(r.from)], ['Reply-To (where a reply goes)', who(r.reply)], ['Return-Path (the technical sender)', who(r.ret)], ['To', who(r.to)], ['Subject', r.subject], ['Date', r.date], ['Sent from', r.origin ? [h('span', { class: 'mono' }, r.origin.ip), h('div', { class: 'small dim' }, 'Taken from ' + r.origin.how + '.')] : 'No public address was found.']])),
          h('section', { class: 'panel' }, h('h2', {}, 'Is the sender real?'), r.checks.length ? [UI.table(['Check', 'Result', 'For', 'What it asks'], r.checks.map(c => [h('strong', {}, c.k === 'compauth' ? 'Microsoft' : c.k.toUpperCase()), h('span', { class: 'pill ' + (RESULT[c.result] || '') }, c.result), h('span', { class: 'mono' }, c.dom || ''), [c.ask, h('div', { class: 'small dim' }, c.mean)]]), ['tight', 'tight', 'path', 'long']), h('p', { class: 'small dim' }, `These results were written by ${r.server || 'the mail server'}. Trust them only if that is your own mail system, because a sender can add a fake result line below it.`)] : h('p', {}, 'There are no results in these headers.'))),
        r.hops.length > 0 && h('section', { class: 'panel' }, h('h2', {}, 'The way it travelled, first server on top'), UI.table(['Step', 'From', 'Address', 'To', 'Time', 'Took'], r.hops.map((x, i) => [i + 1, h('span', { class: 'mono' }, x.from || 'Not named'), h('span', { class: 'mono' }, x.ip, x.ip && CF.privateHost(x.ip) && h('span', { class: 'dim' }, ' (internal)')), h('span', { class: 'mono' }, x.by), h('span', { class: 'mono' }, x.ms === null ? '' : CF.showTime(x.ms, null)), x.delay === null ? '' : x.delay < 0 ? '-' + CF.showGap(-x.delay * 1000) : CF.showGap(x.delay * 1000)]), ['tight', '', 'tight', '', 'tight', 'tight']), h('p', { class: 'small dim' }, `Times are in ${CF.zoneName(null)}. Trust the last lines, which your own servers wrote. A sender can fake the first ones.`)),
        (r.links.length > 0 || r.files.length > 0) && h('section', { class: 'panel' }, r.links.length > 0 && [h('h2', {}, 'Links in the email'), UI.table(['Level', 'Opens', 'Text on the link', ''], r.links.slice(0, 50).map(k => [UI.level(k.res.level), h('span', { class: 'mono' }, CF.defang(k.url).slice(0, 200)), k.show.slice(0, 80), h('button', { onclick: () => UI.openUrl(k.url) }, 'Analyze')]), ['tight', 'long', '', 'tight'])], r.files.length > 0 && [h('h2', {}, 'Attachments'), h('ul', { class: 'tree' }, r.files.map(f => h('li', { class: 'mono' }, f)))]),
        h('section', { class: 'panel' }, h('h2', {}, 'Search it in Splunk'), h('p', {}, 'Everyone who got mail from this sender:'), spl('{mail} src_user="{sender}"\n| stats count values(subject) as subjects by recipient', { sender: r.from.addr || 'unknown' }), UI.lookups([r.origin && r.origin.ip, r.from.dom && !CF.brandOf(r.from.dom) && CF.regDomain(r.from.dom), r.reply.dom && r.reply.dom !== r.from.dom && !/^(gmail|outlook|yahoo|hotmail)\./.test(r.reply.dom) && CF.regDomain(r.reply.dom), ...r.links.filter(k => k.res.level === 'high').map(k => k.res.host)]), h('details', {}, h('summary', {}, 'All headers'), h('div', { class: 'stack' }, UI.table(null, r.headers.map(x => [x.k, h('span', { class: 'mono' }, x.v)]))))));
    }
    const later = UI.debounce(run, 300);
    set(box, h('section', { class: 'panel' }, ed, h('div', { class: 'row' }, h('button', { onclick: () => { ed.value = m.text = MAIL; run(); } }, 'Try an example')), UI.field('Your company\'s domains (optional, finds lookalikes)', h('input', { type: 'text', class: 'mono', value: own, placeholder: 'corp.example, corp.in', oninput: e => { UI.store.set('domains', e.target.value); later(); } })), h('details', {}, h('summary', {}, 'How to copy the headers'), h('ul', { class: 'tree' }, h('li', {}, 'Outlook on Windows (classic): open the mail, then File, Properties, Internet headers.'), h('li', {}, 'New Outlook and Outlook on the web: open the mail, then the three dots, View, View message details or View message source.'), h('li', {}, 'Gmail: open the mail, then the three dots, Show original.')))), out); run();
  };

  const TABS = [['url', 'URL'], ['logs', 'Raw logs'], ['email', 'Email header'], ['events', 'Event IDs'], ['timeline', 'Timeline'], ['guides', 'Alert guides'], ['notes', 'Incident note']];
  UI.pages.investigate = (main, sub, extra) => { if (!T[sub]) sub = 'url'; const body = h('div', { class: 'stack', style: 'gap:18px' }); set(main, UI.head('Investigate', 'Tools for the alert in front of you. Nothing you paste leaves this computer.'), UI.tabs(TABS, sub, k => { location.hash = '#investigate/' + k; }, 'Investigation tools'), body); T[sub](body, extra); };
})(globalThis);
