/* Encoding and decoding, one step at a time or peeled automatically */
(function (root) {
  const CF = root.CF;
  const toBytes = (s) => new TextEncoder().encode(s), bin = (b) => { let s = ''; for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode(...b.subarray(i, i + 8192)); return s; };
  const fromB64 = (s) => { s = s.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, ''); if (!s || /[^A-Za-z0-9+/]/.test(s) || s.length % 4 === 1) throw new Error('This is not valid Base64.'); return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };
  function utf16le(b) { let s = ''; for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode(b[i] | b[i + 1] << 8); return s.replace(/^\ufeff/, ''); }
  function looks16(b) { if (b.length < 4 || b.length % 2) return false; let z = 0; for (let i = 1; i < b.length; i += 2) if (b[i] === 0) z++; return z / (b.length / 2) > 0.7; }
  function text(b) { if (looks16(b)) return { text: utf16le(b), enc: 'UTF-16LE' }; try { return { text: new TextDecoder('utf-8', { fatal: true }).decode(b), enc: 'UTF-8' }; } catch (e) { return { text: null, enc: 'binary' }; } }
  function readable(s) { if (!s) return 0; let ok = 0; for (const c of s) { const n = c.codePointAt(0); if (n === 9 || n === 10 || n === 13 || (n >= 32 && n < 127) || (n > 160 && n !== 0xfffd)) ok++; } return ok / [...s].length; }
  async function inflate(b, kind) {
    const st = new DecompressionStream(kind), w = st.writable.getWriter(); w.write(b).catch(() => {}); w.close().catch(() => {});
    const r = st.readable.getReader(), out = []; let n = 0;
    for (;;) { const { done, value } = await r.read(); if (done) break; out.push(value); n += value.length; if (n > 5e6) { r.cancel(); throw new Error('The unpacked data is larger than 5 MB, so it was stopped.'); } }
    const all = new Uint8Array(n); let o = 0; out.forEach(x => { all.set(x, o); o += x.length; }); return all;
  }
  const hexDump = (b) => [...b.subarray(0, 256)].map(x => x.toString(16).padStart(2, '0')).join(' ') + (b.length > 256 ? ' ...' : '');
  async function show(b) { // bytes -> best text, unpacking gzip on the way
    if (b[0] === 0x1f && b[1] === 0x8b) { const r = await show(await inflate(b, 'gzip')); return { ...r, extra: 'gzip' + (r.extra ? ' + ' + r.extra : '') }; }
    const t = text(b); if (t.text !== null && readable(t.text) > 0.85) return t;
    try { const u = text(await inflate(b, 'deflate-raw')); if (u.text && readable(u.text) > 0.9) return { ...u, extra: 'deflate' }; } catch (e) { /* not compressed */ }
    const mz = b[0] === 0x4d && b[1] === 0x5a;
    return { text: null, enc: 'binary', hex: hexDump(b), what: mz ? 'This is a Windows program (it starts with MZ). Do not save or run it.' : 'The result is binary data, not text.', bytes: b };
  }
  const html = (s) => s.replace(/&#x([0-9a-f]+);/gi, (m, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&#(\d+);/g, (m, d) => String.fromCodePoint(+d)).replace(/&(lt|gt|quot|apos|nbsp|amp);/g, (m, n) => ({ lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', amp: '&' }[n]));
  const hexIn = (s) => { const h = s.replace(/0x|\\x|%|[\s,:-]/gi, ''); if (!h || h.length % 2 || /[^0-9a-f]/i.test(h)) throw new Error('This is not valid hex. It needs pairs of 0-9 and a-f.'); return Uint8Array.from(h.match(/../g), x => parseInt(x, 16)); };
  const rot13 = (s) => s.replace(/[a-z]/gi, c => String.fromCharCode((c <= 'Z' ? 90 : 122) >= (c = c.charCodeAt(0) + 13) ? c : c - 26));

  CF.DECODERS = {
    base64: { name: 'Base64', dec: async (s) => show(fromB64(s)), enc: (s) => btoa(bin(toBytes(s))), note: 'Turns any data into 64 safe characters. It often ends in = or ==. It is encoding, not encryption: anyone can reverse it.' },
    pwsh: { name: 'PowerShell -EncodedCommand', dec: async (s) => { const m = /-e\w*\s+["']?([A-Za-z0-9+/=]{8,})/i.exec(s), b = fromB64(m ? m[1] : s); return { text: utf16le(b), enc: 'UTF-16LE' }; }, enc: (s) => btoa([...s].flatMap(c => c.split('')).map(c => String.fromCharCode(c.charCodeAt(0) & 255, c.charCodeAt(0) >> 8)).join('')), note: 'Base64 of UTF-16LE text, so the Base64 is full of the letter A. Attackers use it to hide commands.' },
    url: { name: 'URL encoding', dec: async (s) => { try { return { text: decodeURIComponent(s.replace(/\+/g, ' ')), enc: 'UTF-8' }; } catch (e) { return { text: unescape(s), enc: 'Latin-1' }; } }, enc: (s) => encodeURIComponent(s), note: '%20 is a space and %27 is a quote. Look at it in web logs for SQL injection and path traversal.' },
    hex: { name: 'Hex', dec: async (s) => show(hexIn(s)), enc: (s) => [...toBytes(s)].map(b => b.toString(16).padStart(2, '0')).join(' '), note: 'Two characters (0-9, a-f) for each byte. 0x and \\x prefixes are fine.' },
    html: { name: 'HTML entities', dec: async (s) => ({ text: html(s), enc: 'UTF-8' }), enc: (s) => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`), note: '&lt; is <. Used in web pages and sometimes to hide scripts.' },
    chars: { name: 'Character codes', dec: async (s) => { const n = (s.match(/\d+/g) || []).map(Number).filter(x => x > 0 && x < 65536); if (!n.length) throw new Error('No numbers were found.'); return { text: String.fromCharCode(...n), enc: 'codes' }; }, enc: (s) => s.split('').map(c => c.charCodeAt(0)).join(','), note: 'Scripts build text from numbers, such as [char]73+[char]69+[char]88, which is IEX.' },
    rot13: { name: 'ROT13', dec: async (s) => ({ text: rot13(s), enc: 'letters' }), enc: rot13, note: 'Moves each letter 13 places. Common in capture-the-flag puzzles.' },
    reverse: { name: 'Reversed text', dec: async (s) => ({ text: [...s].reverse().join(''), enc: 'text' }), enc: (s) => [...s].reverse().join(''), note: 'A simple trick to hide words such as "exe.dmc".' }
  };

  /* choose the next layer: returns {name, piece, whole} or null */
  function nextLayer(s) {
    const t = s.trim(); let m;
    if ((m = /-e(?:nc|ncodedcommand|c|n|nco\w*)?\s+["']?([A-Za-z0-9+/]{16,}={0,2})/i.exec(t))) return { k: 'pwsh', piece: m[1] };
    if ((m = /FromBase64String\(\s*["']([A-Za-z0-9+/=\s]{8,})["']/i.exec(t))) return { k: 'base64', piece: m[1] };
    if (/^(?:(?:0x|\\x)?[0-9a-f]{2}[\s,]*){6,}$/i.test(t) && ![32, 40, 64, 128].includes(t.length)) return { k: 'hex', piece: t };
    if (/^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$/i.test(t)) return null; // a hash, not an encoding
    if (/^[A-Za-z0-9+/_\s-]{8,}={0,2}$/.test(t) && !/\s\S+\s/.test(t.replace(/\r?\n/g, '')) && t.replace(/[\s=]/g, '').length % 4 !== 1) return { k: 'base64', piece: t };
    if ((t.match(/%[0-9a-f]{2}/gi) || []).length >= 2) return { k: 'url', piece: t };
    if (/&#?\w+;/.test(t)) return { k: 'html', piece: t };
    if ((t.match(/\[char\]\s*\d+/gi) || []).length >= 3) return { k: 'chars', piece: (t.match(/\[char\]\s*\d+/gi) || []).join(',') };
    if (/^\s*(\d{2,3}\s*[,\s]\s*){5,}\d{2,3}\s*$/.test(t)) return { k: 'chars', piece: t };
    if ((m = /["']([A-Za-z0-9+/]{40,}={0,2})["']/.exec(t))) return { k: 'base64', piece: m[1] };
    return null;
  }
  CF.peel = async (input) => {
    const steps = []; let cur = input;
    for (let i = 0; i < 12; i++) {
      const n = nextLayer(cur); if (!n) break;
      let r; try { r = await CF.DECODERS[n.k].dec(n.piece); } catch (e) { break; }
      const label = CF.DECODERS[n.k].name + (r.extra ? ' + ' + r.extra : '');
      if (r.text === null) { if (n.k === 'base64' && /^[A-Za-z]+$/.test(n.piece)) break; steps.push({ name: label, out: null, hex: r.hex, what: r.what }); break; }
      if (readable(r.text) < 0.85 || r.text === cur) break;
      steps.push({ name: label, out: r.text, part: n.piece.length < cur.trim().length }); cur = r.text;
    }
    return { steps, final: cur };
  };

  /* ---------- finding, defanging and masking ---------- */
  const TLD_FILE = /\.(exe|dll|ps1|bat|cmd|vbs|js|txt|log|php|html?|docx?|xlsx?|pdf|zip|py|sh|sys|tmp|dat|json|xml|yml|yaml|conf|cfg|ini|lnk|msi)$/i;
  CF.refang = (s) => s.replace(/hxxp/gi, 'http').replace(/\[\.\]|\(\.\)|\[dot\]/gi, '.').replace(/\[:\]/g, ':').replace(/\[@\]|\[at\]/gi, '@');
  CF.defang = (s) => s.replace(/\bhttp(s?):\/\//gi, 'hxxp$1://').replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, '$1[.]$2[.]$3[.]$4').replace(/\b((?:[a-z0-9-]+\.)+[a-z]{2,24})\b/gi, d => TLD_FILE.test(d) ? d : d.replace(/\.(?=[^.]*$)/, '[.]'));
  CF.iocs = (s) => {
    s = CF.refang(s); const u = (re, f) => [...new Set((s.match(re) || []).map(x => x.replace(/[.,;)\]]+$/, '')))].filter(f || (() => true));
    const urls = u(/https?:\/\/[^\s"'<>]+/gi), email = u(/\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b/g);
    return [['IP addresses', u(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g)], ['URLs', urls], ['Domains', u(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi, d => !TLD_FILE.test(d) || urls.some(x => x.includes('//' + d)))], ['Email addresses', email], ['SHA-256', u(/\b[a-f0-9]{64}\b/gi)], ['SHA-1', u(/\b[a-f0-9]{40}\b/gi)], ['MD5', u(/\b[a-f0-9]{32}\b/gi)], ['CVEs', u(/\bCVE-\d{4}-\d{4,7}\b/gi)], ['Files', u(/\b[\w-]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|msi|lnk|sys|php|docm|xlsm)\b/gi)]].filter(x => x[1].length);
  };
  CF.mask = (s, words) => {
    const map = {}, n = {}; const tag = (k, v) => { const key = k + '|' + v.toLowerCase(); if (!map[key]) { n[k] = (n[k] || 0) + 1; map[key] = { from: v, to: `${k}_${n[k]}` }; } return map[key].to; };
    (words || []).filter(Boolean).sort((a, b) => b.length - a.length).forEach(w => { s = s.replace(new RegExp(CF.model.reEsc(w), 'gi'), v => tag('NAME', v)); });
    s = s.replace(/\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b/g, v => tag('EMAIL', v));
    s = s.replace(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g, v => tag('IP', v));
    s = s.replace(/(\\Users\\|\/home\/)([^\\/\s"']+)/gi, (m, a, v) => /^(public|default|all users)$/i.test(v) || /^(NAME|USER)_\d+$/.test(v) ? m : a + tag('USER', v));
    s = s.replace(/\b(user(?:name)?|account(?:name|_name)?|targetusername|subjectusername)(\s*[=:]\s*"?)([^\s",;]+)/gi, (m, a, b, v) => /^(NAME|USER|EMAIL)_\d+$/.test(v) || /^(SYSTEM|root)$/i.test(v) ? m : a + b + tag('USER', v));
    s = s.replace(/\b(host(?:name)?|computer(?:name)?|workstation(?:name)?|device(?:name)?)(\s*[=:]\s*"?)([^\s",;]+)/gi, (m, a, b, v) => /^(NAME|HOST|IP)_\d+$/.test(v) ? m : a + b + tag('HOST', v));
    s = s.replace(/\b(password|passwd|pwd|token|api[_-]?key|secret)(\s*[=:]\s*"?)([^\s",;]+)/gi, (m, a, b) => a + b + 'REMOVED');
    return { text: s, map: Object.values(map) };
  };
})(globalThis);
