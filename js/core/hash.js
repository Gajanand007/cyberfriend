/* Hashing, all on this computer */
(function (root) {
  const CF = root.CF;
  function md5(b) {
    const K = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0), S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    const len = b.length, n = ((len + 8 >> 6) + 1) * 64, m = new Uint8Array(n); m.set(b); m[len] = 0x80;
    const dv = new DataView(m.buffer); dv.setUint32(n - 8, (len * 8) >>> 0, true); dv.setUint32(n - 4, Math.floor(len / 536870912), true);
    let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    for (let o = 0; o < n; o += 64) {
      let A = a0, B = b0, C = c0, D = d0;
      for (let i = 0; i < 64; i++) {
        let F, g; const r = i >> 4;
        if (r === 0) { F = (B & C) | (~B & D); g = i; } else if (r === 1) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; } else if (r === 2) { F = B ^ C ^ D; g = (3 * i + 5) % 16; } else { F = C ^ (B | ~D); g = (7 * i) % 16; }
        F = (F + A + K[i] + dv.getUint32(o + g * 4, true)) >>> 0; A = D; D = C; C = B; const s = S[r * 4 + i % 4]; B = (B + ((F << s) | (F >>> (32 - s)))) >>> 0;
      }
      a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
    }
    const out = new DataView(new ArrayBuffer(16)); [a0, b0, c0, d0].forEach((v, i) => out.setUint32(i * 4, v, true));
    return hex(new Uint8Array(out.buffer));
  }
  const hex = (b) => [...b].map(x => x.toString(16).padStart(2, '0')).join('');
  /* a direct SHA-256, for the practice shell, which cannot wait for the browser's own */
  function sha256(b) {
    const P = []; for (let n = 2; P.length < 64; n++) if (!P.some(p => n % p === 0)) P.push(n);
    const fr = (x) => Math.floor((x - Math.floor(x)) * 4294967296) | 0, K = P.map(p => fr(Math.cbrt(p))), H = P.slice(0, 8).map(p => fr(Math.sqrt(p)));
    const n = ((b.length + 8 >> 6) + 1) * 64, m = new Uint8Array(n); m.set(b); m[b.length] = 0x80; const dv = new DataView(m.buffer); dv.setUint32(n - 4, b.length * 8); dv.setUint32(n - 8, Math.floor(b.length / 536870912));
    const r = (x, k) => (x >>> k) | (x << (32 - k)), w = new Int32Array(64);
    for (let o = 0; o < n; o += 64) {
      for (let i = 0; i < 64; i++) w[i] = i < 16 ? dv.getInt32(o + i * 4) : (w[i - 16] + (r(w[i - 15], 7) ^ r(w[i - 15], 18) ^ (w[i - 15] >>> 3)) + w[i - 7] + (r(w[i - 2], 17) ^ r(w[i - 2], 19) ^ (w[i - 2] >>> 10))) | 0;
      let [a, c, d, e, f, g, h, k] = H;
      for (let i = 0; i < 64; i++) { const t1 = (k + (r(f, 6) ^ r(f, 11) ^ r(f, 25)) + ((f & g) ^ (~f & h)) + K[i] + w[i]) | 0, t2 = ((r(a, 2) ^ r(a, 13) ^ r(a, 22)) + ((a & c) ^ (a & d) ^ (c & d))) | 0; k = h; h = g; g = f; f = (e + t1) | 0; e = d; d = c; c = a; a = (t1 + t2) | 0; }
      [a, c, d, e, f, g, h, k].forEach((v, i) => { H[i] = (H[i] + v) | 0; });
    }
    return H.map(x => (x >>> 0).toString(16).padStart(8, '0')).join('');
  }
  CF.hashSync = { MD5: md5, SHA256: sha256 };
  CF.hashAll = async (bytes) => {
    const out = { 'MD5': md5(bytes) };
    for (const a of ['SHA-1', 'SHA-256', 'SHA-512']) out[a] = root.crypto && root.crypto.subtle ? hex(new Uint8Array(await root.crypto.subtle.digest(a, bytes))) : 'Open the app at http://localhost to use this one';
    return out;
  };
  CF.HASH_INFO = {
    'MD5': { bits: 128, safe: 'Broken', tone: 'bad', use: 'Two different files can be made with the same MD5, and this takes seconds. It is still common as a quick label for known malware. Do not use it to prove a file is unchanged or to store passwords.' },
    'SHA-1': { bits: 160, safe: 'Broken', tone: 'bad', use: 'A real collision was published in 2017 (SHAttered). You will still see it in older tools and Git. Do not use it for signatures or certificates.' },
    'SHA-256': { bits: 256, safe: 'Safe', tone: 'ok', use: 'The normal choice today for file checks, malware lookups and signatures. No collision is known. It is too fast for storing passwords.' },
    'SHA-512': { bits: 512, safe: 'Safe', tone: 'ok', use: 'Same family as SHA-256 with a longer result, and often faster on 64-bit computers. It is also too fast for storing passwords.' }
  };
  CF.idHash = (h) => {
    h = h.trim(); const r = [], P = (n, w) => r.push({ name: n, why: w });
    if (!h) return r;
    if (/^\$2[abxy]\$\d\d\$/.test(h)) P('bcrypt', 'It starts with $2. Built for passwords, slow on purpose.');
    else if (/^\$argon2(id|i|d)\$/.test(h)) P('Argon2', 'It starts with $argon2. A modern choice for passwords.');
    else if (/^\$6\$/.test(h)) P('sha512crypt', 'It starts with $6$. Common in Linux /etc/shadow.');
    else if (/^\$5\$/.test(h)) P('sha256crypt', 'It starts with $5$. Used in Linux /etc/shadow.');
    else if (/^\$1\$/.test(h)) P('md5crypt', 'It starts with $1$. Old Linux password format, weak today.');
    else if (/^\$y\$/.test(h)) P('yescrypt', 'It starts with $y$. The default on newer Debian, Ubuntu and Fedora.');
    else if (/^[a-f0-9]{32}:[a-f0-9]{32}$/i.test(h)) P('LM:NTLM pair', 'Two 32-character parts, as dumped from Windows.');
    else if (/^[a-f0-9]+$/i.test(h)) {
      const n = h.length;
      if (n === 32) { P('MD5', '32 hex characters. The most likely answer for a file.'); P('NTLM', 'Also 32 hex characters. More likely if it came from Windows accounts.'); }
      else if (n === 40) P('SHA-1', '40 hex characters.');
      else if (n === 56) P('SHA-224', '56 hex characters.');
      else if (n === 64) P('SHA-256', '64 hex characters. SHA3-256 has the same length but is rare.');
      else if (n === 96) P('SHA-384', '96 hex characters.');
      else if (n === 128) P('SHA-512', '128 hex characters.');
      else if (n === 8) P('CRC32', '8 hex characters. A checksum, not a security hash.');
    } else if (/^[A-Za-z0-9+/]+={0,2}$/.test(h) && h.length % 4 === 0) P('Probably Base64, not a hash', 'It has letters beyond a-f. Try the decoder.');
    return r;
  };
})(globalThis);
