// fallback-engine.js — pure-JS reference implementation of engine.cpp.
//
// Used ONLY when neither the Emscripten glue (engine.js) nor the raw
// engine.wasm module can load in the worker (e.g. a preview environment
// without a service worker for src/ files). Semantics mirror engine.cpp:
// streaming carry-over, BMH-equivalent search (native indexOf), the same
// finite-state PII detectors, SHA-256 + HMAC-SHA256, Shannon entropy,
// top-K tokens, and the binary struct inspector. Exposes the same adapter
// interface the worker uses for the WASM builds:
//   init(cfg) / process(Uint8Array)->Uint8Array / finalizeAll()->Uint8Array
//   stats()->object / dispose()
(function (global) {
  'use strict';

  // ---------------------------------------------------------- SHA-256 --
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  function Sha256() {
    this.h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    this.len = 0;
    this.buf = new Uint8Array(64);
    this.buflen = 0;
  }
  Sha256.prototype._block = function (p) {
    const w = new Array(64);
    const dv = new DataView(p.buffer, p.byteOffset, 64);
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, h] = this.h;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + w[i]) | 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const mj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + mj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    this.h = [(this.h[0] + a) | 0, (this.h[1] + b) | 0, (this.h[2] + c) | 0, (this.h[3] + d) | 0,
      (this.h[4] + e) | 0, (this.h[5] + f) | 0, (this.h[6] + g) | 0, (this.h[7] + h) | 0];
  };
  Sha256.prototype.update = function (data) {
    this.len += data.length;
    let off = 0;
    while (off < data.length) {
      const take = Math.min(data.length - off, 64 - this.buflen);
      this.buf.set(data.subarray(off, off + take), this.buflen);
      this.buflen += take; off += take;
      if (this.buflen === 64) { this._block(this.buf); this.buflen = 0; }
    }
  };
  Sha256.prototype.digestHex = function () {
    const c = Object.create(Sha256.prototype);
    c.h = this.h.slice(); c.len = this.len; c.buf = this.buf.slice(); c.buflen = this.buflen;
    const bitsHi = Math.floor(c.len / 0x20000000), bitsLo = (c.len << 3) >>> 0;
    const feed = (b) => { c.buf[c.buflen++] = b; if (c.buflen === 64) { c._block(c.buf); c.buflen = 0; } };
    feed(0x80);
    while (c.buflen !== 56) feed(0);
    for (let i = 3; i >= 0; i--) feed((bitsHi >>> (8 * i)) & 255);
    for (let i = 3; i >= 0; i--) feed((bitsLo >>> (8 * i)) & 255);
    return c.h.map((x) => (x >>> 0).toString(16).padStart(8, '0')).join('');
  };
  function sha256Hex(bytes) { const s = new Sha256(); s.update(bytes); return s.digestHex(); }
  function hmacHex(keyBytes, msgBytes) {
    let k = keyBytes;
    if (k.length > 64) { const s = new Sha256(); s.update(k); const hex = s.digestHex(); k = new Uint8Array(32); for (let i = 0; i < 32; i++) k[i] = parseInt(hex.substr(i * 2, 2), 16); }
    const ipad = new Uint8Array(64), opad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) { const b = i < k.length ? k[i] : 0; ipad[i] = b ^ 0x36; opad[i] = b ^ 0x5c; }
    const inner = new Sha256(); inner.update(ipad); inner.update(msgBytes);
    const ih = inner.digestHex(); const ib = new Uint8Array(32);
    for (let i = 0; i < 32; i++) ib[i] = parseInt(ih.substr(i * 2, 2), 16);
    const outer = new Sha256(); outer.update(opad); outer.update(ib);
    return outer.digestHex();
  }

  // ------------------------------------------------------- char helpers --
  const isDigitC = (c) => c >= 48 && c <= 57;
  const isAlphaC = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const isAlnumC = (c) => isAlphaC(c) || isDigitC(c);
  const isHexC = (c) => isDigitC(c) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
  const lowerC = (c) => (c >= 65 && c <= 90) ? c + 32 : c;
  const DOT = 46, AT = 64, COLON = 58, DASH = 45, UND = 95, PCT = 37, PLUS = 43, SPACE = 32;

  function latin1Decode(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i += 16384) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + 16384, bytes.length)));
    }
    return s;
  }
  function latin1Encode(str) {
    const out = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 255;
    return out;
  }
  function utf8Bytes(str) { return new TextEncoder().encode(str); }

  // C printf %.6g
  function fmtG6(v) {
    if (Number.isNaN(v)) return 'nan';
    if (!Number.isFinite(v)) return v > 0 ? 'inf' : '-inf';
    if (v === 0) return '0';
    const sign = v < 0 ? '-' : '';
    const eStr = Math.abs(v).toExponential(5); // d.ddddde±X
    const ePos = eStr.indexOf('e');
    let digits = eStr.slice(0, ePos).replace('.', '').replace(/0+$/, '');
    if (digits === '') digits = '0';
    const exp = parseInt(eStr.slice(ePos + 1), 10);
    if (exp < -4 || exp >= 6) {
      const mant = digits.length > 1 ? digits[0] + '.' + digits.slice(1) : digits[0];
      const es = (exp < 0 ? '-' : '+') + String(Math.abs(exp)).padStart(2, '0');
      return sign + mant + 'e' + es;
    }
    if (exp >= 0) {
      const intPart = digits.slice(0, exp + 1).padEnd(exp + 1, '0');
      const frac = digits.slice(exp + 1);
      return sign + intPart + (frac ? '.' + frac : '');
    }
    return sign + '0.' + '0'.repeat(-exp - 1) + digits;
  }

  // ------------------------------------------------------------ detectors --
  // All operate on a latin1 string; return end index or -1.
  function matchIpv4(s, i) {
    const n = s.length;
    if (i >= n || !isDigitC(s.charCodeAt(i))) return -1;
    if (i > 0 && (isDigitC(s.charCodeAt(i - 1)) || s.charCodeAt(i - 1) === DOT)) return -1;
    let p = i;
    for (let oct = 0; oct < 4; oct++) {
      let val = 0, cnt = 0;
      while (p < n && isDigitC(s.charCodeAt(p)) && cnt < 3) { val = val * 10 + (s.charCodeAt(p) - 48); p++; cnt++; }
      if (cnt === 0 || val > 255) return -1;
      if (oct < 3) {
        if (p >= n || s.charCodeAt(p) !== DOT) return -1;
        p++;
        if (p >= n || !isDigitC(s.charCodeAt(p))) return -1;
      }
    }
    if (p < n && (isDigitC(s.charCodeAt(p)) || s.charCodeAt(p) === DOT)) return -1;
    return p;
  }
  function matchEmail(s, i) {
    const n = s.length;
    if (i >= n || !isAlnumC(s.charCodeAt(i))) return -1;
    let p = i;
    while (p < n) { const c = s.charCodeAt(p); if (isAlnumC(c) || c === DOT || c === UND || c === PCT || c === PLUS || c === DASH) p++; else break; }
    if (p >= n || s.charCodeAt(p) !== AT || p === i || s.charCodeAt(p - 1) === DOT) return -1;
    let q = p + 1; const dstart = q;
    while (q < n) { const c = s.charCodeAt(q); if (isAlnumC(c) || c === DOT || c === DASH) q++; else break; }
    while (q > dstart && (s.charCodeAt(q - 1) === DOT || s.charCodeAt(q - 1) === DASH)) q--;
    let lastDot = -1;
    for (let k = dstart; k < q; k++) if (s.charCodeAt(k) === DOT) lastDot = k;
    if (lastDot < 0 || lastDot === dstart) return -1;
    if (q - (lastDot + 1) < 2) return -1;
    for (let k = lastDot + 1; k < q; k++) if (!isAlphaC(s.charCodeAt(k))) return -1;
    return q;
  }
  function luhnOk(dig) {
    let sum = 0;
    for (let i = 0; i < dig.length; i++) {
      let d = dig.charCodeAt(dig.length - 1 - i) - 48;
      if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; }
      sum += d;
    }
    return sum % 10 === 0;
  }
  function matchCc(s, i) {
    const n = s.length;
    if (i >= n || !isDigitC(s.charCodeAt(i))) return -1;
    if (i > 0 && isDigitC(s.charCodeAt(i - 1))) return -1;
    let p = i, dig = '';
    while (p < n) {
      const c = s.charCodeAt(p);
      if (isDigitC(c)) { dig += s[p]; p++; }
      else if ((c === SPACE || c === DASH) && dig.length > 0 && p + 1 < n && isDigitC(s.charCodeAt(p + 1))) p++;
      else break;
    }
    if (dig.length < 13 || dig.length > 19) return -1;
    if (!luhnOk(dig)) return -1;
    return p;
  }
  // Japanese enterprise PII. kind: 8 = MyNumber, 9 = Corporate Number, 10 = JP phone.
  function myNumberOk(s, i) {  // s[i..i+11] are digits
    let sum = 0;
    for (let nn = 1; nn <= 11; nn++) {
      const p = s.charCodeAt(i + 11 - nn) - 48;
      const q = nn <= 6 ? nn + 1 : nn - 5;
      sum += p * q;
    }
    const r = sum % 11;
    const c = r <= 1 ? 0 : 11 - r;
    return (s.charCodeAt(i + 11) - 48) === c;
  }
  function corpNumberOk(s, i) {  // s[i..i+12] are digits
    let sum = 0;
    for (let nn = 1; nn <= 12; nn++) {
      const p = s.charCodeAt(i + 13 - nn) - 48;
      sum += p * (nn % 2 === 1 ? 1 : 2);
    }
    const c = 9 - (sum % 9);
    return (s.charCodeAt(i) - 48) === c;
  }
  function matchJp(s, i, info) {
    const n = s.length;
    if (i >= n || !isDigitC(s.charCodeAt(i))) return -1;
    if (i > 0 && isDigitC(s.charCodeAt(i - 1))) return -1;
    let runEnd = i;
    while (runEnd < n && isDigitC(s.charCodeAt(runEnd))) runEnd++;
    const L = runEnd - i;
    const isMobilePrefix = s[i] === '0' && (s.startsWith('070', i) || s.startsWith('080', i) || s.startsWith('090', i));
    if (L === 12 && myNumberOk(s, i)) { info.kind = 8; return runEnd; }
    if (L === 13 && corpNumberOk(s, i)) { info.kind = 9; return runEnd; }
    if (L === 11 && isMobilePrefix) { info.kind = 10; return runEnd; }
    if (s.charCodeAt(i) !== 48) return -1;  // phones start with 0
    const pats = [[3, 4, true], [2, 4, false], [3, 3, false], [4, 2, false]];
    for (const [pre, mid, mobile] of pats) {
      const p = i + pre;
      if (runEnd !== p || p >= n || s.charCodeAt(p) !== DASH) continue;
      if (mobile) { if (!isMobilePrefix) continue; }
      else if (i + 1 >= n || s.charCodeAt(i + 1) === 48) continue;
      const q = p + 1;
      if (q + mid > n) continue;
      let ok = true;
      for (let k = 0; k < mid; k++) if (!isDigitC(s.charCodeAt(q + k))) ok = false;
      if (!ok) continue;
      const r = q + mid;
      if (r >= n || s.charCodeAt(r) !== DASH) continue;
      if (r + 5 > n) continue;
      ok = true;
      for (let k = 0; k < 4; k++) if (!isDigitC(s.charCodeAt(r + 1 + k))) ok = false;
      if (!ok) continue;
      const e = r + 5;
      if (e < n && isDigitC(s.charCodeAt(e))) continue;
      if (e < n && s.charCodeAt(e) === DASH && e + 1 < n && isDigitC(s.charCodeAt(e + 1))) continue;
      info.kind = 10; return e;
    }
    return -1;
  }
  const isB64UrlC = (c) => isAlnumC(c) || c === DASH || c === UND;
  function matchJwt(s, i) {
    const n = s.length;
    if (i + 2 >= n || s[i] !== 'e' || s[i + 1] !== 'y' || s[i + 2] !== 'J') return -1;
    if (i > 0 && (isB64UrlC(s.charCodeAt(i - 1)) || s.charCodeAt(i - 1) === DOT)) return -1;
    let p = i, segStart = i, dots = 0, ok = true;
    while (p < n && (isB64UrlC(s.charCodeAt(p)) || s.charCodeAt(p) === DOT)) {
      if (s.charCodeAt(p) === DOT) { if (p === segStart) ok = false; dots++; segStart = p + 1; }
      p++;
    }
    while (p > i && s.charCodeAt(p - 1) === DOT) p--;
    if (!ok || dots < 2 || dots > 3) return -1;
    if (p - i < 20 || segStart >= p) return -1;
    return p;
  }
  function matchIpv6(s, i) {
    const n = s.length;
    if (i >= n || !(isHexC(s.charCodeAt(i)) || s.charCodeAt(i) === COLON)) return -1;
    if (i > 0 && (isHexC(s.charCodeAt(i - 1)) || s.charCodeAt(i - 1) === COLON)) return -1;
    let p = i, groups = 0, dc = false, v4 = false, allTwo = true;
    if (s.charCodeAt(p) === COLON) {
      if (p + 1 < n && s.charCodeAt(p + 1) === COLON) { dc = true; p += 2; } else return -1;
    }
    while (p < n) {
      const gs = p; let cnt = 0;
      while (p < n && isHexC(s.charCodeAt(p)) && cnt < 4) { p++; cnt++; }
      if (cnt === 0) {
        if (s.charCodeAt(p) === COLON && p + 1 < n && s.charCodeAt(p + 1) === COLON && !dc) { dc = true; p += 2; continue; }
        break;
      }
      if (p < n && isHexC(s.charCodeAt(p))) return -1;
      groups++;
      if (cnt !== 2) allTwo = false;
      if (p < n && s.charCodeAt(p) === DOT) {
        const vend = matchIpv4(s, gs);
        if (vend < 0) return -1;
        v4 = true; p = vend; break;
      }
      if (p < n && s.charCodeAt(p) === COLON) {
        if (p + 1 < n && s.charCodeAt(p + 1) === COLON) {
          if (dc) return -1;
          dc = true; p += 2;
          if (p >= n) break;
          continue;
        }
        p++;
        if (p >= n) return -1;
        continue;
      }
      break;
    }
    if (groups === 0) return (dc && p - i === 2) ? p : -1;
    if (!(dc || groups >= 5 || v4)) return -1;
    if (allTwo && groups === 6 && !dc && !v4) return -1;
    if (p < n && (isHexC(s.charCodeAt(p)) || s.charCodeAt(p) === COLON)) return -1;
    return p;
  }
  const isTokenC = (c) => isAlnumC(c) || c === DOT || c === UND || c === 126 || c === PLUS || c === 47 || c === 61 || c === DASH;
  function startsCI(s, i, word) {
    if (i + word.length > s.length) return false;
    for (let j = 0; j < word.length; j++) if (lowerC(s.charCodeAt(i + j)) !== lowerC(word.charCodeAt(j))) return false;
    return true;
  }
  const SECRET_KEYS = ['password', 'passwd', 'api_key', 'apikey', 'api-key', 'secret', 'access_token', 'auth_token', 'token'];
  function matchApiKey(s, i) {
    const n = s.length;
    if (i > 0) { const pc = s.charCodeAt(i - 1); if (isAlnumC(pc) || pc === UND || pc === DASH) return -1; }
    const tokenRun = (p, minLen) => { let q = p; while (q < n && isTokenC(s.charCodeAt(q))) q++; return (q - p >= minLen) ? q : -1; };
    if (startsCI(s, i, 'bearer')) {
      let p = i + 6;
      if (p < n && (s.charCodeAt(p) === SPACE || s.charCodeAt(p) === 9)) {
        while (p < n && (s.charCodeAt(p) === SPACE || s.charCodeAt(p) === 9)) p++;
        const e = tokenRun(p, 10); if (e > 0) return e;
      }
    }
    for (const k of SECRET_KEYS) {
      if (!startsCI(s, i, k)) continue;
      let p = i + k.length;
      while (p < n && s.charCodeAt(p) === SPACE) p++;
      if (p < n && (s.charCodeAt(p) === 61 || s.charCodeAt(p) === COLON)) {
        p++;
        while (p < n && s.charCodeAt(p) === SPACE) p++;
        let q = p;
        while (q < n) { const c = s.charCodeAt(q); if (c === SPACE || c === 9 || c === 10 || c === 13 || c === 34 || c === 39 || c === 44) break; q++; }
        if (q - p >= 4) return q;
      }
    }
    if (startsCI(s, i, 'sk-')) { const e = tokenRun(i + 3, 16); if (e > 0) return e; }
    if (startsCI(s, i, 'ghp_')) { const e = tokenRun(i + 4, 20); if (e > 0) return e; }
    if (s[i] === 'x' && s[i + 1] === 'o' && s[i + 2] === 'x' && 'baprs'.indexOf(s[i + 3]) >= 0 && s[i + 4] === '-') {
      const e = tokenRun(i + 5, 10); if (e > 0) return e;
    }
    if (s.substr(i, 4) === 'AKIA' && i + 20 <= n) {
      let ok = true;
      for (let k = i + 4; k < i + 20; k++) { const c = s.charCodeAt(k); if (!((c >= 65 && c <= 90) || isDigitC(c))) { ok = false; break; } }
      if (ok) return i + 20;
    }
    return -1;
  }

  // --------------------------------------------------------------- engine --
  const DET = { EMAIL: 1, IPV4: 2, IPV6: 4, CC: 8, JWT: 16, CUSTOM: 32, APIKEY: 64, JP: 128 };
  const WIDTH_SIZES = [1, 2, 4, 8, 4, 8, 4, 8];

  function createFallbackEngine() {
    const E = {
      mode: 1, action: 0, detectors: 0xff, width: 2, endianBig: 0, stride: 0,
      offsetSkip: 0, filterOnly: 1, pattern: '', patBytes: new Uint8Array(0), patIsHex: false,
      patStr: '', keywords: [], salt: '',
      inSha: new Sha256(), outSha: new Sha256(), carryStr: '', carryBin: new Uint8Array(0),
      finalized: false, inputBytes: 0, outputBytes: 0, totalLines: 0, matchedLines: 0,
      matchedOcc: 0, redactions: 0, cEmail: 0, cIpv4: 0, cIpv6: 0, cCc: 0, cJwt: 0, cCustom: 0,
      cApiKey: 0, cJpMy: 0, cJpCorp: 0, cJpPhone: 0, hist: new Array(256).fill(0), records: 0, trailingBytes: 0, skippedOffset: 0,
      numMin: 0, numMax: 0, numSum: 0, numCount: 0, numNan: 0, topTokens: new Map(),
    };
    const effStride = () => { const ws = WIDTH_SIZES[E.width & 7]; return E.stride <= 0 ? ws : Math.max(E.stride, ws); };

    function rebuildPattern() {
      E.patBytes = new Uint8Array(0); E.patIsHex = false; E.patStr = '';
      if (E.mode === 1) {
        const p = E.pattern;
        const hexPrefix = p.length > 4 && p.slice(0, 4) === 'hex:';
        const oxPrefix = p.length > 2 && p.slice(0, 2).toLowerCase() === '0x';
        if (hexPrefix || oxPrefix) {
          const hex = p.slice(hexPrefix ? 4 : 2).replace(/\s/g, '');
          if (hex.length > 0 && hex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(hex)) {
            E.patIsHex = true;
            E.patBytes = new Uint8Array(hex.length / 2);
            for (let i = 0; i < E.patBytes.length; i++) E.patBytes[i] = parseInt(hex.substr(i * 2, 2), 16);
          }
        }
        if (!E.patIsHex) E.patBytes = utf8Bytes(E.pattern);
        E.patStr = latin1Decode(E.patBytes);
      } else if (E.mode === 2) {
        E.keywords = E.pattern.split(/[\n,]/).map((w) => w.trim().toLowerCase()).filter((w) => w.length > 0);
      }
    }
    function noteTopTokens(line) {
      if (E.patIsHex) return;
      const re = /[A-Za-z0-9_]{2,}/g;
      let m;
      while ((m = re.exec(line)) !== null) {
        if (E.topTokens.size >= 8192 && !E.topTokens.has(m[0])) break;
        const tok = m[0].slice(0, 32);
        E.topTokens.set(tok, (E.topTokens.get(tok) || 0) + 1);
      }
    }
    function countOccurrences(line) {
      if (!E.patStr) return 0;
      let cnt = 0, pos = 0;
      while (true) {
        const idx = line.indexOf(E.patStr, pos);
        if (idx < 0) break;
        cnt++; pos = idx + 1;
      }
      return cnt;
    }
    // returns latin1 output string for one line (no newline)
    function filterLine(content) {
      E.totalLines++;
      const occ = E.patStr ? countOccurrences(content) : 0;
      const matched = !E.patStr ? true : occ > 0;
      if (matched) {
        E.matchedLines++; E.matchedOcc += occ;
        if (E.patStr) noteTopTokens(content);
      }
      return (matched || !E.filterOnly) ? content : null;
    }
    function replacementFor(spanStr) {
      if (E.action === 1) {
        return 'TOK_' + hmacHex(utf8Bytes(E.salt), latin1Encode(spanStr)).slice(0, 12);
      }
      return '[REDACTED]';
    }
    function matchCustom(s, i) {
      if (!E.keywords.length) return -1;
      if (i > 0 && isAlnumC(s.charCodeAt(i - 1))) return -1;
      for (const kw of E.keywords) {
        if (i + kw.length > s.length) continue;
        let ok = true;
        for (let j = 0; j < kw.length; j++) if (lowerC(s.charCodeAt(i + j)) !== kw.charCodeAt(j)) { ok = false; break; }
        if (!ok) continue;
        const after = i + kw.length;
        if (after < s.length && isAlnumC(s.charCodeAt(after))) continue;
        return after;
      }
      return -1;
    }
    function sanitizeLine(content) {
      E.totalLines++;
      let out = '', i = 0;
      const n = content.length;
      while (i < n) {
        let end = -1, kind = 0;
        const jpInfo = { kind: 0 };
        if ((E.detectors & DET.CUSTOM) && (end = matchCustom(content, i)) > 0) kind = 6;
        else if ((E.detectors & DET.JWT) && (end = matchJwt(content, i)) > 0) kind = 5;
        else if ((E.detectors & DET.APIKEY) && (end = matchApiKey(content, i)) > 0) kind = 7;
        else if ((E.detectors & DET.EMAIL) && (end = matchEmail(content, i)) > 0) kind = 1;
        else if ((E.detectors & DET.IPV4) && (end = matchIpv4(content, i)) > 0) kind = 2;
        else if ((E.detectors & DET.IPV6) && (end = matchIpv6(content, i)) > 0) kind = 3;
        else if ((E.detectors & DET.JP) && (end = matchJp(content, i, jpInfo)) > 0) kind = jpInfo.kind;
        else if ((E.detectors & DET.CC) && (end = matchCc(content, i)) > 0) kind = 4;
        if (kind) {
          out += replacementFor(content.slice(i, end));
          E.redactions++;
          if (kind === 1) E.cEmail++; else if (kind === 2) E.cIpv4++; else if (kind === 3) E.cIpv6++;
          else if (kind === 4) E.cCc++; else if (kind === 5) E.cJwt++; else if (kind === 6) E.cCustom++;
          else if (kind === 8) E.cJpMy++; else if (kind === 9) E.cJpCorp++; else if (kind === 10) E.cJpPhone++;
          else E.cApiKey++;
          i = end;
        } else { out += content[i]; i++; }
      }
      return out;
    }
    function processLines(isFinal, outParts) {
      let start = 0;
      while (true) {
        const nl = E.carryStr.indexOf('\n', start);
        if (nl < 0) break;
        const hasCr = nl > start && E.carryStr.charCodeAt(nl - 1) === 13;
        const content = E.carryStr.slice(start, hasCr ? nl - 1 : nl);
        const r = E.mode === 1 ? filterLine(content) : sanitizeLine(content);
        if (r !== null) outParts.push(r + (hasCr ? '\r' : '') + '\n');
        start = nl + 1;
      }
      if (!isFinal && E.carryStr.length - start > (1 << 20)) {
        let content = E.carryStr.slice(start);
        const hasCr = content.endsWith('\r');
        if (hasCr) content = content.slice(0, -1);
        const r = E.mode === 1 ? filterLine(content) : sanitizeLine(content);
        if (r !== null) outParts.push(r + (hasCr ? '\r' : ''));
        start = E.carryStr.length;
      }
      if (isFinal && E.carryStr.length > start) {
        let content = E.carryStr.slice(start);
        const hasCr = content.endsWith('\r');
        if (hasCr) content = content.slice(0, -1);
        const r = E.mode === 1 ? filterLine(content) : sanitizeLine(content);
        if (r !== null) outParts.push(r + (hasCr ? '\r' : ''));
        start = E.carryStr.length;
      }
      E.carryStr = E.carryStr.slice(start);
    }
    function noteNumeric(v) {
      if (Number.isNaN(v)) { E.numNan++; return; }
      if (E.numCount === 0 || v < E.numMin) E.numMin = v;
      if (E.numCount === 0 || v > E.numMax) E.numMax = v;
      E.numSum += v; E.numCount++;
    }
    function readIntAt(dv, off, size, big) {
      let v = 0n;
      if (big) { for (let i = 0; i < size; i++) v = (v << 8n) | BigInt(dv.getUint8(off + i)); }
      else { for (let i = size - 1; i >= 0; i--) v = (v << 8n) | BigInt(dv.getUint8(off + i)); }
      return v;
    }
    function processBinaryParts(isFinal, outParts) {
      const stride = effStride();
      const ws = WIDTH_SIZES[E.width & 7];
      let start = 0;
      const dv = new DataView(E.carryBin.buffer, E.carryBin.byteOffset, E.carryBin.byteLength);
      while (E.carryBin.length - start >= stride) {
        const recOff = E.skippedOffset + E.records * stride;
        const hexParts = [];
        for (let i = 0; i < stride; i++) hexParts.push(dv.getUint8(start + i).toString(16).padStart(2, '0'));
        const rawLE = readIntAt(dv, start, ws, false);
        const rawBE = readIntAt(dv, start, ws, true);
        const chosen = E.endianBig ? rawBE : rawLE;
        let mid = '';
        const u = (x) => x.toString();
        if (E.width === 0) { mid = 'u8=' + u(rawLE); noteNumeric(Number(rawLE)); }
        else if (E.width === 1) { mid = 'u16le=' + u(rawLE) + ' u16be=' + u(rawBE) + ' i16le=' + u(BigInt.asIntN(16, rawLE)); noteNumeric(Number(chosen)); }
        else if (E.width === 2) {
          const fbits = Number(E.endianBig ? rawBE : rawLE);
          const fbuf = new ArrayBuffer(4); new DataView(fbuf).setUint32(0, fbits); const f = new DataView(fbuf).getFloat32(0);
          mid = 'u32le=' + u(rawLE) + ' u32be=' + u(rawBE) + ' i32le=' + u(BigInt.asIntN(32, rawLE)) + ' f32=' + fmtG6(f);
          if (chosen <= 4102444800n) mid += ' ts=' + new Date(Number(chosen) * 1000).toISOString().slice(0, 19) + 'Z';
          noteNumeric(Number(chosen));
        } else if (E.width === 3) {
          const fbuf = new ArrayBuffer(8); new DataView(fbuf).setBigUint64(0, chosen); const dval = new DataView(fbuf).getFloat64(0);
          mid = 'u64le=' + u(rawLE) + ' u64be=' + u(rawBE) + ' i64le=' + u(BigInt.asIntN(64, rawLE)) + ' f64=' + fmtG6(dval);
          noteNumeric(Number(chosen) > 1.8e308 ? NaN : Number(chosen));
        } else if (E.width === 4) {
          const fbuf = new ArrayBuffer(4); const fd = new DataView(fbuf); fd.setUint32(0, Number(chosen)); const f = fd.getFloat32(0);
          mid = 'f32=' + fmtG6(f) + ' bits=0x' + chosen.toString(16).toUpperCase().padStart(8, '0');
          noteNumeric(f);
        } else if (E.width === 5) {
          const fbuf = new ArrayBuffer(8); new DataView(fbuf).setBigUint64(0, chosen); const dval = new DataView(fbuf).getFloat64(0);
          mid = 'f64=' + fmtG6(dval) + ' bits=0x' + chosen.toString(16).toUpperCase().padStart(16, '0');
          noteNumeric(dval);
        } else if (E.width === 6) {
          mid = chosen <= 4102444800n ? 'ts32=' + new Date(Number(chosen) * 1000).toISOString().slice(0, 19) + 'Z raw=' + u(chosen) : 'ts32=out-of-range raw=' + u(chosen);
          noteNumeric(Number(chosen));
        } else {
          mid = chosen <= 4102444800n ? 'ts64=' + new Date(Number(chosen) * 1000).toISOString().slice(0, 19) + 'Z raw=' + u(chosen) : 'ts64=out-of-range raw=' + u(chosen);
          noteNumeric(Number(chosen));
        }
        let ascii = '';
        for (let i = 0; i < stride; i++) {
          const c = dv.getUint8(start + i);
          if (c >= 32 && c <= 126) { if (c === 34 || c === 92) ascii += '\\'; ascii += String.fromCharCode(c); }
          else ascii += '.';
        }
        outParts.push(recOff.toString(16).toUpperCase().padStart(8, '0') + '  ' + hexParts.join(' ') + '  ' + mid + '  ascii="' + ascii + '"\n');
        E.records++;
        start += stride;
      }
      if (start > 0) E.carryBin = E.carryBin.slice(start);
      if (isFinal && E.carryBin.length > 0) {
        E.trailingBytes = E.carryBin.length;
        const off = E.skippedOffset + E.records * stride;
        outParts.push('# trailing ' + E.carryBin.length + ' byte(s) at 0x' + off.toString(16).toUpperCase().padStart(8, '0') + ': incomplete record discarded\n');
        E.carryBin = new Uint8Array(0);
      }
    }
    function emit(parts) {
      const str = parts.join('');
      const bytes = latin1Encode(str);
      if (bytes.length) { E.outSha.update(bytes); E.outputBytes += bytes.length; }
      return bytes;
    }
    return {
      init(cfg) {
        E.mode = cfg.mode || 1;
        E.action = cfg.action || 0;
        E.detectors = cfg.mask != null ? cfg.mask : 0xff;
        E.width = cfg.width != null ? cfg.width : 2;
        E.endianBig = cfg.endianBig ? 1 : 0;
        E.stride = cfg.stride || 0;
        E.offsetSkip = parseInt(String(cfg.offset || '0'), 10) || 0;
        E.filterOnly = cfg.filterOnly != null ? cfg.filterOnly : 1;
        E.pattern = cfg.pattern || '';
        E.salt = cfg.salt || '';
        E.inSha = new Sha256(); E.outSha = new Sha256();
        E.carryStr = ''; E.carryBin = new Uint8Array(0);
        E.finalized = false;
        E.inputBytes = 0; E.outputBytes = 0; E.totalLines = 0; E.matchedLines = 0; E.matchedOcc = 0;
        E.redactions = 0; E.cEmail = 0; E.cIpv4 = 0; E.cIpv6 = 0; E.cCc = 0; E.cJwt = 0; E.cCustom = 0; E.cApiKey = 0;
        E.cJpMy = 0; E.cJpCorp = 0; E.cJpPhone = 0;
        E.hist = new Array(256).fill(0);
        E.records = 0; E.trailingBytes = 0; E.skippedOffset = 0;
        E.numMin = 0; E.numMax = 0; E.numSum = 0; E.numCount = 0; E.numNan = 0;
        E.topTokens = new Map();
        rebuildPattern();
      },
      process(data) {
        if (E.finalized || !data || !data.length) return new Uint8Array(0);
        E.inSha.update(data);
        E.inputBytes += data.length;
        for (let i = 0; i < data.length; i++) E.hist[data[i]]++;
        const parts = [];
        if (E.mode === 3) {
          let off = 0;
          if (E.offsetSkip > 0) {
            const d = Math.min(E.offsetSkip, data.length);
            off = d; E.offsetSkip -= d; E.skippedOffset += d;
          }
          if (off < data.length) {
            const merged = new Uint8Array(E.carryBin.length + (data.length - off));
            merged.set(E.carryBin, 0); merged.set(data.subarray(off), E.carryBin.length);
            E.carryBin = merged;
          }
          processBinaryParts(false, parts);
        } else {
          E.carryStr += latin1Decode(data);
          processLines(false, parts);
        }
        return emit(parts);
      },
      finalizeAll() {
        if (E.finalized) return new Uint8Array(0);
        const parts = [];
        if (E.mode === 3) processBinaryParts(true, parts);
        else processLines(true, parts);
        E.finalized = true;
        return emit(parts);
      },
      stats() {
        let entropy = 0, distinct = 0;
        if (E.inputBytes > 0) {
          for (let i = 0; i < 256; i++) {
            if (!E.hist[i]) continue;
            distinct++;
            const p = E.hist[i] / E.inputBytes;
            entropy -= p * Math.log2(p);
          }
        }
        const top = Array.from(E.topTokens.entries())
          .sort((a, b) => (b[1] - a[1]) || (a[0] < b[0] ? -1 : 1))
          .slice(0, 10)
          .map(([token, count]) => ({ token, count }));
        return {
          mode: E.mode, action: E.action, width: E.width, endianBig: E.endianBig, stride: effStride(),
          inputBytes: E.inputBytes, outputBytes: E.outputBytes,
          totalLines: E.totalLines, matchedLines: E.matchedLines, matchedOccurrences: E.matchedOcc,
          redactions: E.redactions, email: E.cEmail, ipv4: E.cIpv4, ipv6: E.cIpv6,
          creditCard: E.cCc, jwt: E.cJwt, custom: E.cCustom, apiKey: E.cApiKey,
          jpMyNumber: E.cJpMy, jpCorpNumber: E.cJpCorp, jpPhone: E.cJpPhone,
          records: E.records, trailingBytes: E.trailingBytes, skippedOffsetBytes: E.skippedOffset,
          carryBytes: E.mode === 3 ? E.carryBin.length : E.carryStr.length,
          distinctBytes: distinct, distinct, entropy,
          numCount: E.numCount, numNan: E.numNan,
          min: E.numCount ? E.numMin : 0, max: E.numCount ? E.numMax : 0,
          mean: E.numCount ? E.numSum / E.numCount : 0,
          hist: E.hist.slice(), topTokens: top,
          inputSha256: E.inSha.digestHex(), outputSha256: E.outSha.digestHex(),
          finalized: E.finalized,
        };
      },
      dispose() {},
    };
  }

  global.createFallbackEngine = createFallbackEngine;
  if (typeof module !== 'undefined' && module.exports) module.exports = { createFallbackEngine };
})(typeof self !== 'undefined' ? self : globalThis);
