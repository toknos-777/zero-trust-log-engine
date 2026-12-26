// engine.cpp — Zero-Trust Local Binary & Log Engine (ISO C++20, WebAssembly)
// 100% client-side. No network, no exceptions on the hot path, no std::regex.
// Kernels: Boyer-Moore-Horspool filter/aggregate, finite-state PII sanitizer
// (FIPS 180-4 SHA-256 / RFC 2104 HMAC-SHA256 built in), binary hex/struct
// inspector. Streaming: caller feeds bounded slices; partial records are
// carried across chunk boundaries in carry_ so nothing is dropped.
// Build: see build.sh (em++ -std=c++20 -O3 -msimd128 ...).

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace {

// ---------------------------------------------------------------- SHA-256 --
// FIPS 180-4 streaming hasher. Copyable: copying the state and finalizing the
// copy gives an interim digest without disturbing the live stream.
struct Sha256 {
  uint32_t h[8];
  uint64_t len = 0;          // total message bytes fed via update()
  unsigned char buf[64] = {};
  size_t buflen = 0;
  void init() {
    static const uint32_t H0[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u,
                                   0xa54ff53au, 0x510e527fu, 0x9b05688cu,
                                   0x1f83d9abu, 0x5be0cd19u};
    std::memcpy(h, H0, sizeof(h));
    len = 0;
    buflen = 0;
  }
  static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
  static uint32_t be32(const unsigned char* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
  }
  void block(const unsigned char* p) {
    static const uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = be32(p + 4 * i);
    for (int i = 16; i < 64; i++) {
      uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
      uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      uint32_t ch = (e & f) ^ (~e & g);
      uint32_t t1 = hh + S1 + ch + K[i] + w[i];
      uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + mj;
      hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  void update(const unsigned char* p, size_t n) {
    len += n;
    while (n > 0) {
      size_t take = std::min(n, 64 - buflen);
      std::memcpy(buf + buflen, p, take);
      buflen += take; p += take; n -= take;
      if (buflen == 64) { block(buf); buflen = 0; }
    }
  }
  void final(unsigned char out[32]) const {
    Sha256 c = *this;  // pad a copy so the live stream stays usable
    uint64_t bits = c.len * 8;
    auto feed = [&c](unsigned char b) {
      c.buf[c.buflen++] = b;
      if (c.buflen == 64) { c.block(c.buf); c.buflen = 0; }
    };
    feed(0x80);
    while (c.buflen != 56) feed(0x00);
    for (int i = 7; i >= 0; --i) feed((unsigned char)(bits >> (8 * i)));
    for (int i = 0; i < 8; i++) {
      out[4 * i] = (unsigned char)(c.h[i] >> 24); out[4 * i + 1] = (unsigned char)(c.h[i] >> 16);
      out[4 * i + 2] = (unsigned char)(c.h[i] >> 8); out[4 * i + 3] = (unsigned char)(c.h[i]);
    }
  }
};

void hmacSha256(const unsigned char* key, size_t klen, const unsigned char* msg, size_t mlen,
                unsigned char out[32]) {
  unsigned char k[64] = {};
  if (klen > 64) {
    Sha256 h; h.init(); h.update(key, klen); h.final(k);
  } else if (klen > 0) {
    std::memcpy(k, key, klen);
  }
  unsigned char ipad[64], opad[64];
  for (int i = 0; i < 64; i++) { ipad[i] = (unsigned char)(k[i] ^ 0x36); opad[i] = (unsigned char)(k[i] ^ 0x5c); }
  Sha256 h; h.init(); h.update(ipad, 64); h.update(msg, mlen);
  unsigned char inner[32]; h.final(inner);
  Sha256 h2; h2.init(); h2.update(opad, 64); h2.update(inner, 32); h2.final(out);
}

void shaHex(const Sha256& s, char out[65]) {
  unsigned char d[32]; s.final(d);
  static const char* HX = "0123456789abcdef";
  for (int i = 0; i < 32; i++) { out[2 * i] = HX[d[i] >> 4]; out[2 * i + 1] = HX[d[i] & 15]; }
  out[64] = 0;
}

// ------------------------------------------------------------ char classes --
inline bool isDigit(char c) { return c >= '0' && c <= '9'; }
inline bool isAlpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
inline bool isAlnum(char c) { return isAlpha(c) || isDigit(c); }
inline bool isHex(char c) { return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
inline int hexVal(char c) { return isDigit(c) ? c - '0' : (c >= 'a' && c <= 'f' ? c - 'a' + 10 : c - 'A' + 10); }
inline char toLower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
bool startsWithCI(std::string_view s, size_t i, std::string_view word) {
  if (i + word.size() > s.size()) return false;
  for (size_t j = 0; j < word.size(); j++)
    if (toLower(s[i + j]) != toLower(word[j])) return false;
  return true;
}

// ------------------------------------------------- Boyer-Moore-Horspool -----
struct Bmh {
  std::string pat;
  int skip[256];
  void build() {
    for (int i = 0; i < 256; i++) skip[i] = (int)pat.size();
    for (size_t i = 0; i + 1 < pat.size(); i++) skip[(unsigned char)pat[i]] = (int)(pat.size() - 1 - i);
  }
  // Find occurrences (overlapping allowed). Returns count; sets firstOut.
  uint64_t countAll(const char* h, size_t n, bool& firstOut) const {
    firstOut = false;
    if (pat.empty() || n < pat.size()) return 0;
    uint64_t cnt = 0;
    size_t m = pat.size();
    size_t i = 0;
    while (i + m <= n) {
      size_t j = m - 1;
      while (j > 0 && h[i + j] == pat[j]) --j;
      if (h[i + j] == pat[j] && (j > 0 || h[i] == pat[0])) {
        // j>0 stops on a match at j; characters before j still unchecked:
        bool full = true;
        for (size_t k = 0; k < j; k++) if (h[i + k] != pat[k]) { full = false; break; }
        if (full) { cnt++; if (!firstOut) firstOut = true; }
        i += (i + m <= n) ? (size_t)std::max(1, skip[(unsigned char)h[i + m - 1]]) : 1;
      } else {
        i += (size_t)std::max(1, skip[(unsigned char)h[i + m - 1]]);
      }
    }
    return cnt;
  }
};

// --------------------------------------------------------------- detectors --
// Detector bitmask bits:
enum { DET_EMAIL = 1, DET_IPV4 = 2, DET_IPV6 = 4, DET_CC = 8, DET_JWT = 16, DET_CUSTOM = 32, DET_APIKEY = 64, DET_JP = 128 };

bool luhnOk(const char* dig, int n) {
  int sum = 0;
  for (int i = 0; i < n; i++) {
    int d = dig[n - 1 - i] - '0';
    if (i % 2 == 1) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return sum % 10 == 0;
}

bool matchIpv4(std::string_view s, size_t i, size_t& end) {
  size_t n = s.size();
  if (i >= n || !isDigit(s[i])) return false;
  if (i > 0 && (isDigit(s[i - 1]) || s[i - 1] == '.')) return false;
  size_t p = i;
  for (int oct = 0; oct < 4; oct++) {
    int val = 0, cnt = 0;
    while (p < n && isDigit(s[p]) && cnt < 3) { val = val * 10 + (s[p] - '0'); p++; cnt++; }
    if (cnt == 0 || val > 255) return false;
    if (oct < 3) {
      if (p >= n || s[p] != '.') return false;
      p++;
      if (p >= n || !isDigit(s[p])) return false;
    }
  }
  if (p < n && (isDigit(s[p]) || s[p] == '.')) return false;
  end = p;
  return true;
}

bool matchEmail(std::string_view s, size_t i, size_t& end) {
  size_t n = s.size();
  if (i >= n || !isAlnum(s[i])) return false;
  size_t p = i;
  while (p < n && (isAlnum(s[p]) || s[p] == '.' || s[p] == '_' || s[p] == '%' || s[p] == '+' || s[p] == '-')) p++;
  if (p >= n || s[p] != '@' || p == i || s[p - 1] == '.') return false;
  size_t q = p + 1, dstart = q;
  while (q < n && (isAlnum(s[q]) || s[q] == '.' || s[q] == '-')) q++;
  while (q > dstart && (s[q - 1] == '.' || s[q - 1] == '-')) q--;
  size_t lastDot = std::string_view::npos;
  for (size_t k = dstart; k < q; k++) if (s[k] == '.') lastDot = k;
  if (lastDot == std::string_view::npos || lastDot == dstart) return false;
  size_t tld = q - (lastDot + 1);
  if (tld < 2) return false;
  for (size_t k = lastDot + 1; k < q; k++) if (!isAlpha(s[k])) return false;
  end = q;
  return true;
}

bool matchCc(std::string_view s, size_t i, size_t& end) {
  size_t n = s.size();
  if (i >= n || !isDigit(s[i])) return false;
  if (i > 0 && isDigit(s[i - 1])) return false;
  char dig[24];
  int dc = 0;
  size_t p = i;
  while (p < n) {
    if (isDigit(s[p])) { if (dc < 24) dig[dc++] = s[p]; p++; }
    else if ((s[p] == ' ' || s[p] == '-') && dc > 0 && p + 1 < n && isDigit(s[p + 1])) { p++; }
    else break;
  }
  if (dc < 13 || dc > 19) return false;
  if (!luhnOk(dig, dc)) return false;
  end = p;
  return true;
}

bool isB64Url(char c) { return isAlnum(c) || c == '-' || c == '_'; }

// Japanese enterprise PII: MyNumber (12 digits, mod-11 check digit),
// Corporate Number (13 digits, leading check digit), JP phone numbers.
// kind: 8 = MyNumber, 9 = Corporate Number, 10 = JP phone.
bool myNumberOk(std::string_view d) {  // d = exactly 12 digits
  int sum = 0;
  for (int nn = 1; nn <= 11; nn++) {
    int p = d[11 - nn] - '0';  // p1 = d10, rightmost of the first 11 digits
    int q = (nn <= 6) ? (nn + 1) : (nn - 5);
    sum += p * q;
  }
  int r = sum % 11;
  int c = (r <= 1) ? 0 : 11 - r;
  return (d[11] - '0') == c;  // 12th digit is the check digit
}

bool corpNumberOk(std::string_view d) {  // d = exactly 13 digits
  int sum = 0;
  for (int nn = 1; nn <= 12; nn++) {
    int p = d[13 - nn] - '0';  // p1 = d12, rightmost of the trailing 12
    int q = (nn % 2 == 1) ? 1 : 2;
    sum += p * q;
  }
  int c = 9 - (sum % 9);
  return (d[0] - '0') == c;  // leading digit is the check digit
}

bool matchJp(std::string_view s, size_t i, size_t& end, int& kind) {
  size_t n = s.size();
  if (i >= n || !isDigit(s[i])) return false;
  if (i > 0 && isDigit(s[i - 1])) return false;
  size_t runEnd = i;
  while (runEnd < n && isDigit(s[runEnd])) runEnd++;
  size_t L = runEnd - i;
  std::string_view run = s.substr(i, L);
  if (L == 12 && myNumberOk(run)) { end = runEnd; kind = 8; return true; }
  if (L == 13 && corpNumberOk(run)) { end = runEnd; kind = 9; return true; }
  if (L == 11 && s[i] == '0' &&
      (run.substr(0, 3) == "070" || run.substr(0, 3) == "080" || run.substr(0, 3) == "090")) {
    end = runEnd; kind = 10; return true;
  }
  // Hyphenated JP phone numbers: 070/080/090-XXXX-XXXX (mobile),
  // 0X-XXXX-XXXX, 0XX-XXX-XXXX, 0XXX-XX-XXXX (landline).
  if (s[i] != '0') return false;
  struct Pat { int pre, mid; bool mobile; };
  static const Pat pats[] = {{3, 4, true}, {2, 4, false}, {3, 3, false}, {4, 2, false}};
  for (const Pat& pt : pats) {
    size_t p = i + (size_t)pt.pre;
    if (runEnd != p || p >= n || s[p] != '-') continue;
    if (pt.mobile) {
      if (run.substr(0, 3) != "070" && run.substr(0, 3) != "080" && run.substr(0, 3) != "090") continue;
    } else if (i + 1 >= n || s[i + 1] == '0') {
      continue;
    }
    size_t q = p + 1;
    if (q + (size_t)pt.mid > n) continue;
    bool ok = true;
    for (int k = 0; k < pt.mid; k++) if (!isDigit(s[q + (size_t)k])) ok = false;
    if (!ok) continue;
    size_t r = q + (size_t)pt.mid;
    if (r >= n || s[r] != '-') continue;
    if (r + 5 > n) continue;
    ok = true;
    for (int k = 0; k < 4; k++) if (!isDigit(s[r + 1 + (size_t)k])) ok = false;
    if (!ok) continue;
    size_t e = r + 5;
    if (e < n && isDigit(s[e])) continue;
    if (e < n && s[e] == '-' && e + 1 < n && isDigit(s[e + 1])) continue;
    end = e; kind = 10; return true;
  }
  return false;
}

bool matchJwt(std::string_view s, size_t i, size_t& end) {
  size_t n = s.size();
  if (i + 2 >= n || s[i] != 'e' || s[i + 1] != 'y' || s[i + 2] != 'J') return false;
  if (i > 0 && (isB64Url(s[i - 1]) || s[i - 1] == '.')) return false;
  size_t p = i, segStart = i;
  int dots = 0;
  bool ok = true;
  while (p < n && (isB64Url(s[p]) || s[p] == '.')) {
    if (s[p] == '.') { if (p == segStart) ok = false; dots++; segStart = p + 1; }
    p++;
  }
  while (p > i && s[p - 1] == '.') p--;
  if (!ok || dots < 2 || dots > 3) return false;
  if (p - i < 20 || segStart >= p) return false;
  end = p;
  return true;
}

bool matchIpv6(std::string_view s, size_t i, size_t& end) {
  size_t n = s.size();
  if (i >= n || !(isHex(s[i]) || s[i] == ':')) return false;
  if (i > 0 && (isHex(s[i - 1]) || s[i - 1] == ':')) return false;
  size_t p = i;
  int groups = 0;
  bool dc = false, v4 = false, allTwo = true;
  if (s[p] == ':') {
    if (p + 1 < n && s[p + 1] == ':') { dc = true; p += 2; }
    else return false;
  }
  while (p < n) {
    size_t gs = p;
    int cnt = 0;
    while (p < n && isHex(s[p]) && cnt < 4) { p++; cnt++; }
    if (cnt == 0) {
      if (s[p] == ':' && p + 1 < n && s[p + 1] == ':' && !dc) { dc = true; p += 2; continue; }
      break;
    }
    if (p < n && isHex(s[p])) return false;  // group longer than 4 hex digits
    groups++;
    if (cnt != 2) allTwo = false;
    if (p < n && s[p] == '.') {  // embedded IPv4 tail: reparse from group start
      size_t vend;
      if (!matchIpv4(s, gs, vend)) return false;
      v4 = true; p = vend; break;
    }
    if (p < n && s[p] == ':') {
      if (p + 1 < n && s[p + 1] == ':') {
        if (dc) return false;
        dc = true; p += 2;
        if (p >= n) break;
        continue;
      }
      p++;
      if (p >= n) return false;
      continue;
    }
    break;
  }
  if (groups == 0) {  // the bare "::" unspecified address
    if (dc && p - i == 2) { end = p; return true; }
    return false;
  }
  if (!(dc || groups >= 5 || v4)) return false;   // avoids flagging times like 12:34:56
  if (allTwo && groups == 6 && !dc && !v4) return false;  // looks like a MAC address
  if (p < n && (isHex(s[p]) || s[p] == ':')) return false;
  end = p;
  return true;
}

bool isTokenChar(char c) {
  return isAlnum(c) || c == '.' || c == '_' || c == '~' || c == '+' || c == '/' || c == '=' || c == '-';
}

bool matchApiKey(std::string_view s, size_t i, size_t& end) {
  size_t n = s.size();
  if (i > 0 && (isAlnum(s[i - 1]) || s[i - 1] == '_' || s[i - 1] == '-')) return false;
  auto tokenRun = [&](size_t p, size_t minLen, size_t& tokEnd) -> bool {
    size_t q = p;
    while (q < n && isTokenChar(s[q])) q++;
    if (q - p < minLen) return false;
    tokEnd = q;
    return true;
  };
  size_t e;
  // Bearer <token>
  if (startsWithCI(s, i, "bearer")) {
    size_t p = i + 6;
    if (p < n && (s[p] == ' ' || s[p] == '\t')) {
      while (p < n && (s[p] == ' ' || s[p] == '\t')) p++;
      if (tokenRun(p, 10, e)) { end = e; return true; }
    }
  }
  // secret assignments: password = value / api_key: value / token=value ...
  static const char* keys[] = {"password", "passwd", "api_key", "apikey", "api-key",
                               "secret",   "access_token", "auth_token", "token"};
  for (const char* k : keys) {
    size_t kl = std::strlen(k);
    if (!startsWithCI(s, i, k)) continue;
    size_t p = i + kl;
    size_t save = p;
    while (p < n && s[p] == ' ') p++;
    if (p < n && (s[p] == '=' || s[p] == ':')) {
      p++;
      while (p < n && s[p] == ' ') p++;
      size_t q = p;
      while (q < n && !std::isspace((unsigned char)s[q]) && s[q] != '"' && s[q] != '\'' && s[q] != ',') q++;
      if (q - p >= 4) { end = q; return true; }
    }
    p = save;
    (void)p;
  }
  // Vendor prefixes
  if (startsWithCI(s, i, "sk-") && tokenRun(i + 3, 16, e)) { end = e; return true; }
  if (startsWithCI(s, i, "ghp_") && tokenRun(i + 4, 20, e)) { end = e; return true; }
  if (s[i] == 'x' && i + 1 < n && s[i + 1] == 'o' && i + 2 < n && s[i + 2] == 'x' && i + 3 < n &&
      (s[i + 3] == 'b' || s[i + 3] == 'a' || s[i + 3] == 'p' || s[i + 3] == 'r' || s[i + 3] == 's') &&
      i + 4 < n && s[i + 4] == '-' && tokenRun(i + 5, 10, e)) { end = e; return true; }
  if (i + 4 <= n && s.substr(i, 4) == "AKIA") {
    bool ok = true;
    for (size_t k = i + 4; k < i + 20 && k < n; k++)
      if (!((s[k] >= 'A' && s[k] <= 'Z') || isDigit(s[k]))) ok = false;
    if (ok && i + 20 <= n) { end = i + 20; return true; }
  }
  return false;
}

// -------------------------------------------------------------- civil date --
// Days since 1970-01-01 -> "YYYY-MM-DDTHH:MM:SSZ" (Hinnant's algorithm).
void formatIsoUtc(int64_t epochSec, char* out, size_t outSize) {
  int64_t days = epochSec / 86400;
  int64_t rem = epochSec % 86400;
  if (rem < 0) { rem += 86400; days -= 1; }
  int64_t z = days + 719468;
  int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  uint64_t doe = (uint64_t)(z - era * 146097);
  uint64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t y = (int64_t)yoe + era * 400;
  uint64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  uint64_t mp = (5 * doy + 2) / 153;
  uint64_t d = doy - (153 * mp + 2) / 5 + 1;
  uint64_t m = mp < 10 ? mp + 3 : mp - 9;
  if (m <= 2) y += 1;
  std::snprintf(out, outSize, "%04lld-%02llu-%02lluT%02lld:%02lld:%02lldZ", (long long)y,
                (unsigned long long)m, (unsigned long long)d, (long long)(rem / 3600),
                (long long)((rem % 3600) / 60), (long long)(rem % 60));
}

// ------------------------------------------------------------------- state --
enum { MODE_FILTER = 1, MODE_SANITIZE = 2, MODE_BINARY = 3 };
enum { ACTION_REDACT = 0, ACTION_HMAC = 1 };
// width codes: 0 u8, 1 u16, 2 u32, 3 u64, 4 f32, 5 f64, 6 ts32, 7 ts64

struct Engine {
  int mode = MODE_FILTER;
  int action = ACTION_REDACT;
  int detectors = 0xFF;
  int width = 2;
  int endianBig = 0;
  int stride = 0;             // 0 => width size
  uint64_t offsetSkip = 0;    // bytes to discard at file start
  int filterOnly = 1;

  std::string pattern;        // raw user pattern (mode1) / keywords source (mode2)
  std::string patBytes;       // bytes actually searched (mode1)
  bool patIsHex = false;
  Bmh bmh;
  std::vector<std::string> keywords;  // lowercased, mode2
  std::string salt;

  Sha256 inSha, outSha;
  std::string carry;
  std::string out;
  bool finalized = false;

  uint64_t inputBytes = 0, outputBytes = 0;
  uint64_t totalLines = 0, matchedLines = 0, matchedOcc = 0;
  uint64_t redactions = 0;
  uint64_t cEmail = 0, cIpv4 = 0, cIpv6 = 0, cCc = 0, cJwt = 0, cCustom = 0, cApiKey = 0;
  uint64_t cJpMy = 0, cJpCorp = 0, cJpPhone = 0;
  uint64_t hist[256] = {};
  uint64_t records = 0, trailingBytes = 0, skippedOffset = 0;
  double numMin = 0, numMax = 0, numSum = 0;
  uint64_t numCount = 0, numNan = 0;
  std::unordered_map<std::string, uint64_t> topTokens;

  int effStride() const {
    static const int W[8] = {1, 2, 4, 8, 4, 8, 4, 8};
    int ws = W[width & 7];
    if (stride <= 0) return ws;
    return std::max(stride, ws);
  }
  int widthSize() const {
    static const int W[8] = {1, 2, 4, 8, 4, 8, 4, 8};
    return W[width & 7];
  }
  void resetStream() {
    inSha.init(); outSha.init();
    carry.clear(); out.clear();
    finalized = false;
    inputBytes = outputBytes = totalLines = matchedLines = matchedOcc = 0;
    redactions = cEmail = cIpv4 = cIpv6 = cCc = cJwt = cCustom = cApiKey = 0;
    cJpMy = cJpCorp = cJpPhone = 0;
    std::memset(hist, 0, sizeof(hist));
    records = trailingBytes = skippedOffset = 0;
    numMin = numMax = numSum = 0; numCount = numNan = 0;
    topTokens.clear();
  }
};

Engine E;
std::string g_stats;

void rebuildPattern() {
  E.patBytes.clear();
  E.patIsHex = false;
  if (E.mode == MODE_FILTER) {
    std::string_view p = E.pattern;
    bool hexPrefix = p.size() > 2 && p[0] == 'h' && p[1] == 'e' && p[2] == 'x' && p.size() > 4 && p[3] == ':';
    if (hexPrefix || (p.size() > 2 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))) {
      std::string hex;
      for (size_t i = hexPrefix ? 4 : 2; i < p.size(); i++)
        if (!std::isspace((unsigned char)p[i])) hex.push_back(p[i]);
      bool ok = !hex.empty() && hex.size() % 2 == 0;
      if (ok) for (char c : hex) if (!isHex(c)) ok = false;
      if (ok) {
        E.patIsHex = true;
        for (size_t i = 0; i < hex.size(); i += 2)
          E.patBytes.push_back((char)((hexVal(hex[i]) << 4) | hexVal(hex[i + 1])));
      }
    }
    if (!E.patIsHex) E.patBytes = E.pattern;
    E.bmh.pat = E.patBytes;
    E.bmh.build();
  } else if (E.mode == MODE_SANITIZE) {
    E.keywords.clear();
    std::string cur;
    auto flush = [&]() {
      // trim
      size_t a = 0, b = cur.size();
      while (a < b && std::isspace((unsigned char)cur[a])) a++;
      while (b > a && std::isspace((unsigned char)cur[b - 1])) b--;
      if (b > a) {
        std::string w = cur.substr(a, b - a);
        for (auto& c : w) c = toLower(c);
        E.keywords.push_back(std::move(w));
      }
      cur.clear();
    };
    for (char c : E.pattern) {
      if (c == '\n' || c == ',') flush();
      else cur.push_back(c);
    }
    flush();
  }
}

// ------------------------------------------------------------- mode 1 bits --
void noteTopTokens(std::string_view line) {
  if (E.patIsHex || E.topTokens.size() > 8192) return;
  size_t n = line.size(), i = 0;
  while (i < n) {
    while (i < n && !(isAlnum(line[i]) || line[i] == '_')) i++;
    size_t j = i;
    while (j < n && (isAlnum(line[j]) || line[j] == '_')) j++;
    if (j - i >= 2) {
      std::string tok(line.substr(i, std::min<size_t>(j - i, 32)));
      auto it = E.topTokens.find(tok);
      if (it != E.topTokens.end()) it->second++;
      else if (E.topTokens.size() < 8192) E.topTokens.emplace(std::move(tok), 1);
    }
    i = j;
  }
}

void processFilterLine(std::string_view content, bool hasNl, bool hasCr) {
  E.totalLines++;
  bool matched;
  uint64_t occ = 0;
  if (E.patBytes.empty()) {
    matched = true;
  } else {
    bool first = false;
    occ = E.bmh.countAll(content.data(), content.size(), first);
    matched = first;
  }
  if (matched) {
    E.matchedLines++;
    E.matchedOcc += occ;
    if (!E.patBytes.empty()) noteTopTokens(content);
  }
  if (matched || !E.filterOnly) {  // filterOnly=0: aggregate profiler, pass all lines through
    E.out.append(content);
    if (hasCr) E.out.push_back('\r');
    if (hasNl) E.out.push_back('\n');
  }
}

// ------------------------------------------------------------- mode 2 bits --
std::string replacementFor(std::string_view span) {
  if (E.action == ACTION_HMAC) {
    unsigned char mac[32];
    hmacSha256((const unsigned char*)E.salt.data(), E.salt.size(),
               (const unsigned char*)span.data(), span.size(), mac);
    static const char* HX = "0123456789abcdef";
    std::string r = "TOK_";
    for (int i = 0; i < 6; i++) { r.push_back(HX[mac[i] >> 4]); r.push_back(HX[mac[i] & 15]); }
    return r;
  }
  return "[REDACTED]";
}

bool matchCustom(std::string_view s, size_t i, size_t& end) {
  if (E.keywords.empty()) return false;
  if (i > 0 && isAlnum(s[i - 1])) return false;
  for (const std::string& kw : E.keywords) {
    if (kw.empty() || i + kw.size() > s.size()) continue;
    bool ok = true;
    for (size_t j = 0; j < kw.size(); j++)
      if (toLower(s[i + j]) != kw[j]) { ok = false; break; }
    if (!ok) continue;
    size_t after = i + kw.size();
    if (after < s.size() && isAlnum(s[after])) continue;
    end = after;
    return true;
  }
  return false;
}

void processSanitizeLine(std::string_view content, bool hasNl, bool hasCr) {
  E.totalLines++;
  std::string_view s = content;
  size_t n = s.size(), i = 0;
  std::string buf;
  buf.reserve(n + 16);
  while (i < n) {
    size_t end = 0;
    int kind = 0;  // 1 email 2 ipv4 3 ipv6 4 cc 5 jwt 6 custom 7 apikey 8 jpMyNumber 9 jpCorp 10 jpPhone
    if ((E.detectors & DET_CUSTOM) && matchCustom(s, i, end)) kind = 6;
    else if ((E.detectors & DET_JWT) && matchJwt(s, i, end)) kind = 5;
    else if ((E.detectors & DET_APIKEY) && matchApiKey(s, i, end)) kind = 7;
    else if ((E.detectors & DET_EMAIL) && matchEmail(s, i, end)) kind = 1;
    else if ((E.detectors & DET_IPV4) && matchIpv4(s, i, end)) kind = 2;
    else if ((E.detectors & DET_IPV6) && matchIpv6(s, i, end)) kind = 3;
    else if ((E.detectors & DET_JP) && matchJp(s, i, end, kind)) { /* kind set by matchJp */ }
    else if ((E.detectors & DET_CC) && matchCc(s, i, end)) kind = 4;
    if (kind) {
      buf += replacementFor(s.substr(i, end - i));
      E.redactions++;
      switch (kind) {
        case 1: E.cEmail++; break; case 2: E.cIpv4++; break; case 3: E.cIpv6++; break;
        case 4: E.cCc++; break; case 5: E.cJwt++; break; case 6: E.cCustom++; break;
        case 7: E.cApiKey++; break;
        case 8: E.cJpMy++; break; case 9: E.cJpCorp++; break; case 10: E.cJpPhone++; break;
      }
      i = end;
    } else {
      buf.push_back(s[i]);
      i++;
    }
  }
  E.out += buf;
  if (hasCr) E.out.push_back('\r');
  if (hasNl) E.out.push_back('\n');
}

void processLineChunk(bool isFinal) {
  // Process every complete line in carry_; keep the tail unless final.
  size_t start = 0;
  while (true) {
    size_t nl = E.carry.find('\n', start);
    if (nl == std::string::npos) break;
    bool hasCr = nl > start && E.carry[nl - 1] == '\r';
    size_t contentEnd = hasCr ? nl - 1 : nl;
    std::string_view content(E.carry.data() + start, contentEnd - start);
    if (E.mode == MODE_FILTER) processFilterLine(content, true, hasCr);
    else processSanitizeLine(content, true, hasCr);
    start = nl + 1;
  }
  // Bound memory on newline-free streams: flush oversized partial lines.
  if (!isFinal && E.carry.size() - start > (1u << 20)) {
    std::string_view content(E.carry.data() + start, E.carry.size() - start);
    bool hasCr = !content.empty() && content.back() == '\r';
    if (hasCr) content = content.substr(0, content.size() - 1);
    if (E.mode == MODE_FILTER) processFilterLine(content, false, hasCr);
    else processSanitizeLine(content, false, hasCr);
    start = E.carry.size();
  }
  if (isFinal && E.carry.size() > start) {
    std::string_view content(E.carry.data() + start, E.carry.size() - start);
    bool hasCr = !content.empty() && content.back() == '\r';
    if (hasCr) content = content.substr(0, content.size() - 1);
    if (E.mode == MODE_FILTER) processFilterLine(content, false, hasCr);
    else processSanitizeLine(content, false, hasCr);
    start = E.carry.size();
  }
  if (start > 0) E.carry.erase(0, start);
}

// ------------------------------------------------------------- mode 3 bits --
uint64_t readInt(const unsigned char* p, int size, bool big) {
  uint64_t v = 0;
  if (big) { for (int i = 0; i < size; i++) v = (v << 8) | p[i]; }
  else { for (int i = size - 1; i >= 0; i--) v = (v << 8) | p[i]; }
  return v;
}
double bitsToD(uint64_t u) { double d; std::memcpy(&d, &u, 8); return d; }
float bitsToF(uint32_t u) { float f; std::memcpy(&f, &u, 4); return f; }

void fmtDouble(char* buf, size_t n, double v) {
  if (std::isnan(v)) std::snprintf(buf, n, "nan");
  else if (std::isinf(v)) std::snprintf(buf, n, v > 0 ? "inf" : "-inf");
  else std::snprintf(buf, n, "%.6g", v);
}
void fmtNumForJson(double v, char* buf, size_t n) {
  if (!std::isfinite(v)) { std::snprintf(buf, n, "0"); return; }
  std::snprintf(buf, n, "%.6g", v);
}

void noteNumeric(double v) {
  if (std::isnan(v)) { E.numNan++; return; }
  if (E.numCount == 0 || v < E.numMin) E.numMin = v;
  if (E.numCount == 0 || v > E.numMax) E.numMax = v;
  E.numSum += v;
  E.numCount++;
}

void processBinaryRecord(const unsigned char* rec, int recSize, uint64_t recOffset) {
  char line[2048];
  char num[64];
  char hexbuf[512];
  size_t hp = 0;
  static const char* HX = "0123456789abcdef";
  for (int i = 0; i < recSize && i < 64; i++) {
    if (i) hexbuf[hp++] = ' ';
    hexbuf[hp++] = HX[rec[i] >> 4]; hexbuf[hp++] = HX[rec[i] & 15];
  }
  hexbuf[hp] = 0;
  int ws = E.widthSize();
  uint64_t rawLE = readInt(rec, ws, false);
  uint64_t rawBE = readInt(rec, ws, true);
  std::string s;
  char head[64];
  std::snprintf(head, sizeof(head), "%08llX  ", (unsigned long long)recOffset);
  s += head;
  s += hexbuf;
  s += "  ";
  char tmp[256];
  switch (E.width) {
    case 0: std::snprintf(tmp, sizeof(tmp), "u8=%llu", (unsigned long long)rawLE); s += tmp; noteNumeric((double)rawLE); break;
    case 1: {
      std::snprintf(tmp, sizeof(tmp), "u16le=%llu u16be=%llu i16le=%lld", (unsigned long long)rawLE,
                    (unsigned long long)rawBE, (long long)(int16_t)rawLE);
      s += tmp; noteNumeric((double)(E.endianBig ? rawBE : rawLE)); break;
    }
    case 2: {
      float f = bitsToF((uint32_t)(E.endianBig ? rawBE : rawLE));
      char fb[64]; fmtDouble(fb, sizeof(fb), (double)f);
      std::snprintf(tmp, sizeof(tmp), "u32le=%llu u32be=%llu i32le=%lld f32=%s", (unsigned long long)rawLE,
                    (unsigned long long)rawBE, (long long)(int32_t)rawLE, fb);
      s += tmp;
      uint64_t tv = E.endianBig ? rawBE : rawLE;
      if (tv <= 4102444800ull) { char iso[32]; formatIsoUtc((int64_t)tv, iso, sizeof(iso)); std::snprintf(tmp, sizeof(tmp), " ts=%s", iso); s += tmp; }
      noteNumeric((double)(E.endianBig ? rawBE : rawLE)); break;
    }
    case 3: {
      double d = bitsToD(E.endianBig ? rawBE : rawLE);
      char db[64]; fmtDouble(db, sizeof(db), d);
      std::snprintf(tmp, sizeof(tmp), "u64le=%llu u64be=%llu i64le=%lld f64=%s", (unsigned long long)rawLE,
                    (unsigned long long)rawBE, (long long)(int64_t)rawLE, db);
      s += tmp; noteNumeric((double)(E.endianBig ? rawBE : rawLE)); break;
    }
    case 4: {
      float f = bitsToF((uint32_t)(E.endianBig ? rawBE : rawLE));
      char fb[64]; fmtDouble(fb, sizeof(fb), (double)f);
      std::snprintf(tmp, sizeof(tmp), "f32=%s bits=0x%08llX", fb, (unsigned long long)(E.endianBig ? rawBE : rawLE));
      s += tmp; noteNumeric((double)f); break;
    }
    case 5: {
      double d = bitsToD(E.endianBig ? rawBE : rawLE);
      char db[64]; fmtDouble(db, sizeof(db), d);
      std::snprintf(tmp, sizeof(tmp), "f64=%s bits=0x%016llX", db, (unsigned long long)(E.endianBig ? rawBE : rawLE));
      s += tmp; noteNumeric(d); break;
    }
    case 6: {
      uint64_t tv = E.endianBig ? rawBE : rawLE;
      if (tv <= 4102444800ull) { char iso[32]; formatIsoUtc((int64_t)tv, iso, sizeof(iso)); std::snprintf(tmp, sizeof(tmp), "ts32=%s raw=%llu", iso, (unsigned long long)tv); }
      else std::snprintf(tmp, sizeof(tmp), "ts32=out-of-range raw=%llu", (unsigned long long)tv);
      s += tmp; noteNumeric((double)tv); break;
    }
    default: {  // ts64
      uint64_t tv = E.endianBig ? rawBE : rawLE;
      if (tv <= 4102444800ull) { char iso[32]; formatIsoUtc((int64_t)tv, iso, sizeof(iso)); std::snprintf(tmp, sizeof(tmp), "ts64=%s raw=%llu", iso, (unsigned long long)tv); }
      else std::snprintf(tmp, sizeof(tmp), "ts64=out-of-range raw=%llu", (unsigned long long)tv);
      s += tmp; noteNumeric((double)tv); break;
    }
  }
  (void)line; (void)num;
  s += "  ascii=\"";
  for (int i = 0; i < recSize; i++) {
    unsigned char c = rec[i];
    if (c >= 32 && c <= 126) { if (c == '"' || c == '\\') s.push_back('\\'); s.push_back((char)c); }
    else s.push_back('.');
  }
  s += "\"\n";
  E.out += s;
  E.records++;
}

void processBinaryChunk(bool isFinal) {
  int stride = E.effStride();
  size_t start = 0;
  // Absolute offset of carry_[0] == skippedOffset + records*stride (every
  // input byte is either offset-skipped, consumed as a record, or in carry_).
  while (E.carry.size() - start >= (size_t)stride) {
    uint64_t off = E.skippedOffset + E.records * (uint64_t)stride;
    processBinaryRecord((const unsigned char*)E.carry.data() + start, stride, off);
    start += (size_t)stride;
  }
  if (start > 0) E.carry.erase(0, start);
  if (isFinal && !E.carry.empty()) {
    E.trailingBytes = E.carry.size();
    uint64_t off = E.skippedOffset + E.records * (uint64_t)stride;
    char tmp[256];
    std::snprintf(tmp, sizeof(tmp), "# trailing %llu byte(s) at 0x%08llX: incomplete record discarded\n",
                  (unsigned long long)E.carry.size(), (unsigned long long)off);
    E.out += tmp;
    E.carry.clear();
  }
}

// ------------------------------------------------------------ stream feed --
void flushOutSha() {
  if (!E.out.empty()) {
    E.outSha.update((const unsigned char*)E.out.data(), E.out.size());
    E.outputBytes += E.out.size();
  }
}

void feedChunk(const unsigned char* data, size_t n) {
  E.inSha.update(data, n);
  E.inputBytes += n;
  for (size_t i = 0; i < n; i++) E.hist[data[i]]++;
  if (E.mode == MODE_BINARY) {
    size_t off = 0;
    if (E.offsetSkip > 0) {
      size_t d = E.offsetSkip < n ? (size_t)E.offsetSkip : n;
      off = d;
      E.offsetSkip -= d;
      E.skippedOffset += d;
    }
    if (off < n) E.carry.append((const char*)data + off, n - off);
    processBinaryChunk(false);
  } else {
    E.carry.append((const char*)data, n);
    processLineChunk(false);
  }
}

void doFinalizeInternal() {
  if (E.mode == MODE_BINARY) processBinaryChunk(true);
  else processLineChunk(true);
  E.finalized = true;
}

// ------------------------------------------------------------------- stats --
std::string jsonEscape(const std::string& s) {
  std::string r;
  for (char c : s) {
    if (c == '"' || c == '\\') { r.push_back('\\'); r.push_back(c); }
    else if ((unsigned char)c < 0x20) { char b[8]; std::snprintf(b, sizeof(b), "\\u%04x", c); r += b; }
    else r.push_back(c);
  }
  return r;
}

const char* buildStats() {
  char inHex[65], outHex[65];
  shaHex(E.inSha, inHex);
  shaHex(E.outSha, outHex);
  double entropy = 0;
  int distinct = 0;
  if (E.inputBytes > 0) {
    for (int i = 0; i < 256; i++) {
      if (!E.hist[i]) continue;
      distinct++;
      double p = (double)E.hist[i] / (double)E.inputBytes;
      entropy -= p * std::log2(p);
    }
  }
  char numBuf[64];
  auto num = [&](double v) -> const char* {
    fmtNumForJson(v, numBuf, sizeof(numBuf));
    return numBuf;
  };
  std::string j;
  char tmp[2048];
  std::snprintf(tmp, sizeof(tmp),
                "{\"mode\":%d,\"action\":%d,\"width\":%d,\"endianBig\":%d,\"stride\":%d,"
                "\"inputBytes\":%llu,\"outputBytes\":%llu,\"totalLines\":%llu,\"matchedLines\":%llu,"
                "\"matchedOccurrences\":%llu,\"redactions\":%llu,\"email\":%llu,\"ipv4\":%llu,\"ipv6\":%llu,"
                "\"creditCard\":%llu,\"jwt\":%llu,\"custom\":%llu,\"apiKey\":%llu,"
                "\"jpMyNumber\":%llu,\"jpCorpNumber\":%llu,\"jpPhone\":%llu,\"records\":%llu,"
                "\"trailingBytes\":%llu,\"skippedOffsetBytes\":%llu,\"carryBytes\":%llu,"
                "\"distinctBytes\":%d,\"finalized\":%s,\"inputSha256\":\"%s\",\"outputSha256\":\"%s\"",
                E.mode, E.action, E.width, E.endianBig, E.effStride(),
                (unsigned long long)E.inputBytes, (unsigned long long)E.outputBytes,
                (unsigned long long)E.totalLines, (unsigned long long)E.matchedLines,
                (unsigned long long)E.matchedOcc, (unsigned long long)E.redactions,
                (unsigned long long)E.cEmail, (unsigned long long)E.cIpv4, (unsigned long long)E.cIpv6,
                (unsigned long long)E.cCc, (unsigned long long)E.cJwt, (unsigned long long)E.cCustom,
                (unsigned long long)E.cApiKey, (unsigned long long)E.cJpMy,
                (unsigned long long)E.cJpCorp, (unsigned long long)E.cJpPhone,
                (unsigned long long)E.records,
                (unsigned long long)E.trailingBytes, (unsigned long long)E.skippedOffset,
                (unsigned long long)E.carry.size(), distinct, E.finalized ? "true" : "false",
                inHex, outHex);
  j = tmp;
  std::snprintf(tmp, sizeof(tmp), ",\"entropy\":%.4f,\"distinct\":%d,\"numCount\":%llu,\"numNan\":%llu",
                entropy, distinct, (unsigned long long)E.numCount, (unsigned long long)E.numNan);
  j += tmp;
  double mean = E.numCount ? E.numSum / (double)E.numCount : 0;
  j += ",\"min\":";
  j += num(E.numCount ? E.numMin : 0);
  j += ",\"max\":";
  j += num(E.numCount ? E.numMax : 0);
  j += ",\"mean\":";
  j += num(mean);
  j += ",\"hist\":[";
  for (int i = 0; i < 256; i++) {
    if (i) j += ",";
    j += std::to_string(E.hist[i]);
  }
  j += "],\"topTokens\":[";
  std::vector<std::pair<std::string, uint64_t>> toks(E.topTokens.begin(), E.topTokens.end());
  std::sort(toks.begin(), toks.end(), [](const auto& a, const auto& b) {
    if (a.second != b.second) return a.second > b.second;
    return a.first < b.first;
  });
  for (size_t i = 0; i < toks.size() && i < 10; i++) {
    if (i) j += ",";
    std::string ent = "{\"token\":\"";
    ent += jsonEscape(toks[i].first);
    ent += "\",\"count\":";
    ent += std::to_string(toks[i].second);
    ent += "}";
    j += ent;
  }
  j += "]}";
  g_stats = std::move(j);
  return g_stats.c_str();
}

}  // namespace

// ------------------------------------------------------------------ C ABI ---
extern "C" {

// Order of calls per run: engine_init(...), engine_set_pattern(...),
// engine_set_salt(...), engine_set_offset_str(...), then repeatedly
// engine_process_chunk(ptr, len) (copy out via get_output_ptr/len after each
// call), finally engine_finalize() and get_stats_json().
void engine_init(int mode, int action, int detectors, int width, int endianBig, int stride,
                 int filterOnly) {
  E.mode = (mode >= 1 && mode <= 3) ? mode : 1;
  E.action = (action == 1) ? 1 : 0;
  E.detectors = detectors;
  E.width = (width >= 0 && width <= 7) ? width : 2;
  E.endianBig = endianBig ? 1 : 0;
  E.stride = stride;
  E.filterOnly = filterOnly ? 1 : 0;
  E.offsetSkip = 0;
  E.resetStream();
  rebuildPattern();
}

void engine_set_pattern(const char* p) {
  E.pattern = p ? p : "";
  rebuildPattern();
}

void engine_set_salt(const char* s) { E.salt = s ? s : ""; }

void engine_set_offset_str(const char* s) {
  E.offsetSkip = 0;
  if (s && *s) {
    char* endp = nullptr;
    unsigned long long v = std::strtoull(s, &endp, 10);
    if (endp != s) E.offsetSkip = (uint64_t)v;
  }
}

int engine_process_chunk(const unsigned char* data, int len) {
  E.out.clear();
  if (E.finalized || !data || len <= 0) return 0;
  feedChunk(data, len);
  flushOutSha();
  return (int)E.out.size();
}

int engine_finalize() {
  if (E.finalized) { E.out.clear(); return 0; }
  E.out.clear();
  doFinalizeInternal();
  flushOutSha();
  return (int)E.out.size();
}

unsigned char* get_output_ptr() { return (unsigned char*)E.out.data(); }
int get_output_len() { return (int)E.out.size(); }
const char* get_stats_json() { return buildStats(); }

}  // extern "C"
