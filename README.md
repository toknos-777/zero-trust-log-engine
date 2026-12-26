# Zero-Trust Local Binary & Log Engine (C++20 + WASM)

**Live demo:** https://perchance.org/<your-generator-name> — replace with your published Perchance or GitHub Pages URL after saving/forking.

A production-grade, **100% air-gapped** browser utility for confidential
logs and binary dumps (100 MB – 2 GB+). Files are processed entirely in
local RAM: a C++20 engine compiled to WebAssembly runs in a dedicated Web
Worker, fed by 16 MB `File.slice()` reads. **Zero bytes are uploaded** —
the page CSP sets `connect-src 'none'`, so the browser itself refuses
every outbound connection.

## Files

| File | What it is |
|---|---|
| `index.html` (generator root) | Single-file workstation UI: drag-and-drop, live telemetry, 200-row streaming preview, byte-entropy histogram canvas, Blob / File-System-Access export, SHA-256 audit receipt, ad slot. Contains the inline Blob-URL Web Worker controller. |
| `src/engine.cpp` | Pure ISO C++20 core: FIPS 180-4 SHA-256 + RFC 2104 HMAC-SHA256 (built in, zero dependencies), Boyer-Moore-Horspool search, finite-state PII detectors (no `std::regex`) including Japanese MyNumber (mod-11 check digit) and Corporate Number (check-digit) validation and JP phone patterns, Shannon entropy, top-K tokens, binary hex/struct inspector. Clean `extern "C"` ABI. |
| `src/engine.wasm` + `src/engine-wasm-data.js` | Prebuilt engine module and its base64 embedding. Loaded via `<script src>` and decoded in-page, so **no fetch is issued for the module** (keeps `connect-src 'none'` intact). Built as a WASI *reactor* module (clang++ `-fno-exceptions -fno-rtti`, lld) — the worker instantiates it with a small WASI shim. |
| `src/fallback-engine.js` | Pure-JS reference implementation with identical semantics (same detectors, hashing, stats). Runs **only** if both WASM builds fail to load (e.g. preview contexts without a service worker for `src/`). |
| `src/build.sh` | Canonical Emscripten build (`em++ -std=c++20 -O3 -msimd128 …`). With it, the worker uses the Emscripten glue (`createEngine()`) as its first choice. |

Worker engine load order: **Emscripten glue (`engine.js`) → raw `engine.wasm`
(embedded bytes) → JS reference engine**. The UI telemetry bar always shows
which backend is actually running.

## Modes

1. **FAST_FILTER_AGGREGATE** — BMH substring search (or `hex:DEADBEEF` raw-byte
   patterns), matched-line output, occurrence counts, Shannon entropy
   (encrypted/compressed-block detection), byte histogram, top-K tokens.
2. **PII_ZERO_TRUST_SANITIZER** — single-pass FSM (no regex): email, IPv4,
   IPv6 (heuristic, ignores plain times/MACs), Luhn-valid credit cards,
   JWTs, Bearer/API-key/secret assignments, custom keywords, and Japanese
   enterprise IDs (detector bit 128, on by default): MyNumber (12 digits,
   official mod-11 check digit), Corporate Number (13 digits, leading
   check digit), and JP phone numbers (070/080/090 mobile hyphenated or
   11-digit contiguous; 0X-/0XX-/0XXX- landline hyphenated shapes).
   Invalid check digits are left untouched, eliminating false positives. Actions:
   `REDACT` → `[REDACTED]`; `HMAC_TOKENIZE` → deterministic
   `TOK_<12 hex of HMAC-SHA256(salt, value)>`, preserving joins across files.
   The salt lives only in the page and is **never** written to the receipt.
3. **BINARY_HEX_STRUCT_INSPECTOR** — records at configurable stride/offset:
   u8/u16/u32/u64 LE+BE, IEEE-754 f32/f64, UNIX timestamps, hex + ASCII
   side-by-side, numeric min/max/mean.

Streaming guarantees: partial lines/records are carried across chunk
boundaries inside the engine (nothing dropped at 16 MB edges); input and
output SHA-256 are updated incrementally over the exact byte streams, so
the audit receipt proves output provenance offline (`sha256sum`-checkable).

## Enterprise additions (v2)

- **Bilingual EN/JA UI** — one-click toggle in the header (auto-detected
  from `navigator.language` on load). All translations live in one inline
  `I18N` dictionary in `index.html`; switching never reloads the page or
  loses the loaded file.
- **Self-verifying CSP badge** — on load the page inspects its own CSP
  meta tag and renders a live `[AIR-GAPPED: connect-src 'none' ENFORCED
  | 0 BYTES EGRESS]` indicator (or a warning if the policy is missing).
- **2.0 GB memory guard** — files over 2 GiB are rejected before any Wasm
  allocation (browser linear-memory cap), with an alert pointing to the
  Native C++20 CLI Binary streaming edition for 2 GB–1 TB+ evidence files.
- **Offline receipt verifier** — the VERIFY RECEIPT tab re-hashes the
  original/sanitized files locally and compares them against an
  `audit_receipt.json` (structure, output digest, input digest, and
  deterministic-lineage confirmation), for SOC / PCI DSS auditors.
- **Licensing footer** — security-proof statement plus enterprise /
  intranet / LGWAN / CLI contact placeholder (`(PLACEHOLDER_EMAIL)`).

## Build your own bundle (Emscripten)

```bash
bash src/build.sh        # produces src/engine.js (wasm embedded, SINGLE_FILE)
```

Then assemble a standalone site: wrap `index.html` in a minimal HTML
skeleton (the Perchance editor stores it as a body fragment — put the
doctype/head/meta in the head of your skeleton), and place next to it:
`engine.js`, `fallback-engine.js`, and `engine-wasm-data.js`. Drop the
folder on GitHub Pages / Cloudflare Pages — $0/month, no server config.
The worker auto-detects both layouts (`src/…` for the Perchance preview,
bare filenames for static hosting).

### Why the extra Emscripten flags?

The reference flag list produces glue that `fetch()`es a separate
`engine.wasm` — which the mandated CSP (`connect-src 'none'`) would block.
`MODULARIZE + ENVIRONMENT=worker + SINGLE_FILE` embeds the module so it is
decoded locally with zero requests, and gives the worker a clean factory.

### CSP note

The shipped policy is the specified
`default-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; connect-src 'none'`
plus `blob:` allowances on `script-src`/`worker-src`/`default-src`.
Blob URLs are **local** (the inline worker and embedded module) — they
introduce no network surface. The air-gap guarantee is `connect-src 'none'`.

## Ads

The 728×90 slot in `index.html` is a static placeholder. Remote ad scripts
are blocked by design; to monetize, embed ads in a sandboxed iframe on a
*different* origin (its own CSP governs it) — never by relaxing the main
page's `connect-src 'none'`.

## Limits & notes

- Hex byte patterns match within records/lines; patterns containing a
  `0x0A` byte can miss across line boundaries — use Mode 3 framing for raw
  binary pattern work.
- IPv6 detection is a documented heuristic (requires `::`, ≥5 groups, or an
  embedded IPv4 tail) to avoid flagging `12:34:56` timestamps.
- Japanese landline numbers are detected in their standard hyphenated
  shapes only (contiguous 10-digit landlines are intentionally ignored to
  avoid false positives); mobile numbers also match as 11 contiguous
  digits when prefixed 070/080/090.
- Output export: File System Access streaming (Chromium) for multi-GB
  results; otherwise assembled as a Blob. The worker sub-slices engine
  input by mode to bound output expansion per call.
- All throughput numbers in the UI are measured from real worker elapsed
  time and byte counters — no fake progress.
