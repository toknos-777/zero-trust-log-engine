#!/usr/bin/env bash
# build.sh — compile engine.cpp (ISO C++20) to WebAssembly with Emscripten.
#
# Output: engine.js (+ embedded .wasm). Drop engine.js next to index.html
# (and fallback-engine.js alongside it) on any static host — no server config.
#
# Deviations from the reference flag list, and why:
#   -s MODULARIZE=1 -s EXPORT_NAME=createEngine -s ENVIRONMENT=worker
#       The engine runs in a dedicated Web Worker; a modular factory
#       (createEngine()) is the clean way to instantiate it there.
#   -s SINGLE_FILE=1
#       Embeds the .wasm as base64 inside engine.js. This is REQUIRED for the
#       air-gap proof: with connect-src 'none' the browser would refuse the
#       glue's fetch() of a separate engine.wasm. Embedded bytes are decoded
#       locally — zero network requests for the module, ever.
#   _engine_set_pattern/_engine_set_salt/_engine_set_offset_str added to the
#       export list (config setters; offset is passed as a decimal string to
#       avoid 64-bit/JS-number ABI issues).
set -euo pipefail
cd "$(dirname "$0")"

em++ -std=c++20 -O3 -msimd128 -Wall -Wextra \
  -s WASM=1 \
  -s MODULARIZE=1 \
  -s EXPORT_NAME=createEngine \
  -s ENVIRONMENT=worker \
  -s SINGLE_FILE=1 \
  -s ALLOW_MEMORY_GROWTH=1 \
  -s INITIAL_MEMORY=67108864 \
  -s MAXIMUM_MEMORY=2147483648 \
  -s EXPORTED_FUNCTIONS='["_malloc","_free","_engine_init","_engine_set_pattern","_engine_set_salt","_engine_set_offset_str","_engine_process_chunk","_engine_finalize","_get_output_ptr","_get_output_len","_get_stats_json"]' \
  -s EXPORTED_RUNTIME_METHODS='["HEAPU8","UTF8ToString","stringToUTF8"]' \
  engine.cpp -o engine.js

echo "Built engine.js (WebAssembly embedded)."
echo "Deploy: index.html + engine.js + fallback-engine.js on any static host"
echo "(GitHub Pages / Cloudflare Pages — \$0.00/month, zero configuration)."
