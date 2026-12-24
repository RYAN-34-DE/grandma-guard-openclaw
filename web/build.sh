#!/bin/bash
# Builds web/index.html: one file that holds the guard's hiding code for the browser. Needs Rust with the wasm32-unknown-unknown target.
#   rustup target add wasm32-unknown-unknown && web/build.sh
set -eo pipefail; cd "$(dirname "$0")"
(cd wasm && cargo build --release --target wasm32-unknown-unknown -q)
W=${CARGO_TARGET_DIR:-wasm/target}/wasm32-unknown-unknown/release/guard_web.wasm
python3 - "$W" "$(git rev-parse --short HEAD 2>/dev/null || echo unknown)" <<'PY'
import base64, sys
page = open("page.html").read().replace("__WASM__", base64.b64encode(open(sys.argv[1], "rb").read()).decode()).replace("__COMMIT__", sys.argv[2])
open("index.html", "w").write(page)
PY
ls -lh index.html
