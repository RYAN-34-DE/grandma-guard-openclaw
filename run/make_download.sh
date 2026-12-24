#!/bin/bash
# Packs the ready-made download for families. usage: run/make_download.sh <out.tar.gz>   Needs everything built (see GUIDE.md).
set -eo pipefail; cd "$(dirname "$0")/.."; SRC=${OPENSHELL_SRC:-$HOME/openshell}; W=$(mktemp -d); D=$W/grandma-guard; mkdir -p $D
git ls-files README.md GUIDE.md LICENSE start.sh setup.sh demo.sh image openclaw policy profiles relay services run tests/stories/demo_mailbox.py tests/stories/hijack_mailbox | grep -vE "run_big|run_checker|failclosed2|make_download" | tar cf - -T - | tar xf - -C $D
R=$D/runtime; mkdir -p $R/bin $R/target/release $R/target/x86_64-unknown-linux-musl/release $D/middleware/target/release
cp "$(command -v openshell)" $R/bin/openshell; cp $SRC/target/release/openshell-{gateway,driver-docker} $R/target/release/
cp $SRC/target/x86_64-unknown-linux-musl/release/openshell-sandbox $R/target/x86_64-unknown-linux-musl/release/
cp middleware/target/release/grandma-guard $D/middleware/target/release/; cp $SRC/LICENSE $R/LICENSE-OpenShell
strip $R/target/release/* $D/middleware/target/release/grandma-guard 2>/dev/null || true
docker save local/grandma-box:dev local/os-supervisor:dev | gzip > $R/images.tar.gz
git rev-parse --short HEAD > $D/READY_MADE; tar czf "$1" -C $W grandma-guard; rm -rf $W; ls -lh "$1"
