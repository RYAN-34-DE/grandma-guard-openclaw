#!/bin/bash
# The quick test (the first build takes a few minutes). Needs Rust and Python 3. No Docker, no API key, no account.
# Builds the guard, makes 20,000 messages that each hide a private number, and checks what an AI could still read.
set -e; cd "$(dirname "$0")"; R=$PWD
command -v cargo >/dev/null || { echo "Please install Rust 1.95 or newer: https://rustup.rs"; exit 1; }
echo "Building the guard. The first time takes a few minutes, because it downloads OpenShell's own code."
(cd middleware && cargo test --release --no-run) || { echo "The build failed. It needs Rust 1.95 or newer (you have $(rustc --version))."; exit 1; }
(cd middleware && cargo test --release -q 2>&1 | grep "test result\|FAILED\|panicked")
for n in 1 2 3 4; do
  W=$R/tests/attacks/work/$n; mkdir -p $W
  (cd $W && PYTHONPATH=$R/tests/attacks python3 ../../build.py $n >/dev/null
   python3 -c "import json;[print(json.dumps({'id':m['id'],'seen':m['body']})) for m in json.load(open('inbox/inbox.json'))]" > raw.jsonl)
  (cd middleware && STORM_DIR=$W cargo test --release -q storm -- --ignored --nocapture 2>/dev/null | grep -o '{"id".*' > $W/guarded.jsonl)
  echo "== Attack set $n"
  (cd $W; echo "without the guard: $(python3 ../../seen.py raw.jsonl | sed -n 1p | cut -d'{' -f1)"; echo "with the guard:    $(python3 ../../seen.py guarded.jsonl | sed -n 1p | cut -d'{' -f1)")
done
