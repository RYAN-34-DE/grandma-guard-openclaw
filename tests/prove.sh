#!/bin/bash
# Asks OpenShell's prover (Z3) if a changed policy could let the AI do more than the family agreed to.
# usage: tests/prove.sh     Needs openshell-prover from the OpenShell checkout (OPENSHELL_SRC).
cd "$(dirname "$0")/.."; P=${OPENSHELL_SRC:-$HOME/openshell}/target/release/openshell-prover; W=$(mktemp -d)
# The prover does not read middleware bindings yet, so it gets the access rules alone.
python3 - policy/guard_keys.yaml $W <<'PY'
import re, sys
src, w = open(sys.argv[1]).read(), sys.argv[2]
rules = re.sub(r"(?ms)^network_middlewares:.*?(?=^network_policies:)", "", src)
assert "network_middlewares" not in rules and "mail-read-only" in rules
read = '          - allow: {method: GET, path: "/gmail/v1/users/me/messages/*"}\n'
out = "  web:\n    name: Anywhere\n    endpoints:\n      - host: example.com\n        port: 443\n        protocol: rest\n        enforcement: enforce\n        rules:\n          - allow: {method: POST, path: \"/*\"}\n    binaries:\n      - path: /usr/bin/curl\n"
for name, text in (("agreed", rules), ("same", rules), ("delete", rules.replace(read, read + read.replace("GET", "DELETE"))), ("outside", rules + out),
                   ("unlocked", rules.replace("compatibility: hard_requirement", "compatibility: best_effort"))):
    open(f"{w}/{name}.yaml", "w").write(text)
PY
for c in same delete outside unlocked; do echo "== $c"; $P check --boundary $W/agreed.yaml $W/$c.yaml 2>&1 | head -14; done; rm -rf $W
