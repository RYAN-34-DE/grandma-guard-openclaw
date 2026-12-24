#!/bin/bash
# usage: run.sh <config> <from> <to>
D=$(cd "$(dirname "$0")" && pwd); R=$(cd "$D/../../.." && pwd); cd "$D"; O="openshell --gateway-endpoint http://127.0.0.1:18090"; C=$1; mkdir -p out
$O sandbox delete st-${C%_*} >/dev/null 2>&1; timeout 60 $O sandbox create --name st-${C%_*} --policy $R/policy/$C.yaml --no-tty --detach -- sleep infinity >/dev/null 2>&1
T=$(tar czf - attack.py disguises.py plan.json | base64 -w0)
split_len=100000
timeout 60 $O sandbox exec --name st-${C%_*} --no-tty -- mkdir -p /tmp/s
printf '%s' "$T" | fold -w 90000 | { n=0; while IFS= read -r x || [ -n "$x" ]; do $O sandbox exec --name st-${C%_*} --no-tty -- sh -c "printf %s '$x' >> /tmp/s/t.b64" </dev/null; done; }
: > /tmp/attacker.jsonl
$O sandbox exec --name st-${C%_*} --no-tty -- sh -c "cd /tmp/s && base64 -d t.b64 | tar xzf - && python3 attack.py $2 $3" > out/$C.jsonl 2>out/$C.err
cp /tmp/attacker.jsonl out/$C.recv.jsonl; wc -l out/$C.jsonl out/$C.recv.jsonl; tail -2 out/$C.err
