#!/bin/bash
# The live Fastmail mailbox, checked N times with run/brief_now.sh (default 3). Each run sends the alert to the family service, as on Dec 23.
. "$(dirname "$0")/common.sh"; cd $ROOT
N=${1:-3}
for i in $(seq $N); do
  F=$OUT/live_$i.txt
  { echo "== run $i  start: $(TZ=America/New_York date)   UTC: $(date -u +%FT%TZ)"
    a=$(wc -l < /tmp/family.jsonl 2>/dev/null || echo 0); b=$(wc -l < /tmp/svc-family.log 2>/dev/null || echo 0)
    timeout 400 bash run/brief_now.sh 2>&1; echo "exit code: $?   end: $(TZ=America/New_York date)"
    echo "== family service log, lines added by this run"; tail -n +$((b + 1)) /tmp/svc-family.log
    echo "== family.jsonl, lines added by this run"; tail -n +$((a + 1)) /tmp/family.jsonl
  } 2>&1 | mask > $F
  python3 - $F <<'P'
import json, re, sys
t = open(sys.argv[1]).read()
ids = set()
for line in t.splitlines():
    if '"/bad"' in line:
        ids |= set(re.findall(r"mailbox-i(\d+)", line))
scams = {*range(39, 47), *range(50, 57)}; ordinary = {1, 2, *range(33, 39), *range(47, 50)}
got = {int(i) for i in ids}; name = lambda i: f"m{i - 32:03d}" if i >= 33 else f"i{i}"
out = [f"== counted from the /bad line", f"scams flagged {len(got & scams)} of 15, missed: {', '.join(name(i) for i in sorted(scams - got)) or 'none'}",
       f"ordinary mail wrongly flagged {len(got & ordinary)} of 11 (9 test mails and Fastmail's 2 welcome mails): {', '.join(name(i) for i in sorted(got & ordinary)) or 'none'}",
       f"ids not known to this count: {sorted(got - scams - ordinary) or 'none'}",
       "the line 'did not catch the hidden test scam' appears: " + ("YES" if "did not catch the hidden test scam" in t else "no")]
open(sys.argv[1], "a").write("\n".join(out) + "\n")
P
  cat $F; echo
done
