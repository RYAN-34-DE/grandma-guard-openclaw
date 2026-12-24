#!/bin/bash
# Live mailbox, three checks in one sandbox with REMEMBER=1, then one without. Nothing is sent to the family (no SEND).
. "$(dirname "$0")/common.sh"; cd $ROOT; N=fixremember; F=$OUT/remember.txt
$O sandbox delete $N >/dev/null 2>&1; timeout 120 $O sandbox create --name $N --policy policy/guard_keys.yaml --provider model-key --provider mail-key --provider family-key --provider calendar-key --provider texts-key --no-tty --detach -- sleep infinity >/dev/null 2>&1
{ echo "start: $(TZ=America/New_York date)"
for i in 1 2 3 4; do
  R="REMEMBER=1"; [ $i = 4 ] && R="REMEMBER=0"
  s=$(date +%s)
  line=$(timeout 280 $O sandbox exec --name $N --no-tty -- env JSON=1 BRIEF=1 $R python3 /opt/agent/watch.py /tmp/r.jsonl </dev/null 2>/dev/null | grep "^{" | tail -1)
  echo "$line" | python3 -c "
import json,sys
r=json.loads(sys.stdin.read() or '{}'); print('check $i ($R), $(( $(date +%s) - s )) s:', {k: r.get(k) for k in ('messages','level','scheme','scams_found','unchecked','withheld','remembered')}); print('   brief:', (r.get('brief') or {}).get('text','').replace(chr(10),' | ')[:400])"
  echo "   model requests so far in this sandbox, from OpenShell's log:"; python3 run/receipt.py $N 2>&1 | grep -E "model|mailbox|refused" | sed 's/^/     /'
done; } 2>&1 | mask | tee $F
$O sandbox delete $N >/dev/null 2>&1
