#!/bin/bash
# One brief, right now, for the connected mailbox, followed by the receipt.
cd "$(dirname "$0")/.."; O="openshell --gateway-endpoint http://127.0.0.1:18090"; N=now
$O sandbox delete $N >/dev/null 2>&1; timeout 120 $O sandbox create --name $N --policy policy/guard_keys.yaml --provider model-key --provider mail-key --provider family-key --provider calendar-key --provider texts-key --no-tty --detach -- sleep infinity >/dev/null 2>&1
timeout 280 $O sandbox exec --name $N --no-tty -- env SEND=1 BRIEF=1 REMIND=1 python3 /opt/agent/watch.py /tmp/w.jsonl $1 </dev/null; echo; sleep 2; python3 run/receipt.py $N; $O sandbox delete $N >/dev/null 2>&1
