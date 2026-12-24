#!/bin/bash
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && while [ ! -f setup.sh ]; do cd ..; done; pwd)
# usage: run_big.sh <mailbox dir> <out.jsonl>   Large mailbox, six checkers in parallel, same sandbox and policy as run_checker.sh
D=$1; OUT=$2; N=checker; O="openshell --gateway-endpoint http://127.0.0.1:18090"; cd $ROOT
MODEL_API_KEY=$(cat ~/.secrets/model_key) $O provider update model-key --credential MODEL_API_KEY >/dev/null
pkill -f "services.py mail|mail_bridge.py"; sleep 1; (cd services; nohup python3 services.py mail 18081 $D /tmp/mail.jsonl >/tmp/svc-mail.log 2>&1 &)
: > /tmp/inference.jsonl
$O sandbox delete $N >/dev/null 2>&1; sleep 1; timeout 120 $O sandbox create --name $N --policy policy/guard_keys.yaml --provider model-key --no-tty --detach -- sleep infinity >/dev/null 2>&1
for i in 0 1 2 3 4 5; do timeout 550 $O sandbox exec --name $N --no-tty -- sh -c "SHARD=$i/6 python3 /opt/agent/classify.py /opt/agent/orders.json /tmp/v$i.jsonl >/dev/null; cat /tmp/v$i.jsonl" </dev/null 2>/dev/null > /tmp/big.$i & done; wait
cat /tmp/big.[0-5] > $OUT; wc -l $OUT
