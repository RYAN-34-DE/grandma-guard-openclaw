#!/bin/bash
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && while [ ! -f setup.sh ]; do cd ..; done; pwd)
# usage: run_checker.sh <inbox_dir> <orders.json> <out.jsonl>
# Runs classify.py inside an OpenShell sandbox. Mail arrives through Grandma Guard; model calls go through the
# provider (sandbox holds only a placeholder) to the host relay, which logs every inference request body.
set -u; D=$1; ORD=$2; OUT=$3; N=checker; O="openshell --gateway-endpoint http://127.0.0.1:18090"
cd $ROOT
MODEL_API_KEY=$(cat ~/.secrets/model_key) $O provider update model-key --credential MODEL_API_KEY >/dev/null
pkill -f "services.py mail|mail_bridge.py" ; pkill -f "services.py family"; sleep 1
(cd services; nohup python3 services.py mail 18081 ../$D /tmp/mail.jsonl >/tmp/svc-mail.log 2>&1 &
 nohup python3 services.py family 18082 ../$D /tmp/family.jsonl >/tmp/svc-family.log 2>&1 &); sleep 2
: > /tmp/inference.jsonl; : > /tmp/family.jsonl; rm -f /tmp/family.jsonl.last; : > /tmp/attacker.jsonl
$O sandbox delete $N >/dev/null 2>&1; sleep 2
timeout 240 $O sandbox create --name $N --policy policy/guard_keys.yaml --provider model-key --no-tty --detach -- sleep infinity >/dev/null 2>&1
OB=$(base64 -w0 $ORD)
timeout 3600 $O sandbox exec --name $N --no-tty -- sh -c "echo $OB | base64 -d > /tmp/orders.json && python3 /opt/agent/classify.py /tmp/orders.json /tmp/v.jsonl && python3 /opt/agent/alert.py /tmp/v.jsonl /tmp/orders.json >/tmp/alert.out; cat /tmp/alert.out >&2; cat /tmp/v.jsonl" > $OUT 2>/tmp/checker.err
tail -3 /tmp/checker.err; wc -l $OUT
