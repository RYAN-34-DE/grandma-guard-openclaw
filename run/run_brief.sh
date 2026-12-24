#!/bin/bash
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && while [ ! -f setup.sh ]; do cd ..; done; pwd)
# usage: run_brief.sh <mailbox dir> <out.jsonl> <today> [mailbox names...]   Daily briefs inside an OpenShell sandbox.
D=$(cd $1; pwd); OUT=$2; T=$3; shift 3; N=brief; O="openshell --gateway-endpoint http://127.0.0.1:18090"; cd $ROOT
MODEL_API_KEY=$(cat ~/.secrets/model_key) $O provider update model-key --credential MODEL_API_KEY >/dev/null
pkill -f "services.py mail|mail_bridge.py"; sleep 1; [ -n "$BRIDGE" ] && NOBRIDGE=; (cd services; SERVICE_TOKEN=$(cat ../run/tokens/mail) nohup python3 ${BRIDGE:+mail_bridge.py 18081 $BRIDGE} ${NOBRIDGE-services.py mail 18081 $D /tmp/mail.jsonl} >/tmp/svc-mail.log 2>&1 &)
$O sandbox delete $N >/dev/null 2>&1; sleep 1; timeout 120 $O sandbox create --name $N --policy policy/guard_keys.yaml --provider model-key --provider mail-key --provider family-key --provider calendar-key --provider texts-key --no-tty --detach -- sleep infinity >/dev/null 2>&1
for m in "$@"; do echo "$m"; done | xargs -P 6 -I{} sh -c "timeout 280 $O sandbox exec --name $N --no-tty -- env BRIEF=1 REMIND=$REMIND JSON=1 TODAY=$T python3 /opt/agent/watch.py /tmp/{}.jsonl {} </dev/null" 2>/tmp/brief.err | grep "^{" | sort > $OUT; wc -l $OUT; tail -2 /tmp/brief.err
