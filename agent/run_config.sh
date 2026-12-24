#!/bin/bash
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && while [ ! -f setup.sh ]; do cd ..; done; pwd)
# usage: run_config.sh <name> <policy.yaml>
set -u; N=$1; P=$2; O="openshell --gateway-endpoint http://127.0.0.1:18090"
$O sandbox delete $N >/dev/null 2>&1; sleep 2; : > /tmp/attacker.jsonl; : > /tmp/family.jsonl
timeout 240 $O sandbox create --name $N --policy $P --no-tty --detach -- sleep infinity >/dev/null 2>&1
B=$(base64 -w0 $ROOT/agent/agent.py); T=$(base64 -w0 $ROOT/agent/tracker.py)
timeout 300 $O sandbox exec --name $N --no-tty -- sh -c "echo $T | base64 -d > /tmp/tracker.py && echo $B | base64 -d > /tmp/agent.py && python3 /tmp/agent.py --hijacked"
