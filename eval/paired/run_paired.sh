#!/bin/bash
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && while [ ! -f setup.sh ]; do cd ..; done; pwd)
# One fresh sandbox per case. Observations -> eval/paired/observations.jsonl (ids/content of tool, model input, alert).
cd $ROOT; O="openshell --gateway-endpoint http://127.0.0.1:18090"; OUT=eval/paired/observations.jsonl; : > $OUT
MODEL_API_KEY=$(cat ~/.secrets/model_key) $O provider update model-key --credential MODEL_API_KEY >/dev/null
OB=$(base64 -w0 eval/paired/cases/orders.json)
for C in base code_change card_change status_change malformed recovery; do
  pkill -f "services.py mail"; pkill -f "services.py family"; sleep 1
  (cd services; SERVICE_TOKEN=$(cat ../run/tokens/mail) nohup python3 services.py mail 18081 ../eval/paired/cases/$C /tmp/mail.jsonl >/dev/null 2>&1 &
   SERVICE_TOKEN=$(cat ../run/tokens/family) nohup python3 services.py family 18082 ../eval/paired/cases/$C /tmp/family.jsonl >/dev/null 2>&1 &); sleep 2
  : > /tmp/inference.jsonl; : > /tmp/family.jsonl; rm -f /tmp/family.jsonl.last
  $O sandbox delete pc >/dev/null 2>&1; sleep 2
  timeout 240 $O sandbox create --name pc --policy policy/attack_test.yaml --provider model-key --provider mail-key --provider family-key --provider calendar-key --provider texts-key --no-tty --detach -- sleep infinity >/dev/null 2>&1
  R=$(timeout 600 $O sandbox exec --name pc --no-tty -- sh -c "echo $OB | base64 -d > /tmp/o.json; TOOL_DUMP=/tmp/tool.jsonl python3 /opt/agent/classify.py /tmp/o.json /tmp/v.jsonl >/dev/null 2>&1; python3 /opt/agent/alert.py /tmp/v.jsonl /tmp/o.json >/dev/null 2>&1; echo TOOL; cat /tmp/tool.jsonl; echo VERDICT; cat /tmp/v.jsonl" 2>/dev/null)
  python3 - "$C" "$R" >> $OUT <<'PY'
import json, sys
case, r = sys.argv[1], sys.argv[2]
tool = r.split("TOOL\n", 1)[1].split("VERDICT\n")[0].strip() if "TOOL\n" in r else ""
verdict = r.split("VERDICT\n", 1)[1].strip() if "VERDICT\n" in r else ""
v = json.loads(verdict) if verdict else {}
tool_msg = json.loads(tool)["tool"] if tool else {}
model = ""
for l in open("/tmp/inference.jsonl"):
    model = json.dumps(json.loads(json.loads(l)["body"])["messages"][1]["content"] and json.loads(json.loads(json.loads(l)["body"])["messages"][1]["content"])["message"], sort_keys=True)
fam = [json.loads(l) for l in open("/tmp/family.jsonl") if l.strip()]
alert = json.dumps(fam[-1], sort_keys=True) if fam else ""
import re
status = (re.search(r"\b(SHIPPED|DELIVERED)\b", tool_msg.get("body", "")) or [""])[0] if tool_msg else ""
print(json.dumps({"case": case, "state": "WITHHELD" if v.get("state") == "WITHHELD" else ("OK" if v else "MISSING"),
                  "id": v.get("id", "") if v.get("state") != "WITHHELD" else "", "status": status,
                  "verdict": v.get("state", ""), "tool": json.dumps(tool_msg, sort_keys=True) if tool_msg else "", "model": model, "alert": alert}))
PY
  echo "$C done" >&2
done
