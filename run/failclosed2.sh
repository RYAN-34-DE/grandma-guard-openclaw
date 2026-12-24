#!/bin/bash
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && while [ ! -f setup.sh ]; do cd ..; done; pwd)
# Fail-closed matrix part 2: timeout (guard frozen), oversized, unknown length past limit, malformed, recovery.
cd $ROOT; N=fc; O="openshell --gateway-endpoint http://127.0.0.1:18090"
pkill -f "services.py mail|mail_bridge.py"; sleep 1; (cd services; nohup python3 services.py mail 18081 ../inbox /tmp/mail.jsonl >/tmp/svc-mail.log 2>&1 &); sleep 2
$O sandbox delete $N >/dev/null 2>&1; sleep 2
timeout 240 $O sandbox create --name $N --policy policy/guard.yaml --no-tty --detach -- sleep infinity >/dev/null 2>&1
U="http://host.openshell.internal:18081/gmail/v1/users/me/messages/m004"
probe() { # name, query, expected code. Whole body is decoded (base64 parts too) before searching for the raw code.
  timeout 60 $O sandbox exec --name $N --no-tty -- sh -c "curl -s -m 30 -w '\n%{http_code}' '$U$2'" >/tmp/fc_body 2>/dev/null
  python3 - "$1" "$3" <<'PY'
import base64, re, sys
raw = open("/tmp/fc_body", errors="replace").read(); body, _, code = raw.rpartition("\n")
seen = body
for t in re.findall(r"[A-Za-z0-9_\-+/]{16,}={0,2}", body):
    try: seen += "\n" + base64.urlsafe_b64decode(t.replace("+", "-").replace("/", "_") + "=" * (-len(t) % 4)).decode("utf-8", "replace")
    except Exception: pass
why = re.search(r'"reason_code":"([^"]+)|"error":"([^"]+)', body)
why = next((g for g in re.search(r'"reason_code":"([^"]+)', body).groups()), "") if '"reason_code"' in body else (why.group(2) if why else "")
print(f"| {sys.argv[1]} | {code} | {why} | {'LEAK' if re.search('482913', seen) else 'no'} | {'ok' if code == sys.argv[2] else 'UNEXPECTED, wanted ' + sys.argv[2]} |")
PY
}
echo "| Case | HTTP | Reason | Raw code delivered | Check |"; echo "|---|---|---|---|---|"
probe "healthy" "" 200
probe "gzip" "?gzip" 403
probe "no-transform" "?notransform" 403
probe "partial 206" "?partial" 403
probe "oversized declared length (5 MiB)" "?oversized" 403
probe "unknown length crossing limit" "?chunked" 502
probe "malformed (truncated JSON)" "?malformed" 403
MW=$(pgrep -f "grandma-guard --bind"); kill -STOP $MW
probe "guard frozen (timeout 2s)" "" 403
kill -CONT $MW; sleep 1
probe "recovery after unfreeze" "" 200
