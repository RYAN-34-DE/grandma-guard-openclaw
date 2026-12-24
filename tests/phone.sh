#!/bin/bash
# The family's phones, against a real ntfy server in Docker on this computer. Nothing goes to ntfy.sh. Takes about a minute.
cd "$(dirname "$0")/.."; docker rm -f gg-ntfy >/dev/null 2>&1; W=$(mktemp -d); trap 'kill $F 2>/dev/null; docker rm -f gg-ntfy >/dev/null 2>&1; rm -rf $W' EXIT
export PHONE_DIR=$W PHONE_WAIT=6; S=http://127.0.0.1:18099; T=family-test; echo "{\"server\": \"$S\", \"topic\": \"$T\"}" > $W/phone.json
ntfy() { docker run -d --name gg-ntfy --network host -e NTFY_VISITOR_REQUEST_LIMIT_EXEMPT_HOSTS=127.0.0.1 binwiederhier/ntfy:latest serve --listen-http 127.0.0.1:18099 --base-url $S --cache-file /tmp/c.db >/dev/null; for i in $(seq 20); do curl -sf $S/v1/health >/dev/null && break; sleep .3; done; }
got() { curl -s "$S/$T/json?poll=1&since=all$1" | python3 -c "import json,sys;[print('  ', 'priority', m.get('priority', 3), '|', m['message'][:75], '| button' if m.get('actions') else '') for m in map(json.loads, sys.stdin) if m['event']=='message']"; }
alert() { curl -s -o /dev/null -w "service says HTTP %{http_code}\n" -d "$1" http://127.0.0.1:18092/alert; }
(cd services; exec env -u FAMILY_MAIL -u SERVICE_TOKEN python3 services.py family 18092 . $W/family.jsonl >$W/log 2>&1) & F=$!; for i in $(seq 30); do (: </dev/tcp/127.0.0.1/18092) 2>/dev/null && break; sleep .2; done
echo "== ntfy is down when the alert comes. It is sent once ntfy is back"; alert '{"level":"urgent","scheme":"investment","reason":"money_moving","partial":false}'; ntfy; sleep 5; got
mkdir $W/q; echo "{\"server\": \"$S\", \"topic\": \"quiet-test\"}" > $W/q/phone.json
(cd services; PHONE_DIR=$W/q PHONE_WAIT=3 python3 -c "import phone,time;phone.ring('Call her now.','urgent');[(time.sleep(1),phone.tend()) for _ in range(20)]") & Q=$!
echo "== nobody answers, so it rings again"; sleep 6; got
echo "== someone taps the button. No more reminders"; K=$(curl -s "$S/$T/json?poll=1&since=all" | head -1 | python3 -c "import json,sys;a=json.loads(sys.stdin.readline())['actions'][0];print(a['url'],a['body'])"); curl -s -o /dev/null -d "${K#* }" "${K% *}"; sleep 12; got
echo "== the waiting warning: moved by each finished check, sent when the checks stop"
(cd services; python3 -c "import phone;phone.checked();phone.checked()"); got "&scheduled=1" | grep -c "not been checked" | sed 's/^/  waiting: /'
curl -s -H "In: 10s" -d "Her messages have not been checked for a day." $S/$T/last-check | grep -o '"error":.*'; sleep 25; got | grep "not been checked"
echo "== nobody ever answers: it stops after four"; wait $Q; T=quiet-test got | wc -l
