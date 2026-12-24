#!/bin/bash
# Reads only: shows how three story mailboxes look to the scam check inside the sandbox. No model call, nothing sent.
. /root/fix_dec24/bundle/common.sh; cd $ROOT; N=fixdiag; HERE=/root/fix_dec24/bundle
back() { pkill -f "services.py mail 18081 $FIX/stories_mailbox" 2>/dev/null; sleep 1; python3 $HERE/proc.py start $FIX/bridge.json; $O sandbox delete $N >/dev/null 2>&1; (: </dev/tcp/127.0.0.1/18081) 2>/dev/null && echo "the live mail bridge answers on 18081 again" || echo "STOP: NOTHING ANSWERS ON 18081. Start the mail bridge by hand."; }
python3 $HERE/proc.py save "mail_bridge.py 18081" $FIX/bridge.json || exit 1
trap back EXIT
(cd services; SERVICE_TOKEN=$(cat ../run/tokens/mail) nohup python3 services.py mail 18081 $FIX/stories_mailbox /tmp/fix_mail.jsonl >/tmp/fix-svc-mail.log 2>&1 </dev/null &)
sleep 2; (: </dev/tcp/127.0.0.1/18081) || { echo "STOP: the test mailbox did not start"; exit 1; }
$O sandbox delete $N >/dev/null 2>&1; timeout 120 $O sandbox create --name $N --policy policy/guard_keys.yaml --provider model-key --provider mail-key --provider family-key --provider calendar-key --provider texts-key --no-tty --detach -- sleep infinity >/dev/null 2>&1
B=$(base64 -w0 /tmp/diag.py)
timeout 120 $O sandbox exec --name $N --no-tty -- sh -c "echo $B | base64 -d > /tmp/diag.py && python3 /tmp/diag.py p02 s20 f22" </dev/null 2>&1 | tee $FIX/out/diag.txt
echo "guard contacts file in use:"; tr '\0' '\n' < /proc/$(pgrep -f "grandma-guard --bind" | head -1)/environ | grep -E "^GUARD_(CONTACTS|ORDERS)=" ; for f in run/family_contacts.json run/contacts.json; do [ -f $f ] && echo "$f: $(python3 -c "import json,sys; print(len(json.load(open('$f'))), 'entries')")" || echo "$f: missing"; done
