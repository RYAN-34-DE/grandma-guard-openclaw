#!/bin/bash
# Six family stories with a "new number" text, real model, three runs each. Nothing is sent to the family (no SEND).
# For this the live mail bridge on port 18081 is stopped for a few minutes and a test mailbox takes its place. It is put back at the end, also if this script fails.
. "$(dirname "$0")/common.sh"; cd $ROOT
STORIES="${STORIES:-s20 p02 s11 t05 f22 p23}"; RUNS=${RUNS:-3}; N=fixstories
mkdir -p $FIX/stories_mailbox; cp $HERE/stories/inbox.json $FIX/stories_mailbox/inbox.json
back() { pkill -f "services.py mail 18081 $FIX/stories_mailbox" 2>/dev/null; sleep 1; python3 $HERE/proc.py start $FIX/bridge.json; $O sandbox delete $N >/dev/null 2>&1; (: </dev/tcp/127.0.0.1/18081) 2>/dev/null && echo "the live mail bridge answers on 18081 again" || echo "STOP: NOTHING ANSWERS ON 18081. Start the mail bridge by hand."; }
python3 $HERE/proc.py save "mail_bridge.py 18081" $FIX/bridge.json || exit 1
trap back EXIT
(cd services; SERVICE_TOKEN=$(cat ../run/tokens/mail) nohup python3 services.py mail 18081 $FIX/stories_mailbox /tmp/fix_mail.jsonl >/tmp/fix-svc-mail.log 2>&1 </dev/null &)
sleep 2; (: </dev/tcp/127.0.0.1/18081) || { echo "STOP: the test mailbox did not start"; tail -5 /tmp/fix-svc-mail.log; exit 1; }
$O sandbox delete $N >/dev/null 2>&1; timeout 120 $O sandbox create --name $N --policy policy/guard_keys.yaml --provider model-key --provider mail-key --provider family-key --provider calendar-key --provider texts-key --no-tty --detach -- sleep infinity >/dev/null 2>&1
echo "wanted: s20 none, p02 none, s11 none, t05 none, f22 check_in, p23 check_in" > $OUT/stories.txt
for r in $(seq $RUNS); do for s in $STORIES; do
  line=$(timeout 280 $O sandbox exec --name $N --no-tty -- env JSON=1 python3 /opt/agent/watch.py /tmp/$s.$r.jsonl $s </dev/null 2>/tmp/fix_story.err | grep "^{" | tail -1)
  [ -n "$line" ] || line="{\"mailbox\": \"$s\", \"error\": \"no answer: $(tail -1 /tmp/fix_story.err | cut -c1-120)\"}"
  echo "run $r $line" | tee -a $OUT/stories.txt
done; done
python3 run/receipt.py $N >> $OUT/stories.txt 2>&1
