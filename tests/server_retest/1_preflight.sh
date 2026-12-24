#!/bin/bash
# Reads only. Changes nothing.
. "$(dirname "$0")/common.sh"; cd $ROOT
echo "== time"; date; TZ=America/New_York date
echo "== code"; cat READY_MADE 2>/dev/null; git -C $ROOT log --oneline -1 2>/dev/null || echo "not a git checkout"
echo "== does the patch fit"; patch -p1 --dry-run < $HERE/code.patch && echo PATCH_FITS || echo PATCH_DOES_NOT_FIT
echo "== watch.py: server copy against the copy the patch was made from"; sha256sum image/agent/watch.py | cut -c1-64; cat $HERE/watch.base.sha
echo "== programs"; ps -eo pid,etimes,args | grep -E "services.py|mail_bridge|grandma-guard --bind|model_relay|openshell-gateway|openclaw|sam" | grep -v grep | cut -c1-200
echo "== images"; docker images | grep -E "grandma-box|os-supervisor"
echo "== watch.py in the image against the server copy"; docker run --rm --entrypoint cat local/grandma-box:dev /opt/agent/watch.py | sha256sum | cut -c1-64
docker run --rm --entrypoint sh local/grandma-box:dev -c 'ls -ln /opt/agent; id; python3 -c "import zoneinfo; print(\"time zones in the image:\", zoneinfo.ZoneInfo(\"America/New_York\"))"'
echo "== sandboxes"; $O sandbox list 2>&1 | head -20
echo "== family log and files"; ls -la /tmp/family.jsonl* /tmp/svc-family.log /tmp/svc-mail.log 2>&1; ls run/ | head -40
echo "== phone connected?"; [ -f run/phone.json ] && echo yes || echo no
echo "== disk"; df -h / | tail -1
