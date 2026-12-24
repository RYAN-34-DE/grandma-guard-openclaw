#!/bin/bash
# Puts the four fixes on the server: code files, the sandbox image, and a restart of the family service only.
. "$(dirname "$0")/common.sh"; cd $ROOT; set -e
[ -f $FIX/backup.tgz ] && { echo "STOP: already applied once (backup exists at $FIX/backup.tgz). Run 9_rollback.sh first if you mean to do it again."; exit 1; }
patch -p1 --dry-run < $HERE/code.patch >/dev/null || { echo "STOP: the patch does not fit this copy. Nothing was changed."; exit 1; }
tar czf $FIX/backup.tgz image/agent/watch.py services/family_text.py services/drill.py services/services.py $(ls tests/hardening.py 2>/dev/null)
patch -p1 < $HERE/code.patch
mkdir -p tests; cp $HERE/files/tests/*.py tests/
echo "== offline checks on the server (some need files that a download does not have; failures are listed)"
python3 tests/hardening.py > $OUT/hardening_server.txt 2>&1 || true; tail -1 $OUT/hardening_server.txt; grep -c "^ok" $OUT/hardening_server.txt || true; grep -E "^FAIL|Error" $OUT/hardening_server.txt | head -10 || true
echo "== image"
docker image inspect local/grandma-box:before_fix_dec24 >/dev/null 2>&1 || docker tag local/grandma-box:dev local/grandma-box:before_fix_dec24
C=$(mktemp -d); cp image/agent/watch.py $C/watch.py; chmod 644 $C/watch.py
printf 'FROM local/grandma-box:before_fix_dec24\nCOPY watch.py /opt/agent/watch.py\n' > $C/Dockerfile
docker build -q -t local/grandma-box:dev $C
docker run --rm --entrypoint sh local/grandma-box:dev -c 'ls -ln /opt/agent/watch.py; grep -c "NEW_NUMBER\|sys.modules.setdefault" /opt/agent/watch.py; python3 -c "import sys; sys.path.insert(0, \"/opt/agent\"); import watch; print(\"loads:\", watch.NEW_NUMBER(\"Hi mum this is my new number\"))"'
echo "== family service: restart so it reads the new words"
python3 $HERE/proc.py restart "services.py family" $FIX/family.json
sleep 1; (: </dev/tcp/127.0.0.1/18082) && echo "family service answers on 18082"
echo APPLIED
