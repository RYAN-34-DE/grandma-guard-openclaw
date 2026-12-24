#!/bin/bash
# Starts the "Bad Man Sam" page. run/start_all.sh must be running first. Stop it again with: sam/start.sh stop
# The page listens on this computer only. From another computer, open a tunnel first:
#   ssh -L 18200:127.0.0.1:18200 <user>@<this computer>      and then open the link below in a browser there.
cd "$(dirname "$0")/.."; umask 077; mkdir -p run/sam
[ -f run/sam/page.pid ] && kill "$(cat run/sam/page.pid)" 2>/dev/null && sleep 1
[ "$1" = stop ] && { rm -f run/sam/page.pid; echo "Stopped."; exit 0; }
command -v openshell >/dev/null || { [ -x runtime/bin/openshell ] && export OPENSHELL="$PWD/runtime/bin/openshell"; }  # the ready-made download keeps it here
: > run/sam/page.log
nohup python3 sam/page.py >> run/sam/page.log 2>&1 </dev/null &
echo $! > run/sam/page.pid
for i in $(seq 60); do grep -q "Bad Man Sam page" run/sam/page.log && break; sleep 1; done
cat run/sam/page.log
grep -q "Bad Man Sam page" run/sam/page.log || { echo "The page did not start. See run/sam/page.log"; exit 1; }
