#!/bin/bash
# Takes the fixes off the server again: old code files, old image, family service restarted.
. "$(dirname "$0")/common.sh"; cd $ROOT
[ -f $FIX/backup.tgz ] || { echo "nothing to roll back"; exit 0; }
tar xzf $FIX/backup.tgz && docker tag local/grandma-box:before_fix_dec24 local/grandma-box:dev && python3 $HERE/proc.py restart "services.py family" $FIX/family.json && mv $FIX/backup.tgz $FIX/backup.rolled_back.tgz && echo ROLLED_BACK
