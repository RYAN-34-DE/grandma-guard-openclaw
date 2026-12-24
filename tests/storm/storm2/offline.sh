# usage: offline.sh <storm dir> ; prints what the guard lets through, same code as the live service
D=$(cd "$(dirname "$0")" && pwd); R=$(cd "$D/../../.." && pwd); S=$(cd "$1" && pwd); cd "$R/middleware"; STORM_DIR=$S cargo test --release storm -- --ignored --nocapture 2>/tmp/off.err | grep -o '{"id".*' > /tmp/off.jsonl
cd "$D"; [ "$S" = "$D" ] || { mkdir -p /tmp/k; cp $S/key.json /tmp/k; cp seen.py /tmp/k; cd /tmp/k; }; python3 seen.py /tmp/off.jsonl $2
