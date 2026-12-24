# shared settings. Source this.
ROOT=/root/grandma-guard; FIX=/root/fix_dec24; OUT=$FIX/out; mkdir -p $OUT
export PATH=$ROOT/runtime/bin:$PATH
O="openshell --gateway-endpoint http://127.0.0.1:18090"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")"; pwd)
mask() { sed -E 's/[A-Za-z0-9._%+-]+@fastmail\.[a-z]+/[test mailbox]/g; s/[A-Za-z0-9._%+-]+@(gmail|outlook|hotmail|yahoo|icloud|proton|protonmail|me|live)\.[a-z.]+/[address]/g'; }
