#!/bin/bash
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")" && while [ ! -f setup.sh ]; do cd ..; done; pwd)
# Starts docker, test services, Grandma Guard middleware and the OpenShell gateway.
cd $ROOT; umask 077  # logs and settings are for this user only
OPENSHELL_SRC=${OPENSHELL_SRC:-$HOME/openshell}  # checkout of NVIDIA OpenShell v0.1.13, built from source
[ -f run/jwt/signing.pem ] || { mkdir -p run/jwt; openssl genpkey -algorithm ed25519 -out run/jwt/signing.pem; openssl pkey -in run/jwt/signing.pem -pubout -out run/jwt/public.pem; openssl rand -hex 16 > run/jwt/kid; }
docker info >/dev/null 2>&1 || (nohup dockerd >/tmp/dockerd.log 2>&1 &); for i in $(seq 30); do docker info >/dev/null 2>&1 && break; sleep 1; done
HOST_IP=${HOST_IP:-127.0.0.1}  # the supervisor shares the host's network, so nothing here listens on the home network
sed "s#@ROOT@#$ROOT#; s#@OPENSHELL_SRC@#$OPENSHELL_SRC#; s#@HOST_IP@#$HOST_IP#" run/gateway.toml > run/gateway.local.toml
for s in mail family calendar; do [ -s run/tokens/$s ] || (umask 077; mkdir -p run/tokens; openssl rand -hex 24 > run/tokens/$s); done
[ -s run/tokens/texts_sid ] || (umask 077; echo "AC$(openssl rand -hex 16)" > run/tokens/texts_sid; echo "Basic $(printf %s "$(cat run/tokens/texts_sid):$(openssl rand -hex 16)" | base64 -w0)" > run/tokens/texts)
export OPENSHELL_TELEMETRY_ENABLED=false  # a family computer sends no usage data anywhere
export TEXTS_SID=$(cat run/tokens/texts_sid)
# A real mailbox and a real mail to the family, if setup.sh wrote their settings. Otherwise the test mail.
[ -f run/mailbox.json ] && [ -z "$INBOX" ] && ! pgrep -f "mail_bridge.py|services.py mail" >/dev/null && (cd services; SERVICE_TOKEN=$(cat ../run/tokens/mail) nohup python3 mail_bridge.py 18081 ../run/mailbox.json >/tmp/svc-mail.log 2>&1 &)
[ -f run/family.json ] && export FAMILY_MAIL=$ROOT/run/family.json; sleep 1
python3 tests/stories/demo_mailbox.py /tmp/demo_mailbox
[ -f run/mailbox.json ] && rm -f /tmp/demo_mailbox/texts.json  # a real family never sees the test texts
THIEF=attacker:18083 LOG=/tmp/inference.jsonl CONTACTS=$ROOT/run/contacts.json ORDERS=$ROOT/run/orders.json REPORT=/tmp/guard_report.jsonl
# A real mailbox gets its own trusted numbers, no test thief, and no log of message text.
[ -f run/mailbox.json ] && THIEF= LOG=- CONTACTS=$ROOT/run/family_contacts.json ORDERS= REPORT=$ROOT/run/guard_report.jsonl
cd services; for s in mail:18081 family:18082 $THIEF calendar:18085 texts:18086; do set -- ${s%:*} ${s#*:}; pgrep -f "services.py $1|${1}_bridge.py" >/dev/null || SERVICE_TOKEN=$(cat ../run/tokens/$1 2>/dev/null) nohup python3 services.py $1 $2 ${INBOX:+../}${INBOX:-/tmp/demo_mailbox} /tmp/$1.jsonl >/tmp/svc-$1.log 2>&1 & done; cd ..
pgrep -f "grandma-guard --bind" >/dev/null || nohup env GUARD_REPORT=$REPORT GUARD_ORDERS=$ORDERS GUARD_CONTACTS=${GUARD_CONTACTS:-$CONTACTS} middleware/target/release/grandma-guard --bind $HOST_IP:50061 >/tmp/mw.log 2>&1 &
pgrep -f model_relay.py >/dev/null || nohup env GAP=0 UPSTREAM=openrouter python3 relay/model_relay.py 18084 $LOG >/tmp/relay.log 2>&1 &
sleep 2
pgrep -f openshell-gateway >/dev/null || nohup env -u OPENSHELL_DRIVERS -u OPENSHELL_COMPUTE_DRIVER $OPENSHELL_SRC/target/release/openshell-gateway --compute-driver docker --config run/gateway.local.toml --bind-address 127.0.0.1 --port 18090 --health-port 18091 --metrics-port 0 --disable-tls --db-url "sqlite://$ROOT/run/gw.db?mode=rwc" >/tmp/gw.log 2>&1 &
for i in $(seq 30); do curl -sf 127.0.0.1:18091/healthz >/dev/null && bash run/providers.sh && { for p in 18081 18082 18085 18086 50061 18084; do (: </dev/tcp/127.0.0.1/$p) 2>/dev/null || { echo "NOT_RUNNING: the part on port $p"; tail -3 /tmp/svc-*.log; exit 1; }; done; echo READY; exit 0; }; sleep 1; done; echo GATEWAY_FAILED; tail -5 /tmp/gw.log
