#!/bin/bash
# Sets up everything on a Linux machine that has Docker, Rust 1.95+, Python 3 and a built OpenShell v0.1.13 checkout.
#   OPENSHELL_SRC=/path/to/openshell ./setup.sh            test mailbox
#   OPENSHELL_SRC=/path/to/openshell ./setup.sh mailbox    asks for a real mailbox (Gmail, Yahoo, AOL, iCloud or any IMAP server)
#   ... add "daily" as the last word to have OpenClaw run it every morning at 8 and look for scams every hour until 21
set -e; cd "$(dirname "$0")"; ROOT=$PWD; export OPENSHELL_SRC=${OPENSHELL_SRC:-$HOME/openshell}
no() { echo "Missing: $1"; exit 1; }
command -v docker >/dev/null || no "Docker"; docker info >/dev/null 2>&1 || no "a running Docker, or the right to use it"; [ -x middleware/target/release/grandma-guard ] || command -v cargo >/dev/null || no "Rust, from https://rustup.rs"; command -v python3 >/dev/null || no "Python 3"
command -v openshell >/dev/null || no "the openshell command"
[ -x "$OPENSHELL_SRC/target/release/openshell-gateway" ] || no "a built OpenShell v0.1.13. See GUIDE.md, then set OPENSHELL_SRC"
mkdir -p ~/.secrets; chmod 700 ~/.secrets
[ -s ~/.secrets/model_key ] || { read -rsp "OpenRouter key (stays on this machine): " K; echo; (umask 077; printf %s "$K" > ~/.secrets/model_key); }

if [ "$1" = mailbox ]; then
  read -rp "Her mail address: " A; D=$(echo "${A##*@}" | tr A-Z a-z)
  case $D in
    gmail.com|googlemail.com) H=imap.gmail.com S=smtp.gmail.com;;
    yahoo.*|ymail.com) H=imap.mail.yahoo.com S=smtp.mail.yahoo.com;;
    aol.com) H=imap.aol.com S=smtp.aol.com;;
    icloud.com|me.com|mac.com) H=imap.mail.me.com S=;;
    *) read -rp "IMAP server: " H; read -rp "SMTP server (empty if none): " S;;
  esac
  read -rsp "App password (made in her account's security page, not her normal password): " P; echo
  read -rp "Family address for alerts (empty for none): " F
  (umask 077; printf %s "$P" > ~/.secrets/mailbox_password
   python3 - "$H" "$S" "$A" "$F" <<'PY'
import json, os, sys
host, smtp, user, family = sys.argv[1:]; pw = os.path.expanduser("~/.secrets/mailbox_password")
json.dump({"mailbox": {"type": "imap", "host": host, "user": user, "password_file": pw}}, open("run/mailbox.json", "w"))
if family and smtp: json.dump({"host": smtp, "user": user, "password_file": pw, "to": [family]}, open("run/family.json", "w"))
elif family: print("No mail to the family: this provider has no direct mail port. Alerts are only written to /tmp/svc-family.log.")
PY
  )
fi

[ -f READY_MADE ] || { echo "Building the guard. The first time takes a few minutes."; (cd middleware && cargo build --release -q); }
docker image inspect local/os-supervisor:dev >/dev/null 2>&1 || no "the supervisor image local/os-supervisor:dev. See GUIDE.md"
[ -f READY_MADE ] || docker build -q -t local/grandma-box:dev -f image/Dockerfile image >/dev/null
pkill -f "services.py |mail_bridge.py|model_relay.py|grandma-guard --bind" || true  # they read the settings when they start
sleep 1
run/start_all.sh > /tmp/start.log 2>&1 </dev/null || true; grep -q READY /tmp/start.log || { tail -5 /tmp/start.log; exit 1; }

if [ "${!#}" = daily ]; then
  command -v openclaw >/dev/null || no "OpenClaw"
  command -v ssh >/dev/null || no "ssh, which OpenClaw needs to reach the sandbox: sudo apt install openssh-client"
  [ -s run/tokens/openclaw ] || (umask 077; openssl rand -hex 24 > run/tokens/openclaw)
  export OPENCLAW_GATEWAY_TOKEN=$(cat run/tokens/openclaw) NVIDIA_API_KEY=$(cat ~/.secrets/model_key)
  C=${OPENCLAW_CONFIG_PATH:-~/.openclaw/openclaw.json}; W=$(dirname $C)/workspace; mkdir -p $W
  [ -f $C ] || sed "s#/path/to/grandma-guard#$ROOT#" openclaw/openclaw.json > $C
  grep -q guard_keys.yaml $C || { echo "You already use OpenClaw, so $C was left alone. Merge openclaw/openclaw.json into it, then run this again."; exit 1; }
  # An OpenClaw that was set up before Dec 23 still offers the AI tools that run outside the sandbox (GitHub, sessions, elevated).
  python3 - $C openclaw/openclaw.json <<'PY' || { echo "The \"tools\" part of $C gives the AI more than commands in the sandbox. Copy that part from openclaw/openclaw.json, then run this again."; exit 1; }
import json, sys
try: mine, ours = (json.load(open(f)).get("tools") or {} for f in sys.argv[1:])
except ValueError: sys.exit(1)
sys.exit(not (set(mine.get("allow") or ["*"]) <= set(ours["allow"]) and not mine.get("alsoAllow") and (mine.get("elevated") or {}).get("enabled") is False and (mine.get("exec") or {}).get("host") == "sandbox"))
PY
  CLAW=$(openclaw --version 2>/dev/null | grep -oE '20[0-9]{2}\.[0-9]+\.[0-9]+' | head -1)  # the plugin has to match OpenClaw
  openclaw plugins list 2>/dev/null | grep -i openshell | grep -q "$CLAW" || openclaw plugins install --force "npm:@openclaw/openshell-sandbox@$CLAW" >/tmp/plugin.log 2>&1 || no "the OpenShell plugin for OpenClaw. See /tmp/plugin.log"
  grep -qs "Grandma Guard Sunday note" $W/AGENTS.md || { grep -qs "Grandma Guard" $W/AGENTS.md && sed -n "/Grandma Guard question/,\$p" openclaw/AGENTS.md || cat openclaw/AGENTS.md; } >> $W/AGENTS.md
  pgrep -f openclaw-gateway >/dev/null || { (cd /tmp; nohup openclaw gateway run >/tmp/ocgw.log 2>&1 </dev/null &); }
  for i in $(seq 40); do JOBS=$(openclaw cron list 2>/dev/null) && break; [ $i -lt 40 ] || no "an answer from OpenClaw. See /tmp/ocgw.log"; sleep 1; done
  TZ_NAME=$(cd services; python3 -B -c "import calm; print(calm.zone())")  # many computers have no /etc/timezone
  job() { echo "$JOBS" | grep -q "$1" || openclaw cron add --name "$1" --cron "$2" --tz "$TZ_NAME" --message "$3" --no-deliver >/dev/null; }
  job "Grandma's morning brief" "0 8 * * *" "Give Grandma her morning brief."
  job "Grandma's scam check" "0 9-21 * * *" "Check Grandma's mail for scams only."
  job "Grandma's Sunday note" "30 17 * * 0" "Send Grandma's Sunday note."
  echo "OpenClaw gives the brief at 8 in the morning and checks for scams every hour until 9 at night ($TZ_NAME time). Try it now: openclaw agent --agent main --message \"Give Grandma her morning brief.\""
fi
echo "Ready. See it work: ./demo.sh    Her brief now: run/brief_now.sh"
