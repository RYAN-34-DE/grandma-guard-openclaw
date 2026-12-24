#!/bin/bash
# For families: run this one command, then answer the questions in your browser. Run it again after a restart.
# To only see it work, with a made-up mailbox: ./start.sh demo
# It comes ready made, so nothing is compiled. Needs 64-bit Linux (Ubuntu 24.04 or newer) and Docker.
cd "$(dirname "$0")"; export OPENSHELL_SRC=$PWD/runtime PATH=$PWD/runtime/bin:$PWD/runtime/node/bin:$PATH
stop() { echo; echo "$1"; exit 1; }
[ -f READY_MADE ] || stop "This is the source code. Families need the ready-made download. Developers can use ./setup.sh."
[ "$(uname -sm)" = "Linux x86_64" ] || stop "This download only works on 64-bit Linux."
command -v docker >/dev/null || stop "Docker is missing. Install it from https://docs.docker.com/get-docker/ and run ./start.sh again."
docker info >/dev/null 2>&1 || stop "Docker is not running, or you may not use it yet. Open Docker, wait until it is ready, and run ./start.sh again."
for p in python3 curl openssl; do command -v $p >/dev/null || stop "$p is missing. Run: sudo apt install $p"; done
# OpenClaw reaches the sandbox with ssh. Without it every check fails, and the AI only says so in its own words.
command -v ssh >/dev/null || stop "ssh is missing. Run: sudo apt install openssh-client"
runtime/bin/openshell --version >/dev/null 2>&1 || stop "This Linux is too old. It needs Ubuntu 24.04 or newer."
# ldd says "not found" and still ends without an error, so its words are read.
NEEDS=$(ldd runtime/target/release/openshell-gateway 2>&1)
case $NEEDS in
  *"libz3.so.4 => not found"*) stop "One small program is missing. Run: sudo apt install libz3-4   and then ./start.sh again.";;
  *"not found"*) stop "This Linux is too old. It needs Ubuntu 24.04 or newer.";;
esac
# The sandbox locks its folders with Landlock and does not start without it, so this is said here in plain words.
python3 -c 'import ctypes; raise SystemExit(ctypes.CDLL(None).syscall(444, None, 0, 1) < 1)' || stop "This Linux cannot lock folders (Landlock is off), so the sandbox would not be safe. Use Ubuntu 24.04 or newer with its normal kernel."
docker image inspect local/grandma-box:dev local/os-supervisor:dev >/dev/null 2>&1 || { echo "Unpacking (about a minute)..."; docker load -q -i runtime/images.tar.gz || stop "Docker could not unpack the program. Is the disk full?"; }
# Versions before 2026.11.4 let a tricked AI change OpenClaw's own settings (CVE-2026-145077), so an older one is not used.
CLAW=2026.11.34; new_enough() { [ "$(printf '%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }
HAVE=$(openclaw --version 2>/dev/null | grep -oE '20[0-9]{2}\.[0-9]+\.[0-9]+' | head -1)
if [ -z "$HAVE" ] || ! new_enough "$HAVE" 2026.11.4; then
  echo "Downloading OpenClaw (a few minutes, only the first time)..."
  if ! command -v npm >/dev/null || ! new_enough "$(node -p process.versions.node)" 24.16.0 || [ "$(node -p "process.versions.node.split('.')[0]")" = 25 ]; then
    mkdir -p runtime/node; N=v24.24.0; F=node-$N-linux-x64.tar.gz
    curl -fsSLo /tmp/$F https://nodejs.org/dist/$N/$F && curl -fsSL https://nodejs.org/dist/$N/SHASUMS256.txt | grep " $F\$" | (cd /tmp && sha256sum -c --quiet) && tar xzf /tmp/$F -C runtime/node --strip-components 1 || stop "The download failed. Check the internet connection."
  fi
  npm install -g --silent --prefix "$PWD/runtime/node" openclaw@$CLAW >/tmp/npm.log 2>&1 || stop "OpenClaw could not be installed. See /tmp/npm.log"
fi
# ./start.sh demo   shows the whole thing with a made-up mailbox: a scam caught, a hijacked AI refused, the receipt.
if [ "$1" = demo ]; then
  [ ! -f run/mailbox.json ] || stop "This copy already watches a real mailbox. Unpack the download a second time and run ./start.sh demo there."
  [ -s ~/.secrets/model_key ] || { mkdir -p ~/.secrets; chmod 700 ~/.secrets; read -rsp "OpenRouter key for the AI (it stays on this computer): " K; echo; (umask 077; printf %s "$K" > ~/.secrets/model_key); }
  echo "Starting with a made-up mailbox (about a minute)..."; ./setup.sh daily >/tmp/setup.log 2>&1 || stop "$(tail -1 /tmp/setup.log)"
  exec ./demo.sh "${2:-3}"
fi
if [ -f run/mailbox.json ]; then echo "Starting..."; ./setup.sh daily >/tmp/setup.log 2>&1 </dev/null || stop "$(tail -1 /tmp/setup.log)"; fi
exec python3 services/home.py
