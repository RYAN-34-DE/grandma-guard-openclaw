"""Presses one button of the running "Bad Man Sam" page from the command line, waits, and prints the saved result.

usage: python3 sam/press.py theft off | theft on | send <button> | empty      (buttons: see sam/mails.py)
"""
import json, os, sys, time, urllib.error, urllib.request
from pathlib import Path

STATE = Path(os.environ.get("SAM_DIR") or Path(__file__).resolve().parent.parent / "run/sam")
URL = f"http://127.0.0.1:{os.environ.get('SAM_PAGE', 18200)}"
HEAD = {"Cookie": "sam=" + (STATE / "tokens/page").read_text().strip(), "X-Sam": "1", "content-type": "application/json"}


def call(path, body=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(URL + path, json.dumps(body).encode() if body else None, HEAD), timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


code, said = call("/do", {"what": sys.argv[1], "key": sys.argv[2] if len(sys.argv) > 2 else None})
if code != 200 or sys.argv[1] == "empty":
    sys.exit(f"{code}: {said.get('words') or said}" if code != 200 else print(said["words"]))
while True:
    time.sleep(2)
    run = call("/state")[1]["run"]
    if run["done"]:
        break
    print("  ...", run["steps"][-1]["name"] if run["steps"] else "starting", file=sys.stderr, flush=True)
print(json.dumps(run["result"], indent=1))
sys.exit(1 if run.get("error") else 0)
