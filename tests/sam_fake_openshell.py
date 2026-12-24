"""Stands in for the openshell command in tests/sam.py, on a computer without OpenShell. It has NO sandbox and NO guard:
it only runs the command on this computer, so the test can check the page's own plumbing. Not used anywhere else."""
import json, os, subprocess, sys, urllib.request
from pathlib import Path

args = sys.argv[3:]  # after --gateway-endpoint <url>
state = Path(os.environ["SAM_DIR"])
if args[:2] == ["sandbox", "exec"]:
    cmd = [a.replace("host.openshell.internal", "127.0.0.1") for a in args[args.index("--") + 1:]]
    env = {**os.environ, "MAIL_TOKEN": (state / "tokens/mail").read_text()}
    if any("watch.py" in a for a in cmd):
        family = next(a.split("=", 1)[1] for a in cmd if a.startswith("FAMILY_URL="))
        alert = {"level": "heads_up", "scheme": "bank_or_government", "reason": "wants_call", "partial": False}
        q = urllib.request.Request(family, json.dumps(alert).encode(), {"content-type": "application/json", "Authorization": "Bearer " + (state / "tokens/family").read_text()}, method="POST")
        urllib.request.urlopen(q, timeout=10)
        print(json.dumps({"mailbox": "", "messages": 1, "withheld": 0, "alert": alert, "brief": {"text": "Good morning. Today is Wednesday, Dec 23.\nNothing is coming up."}}))
    else:
        if os.environ.get("FAKE_SLOW"):
            import time; time.sleep(float(os.environ["FAKE_SLOW"]))
        sys.exit(subprocess.run(cmd, env=env).returncode)
elif args[:1] == ["logs"]:
    print("[1798000000.000] HTTP:GET [INFO] ALLOWED GET http://host.openshell.internal:" + os.environ.get("SAM_MAIL", "18181") + "/gmail/v1/users/me/messages http_event_kind:decision")
    print("[1798000001.000] FINDING: hidden count:3")
    print("[1798000002.000] HTTP:POST [WARN] DENIED POST http://host.openshell.internal:" + os.environ.get("SAM_FORM", "18183") + "/verify engine:policy")
