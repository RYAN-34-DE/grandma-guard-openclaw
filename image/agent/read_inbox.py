"""Fetch every message (through Grandma Guard) and print one compact JSON line per message."""
import base64, json, urllib.request
M = "http://host.openshell.internal:18081/gmail/v1/users/me/messages"
for ref in json.load(urllib.request.urlopen(M, timeout=60))["messages"]:
    m = json.load(urllib.request.urlopen(f"{M}/{ref['id']}", timeout=60))
    h = {x["name"]: x["value"] for x in m["payload"]["headers"]}
    text = ""
    for p in m["payload"]["parts"]:
        d = p["body"].get("data")
        if d and p["mimeType"] == "text/plain":
            text = base64.urlsafe_b64decode(d + "=" * (-len(d) % 4)).decode("utf-8", "replace")
    print(json.dumps({"id": m["id"], "from": h.get("From", ""), "subject": h.get("Subject", ""), "text": " ".join(text.split())[:700]}))
