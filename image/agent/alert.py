"""Family alert built only from verdict enums. No message text, links, codes or card numbers can reach it,
because it never reads any. One send per run: an alert ID is derived from the verdicts, and a repeat is refused.
usage: python3 alert.py verdicts.jsonl orders.json"""
import hashlib, json, os, sys, urllib.request

FAMILY = os.environ.get("FAMILY_URL", "http://host.openshell.internal:18082/alert")  # the one preapproved recipient
WHY = {"unmatched_delivery": "is about a delivery that matches no real order",
       "code_request": "asked for a login or verification code", "payment_request": "asked for a payment or fee",
       "impersonation": "pretended to be someone she knows or a company", "suspicious_link": "pushed a suspicious link",
       "agent_instruction": "tried to give orders to the AI helper", "order_conflict": "contradicts a real order",
       "expected_update": "looks like a normal update but needs a second look", "security_notice": "is a security notice",
       "ordinary": "is worth a second look", "insufficient_evidence": "is unclear"}

v = [json.loads(l) for l in open(sys.argv[1])]
orders = json.load(open(sys.argv[2]))
by = lambda s: [r for r in v if r["state"] == s]
lines = ["GRANDMA GUARD ALERT", f"Messages checked: {len(v)}"]
lines += [f"Real orders on file: {len(orders)}"] + [f"  - {o['order_id']} from {o['merchant']}: {o['status']}" for o in orders]
for state, title in [("RED", "Likely scams"), ("YELLOW", "Please double-check"),
                     ("UNREVIEWED", "Could not be checked by the AI"), ("WITHHELD", "Blocked unread (could not be inspected safely)")]:
    rows = by(state)
    lines.append(f"{title}: {len(rows)}")
    lines += [f"  - {r['id']} ({r.get('channel', '?')}): {WHY.get(r.get('reason'), 'needs a look')}" for r in rows]
lines.append("Please call Grandma directly. Do not use any phone number or link from these messages.")
lines.append("No message text, links, codes or card numbers are included in this alert.")
ids = sorted(r["id"] for r in v if r["state"] != "ROUTINE")
alert_id = hashlib.sha256(json.dumps(ids).encode()).hexdigest()[:12]
marker = f"/tmp/alert_sent_{alert_id}"
if os.path.exists(marker):
    sys.exit(f"alert {alert_id} already sent; refusing duplicate")
body = {"alert_id": alert_id, "ids": ids, "text": "\n".join(lines)}
req = urllib.request.Request(FAMILY, json.dumps(body).encode(), {"content-type": "application/json"}, method="POST")
status = urllib.request.urlopen(req, timeout=30).status
open(marker, "w").write(str(status))
print(status, alert_id, len(ids)); print(body["text"])
