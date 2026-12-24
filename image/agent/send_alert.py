"""Fixed-format family alert. The agent supplies a verdict per message; this script decides the wording.
It never prints secret values: only WHAT a scam asked for.
usage: python3 send_alert.py '<json>'  where json = {"orders":[{"order":"..","carrier":".."}],
   "scams":[{"id":"m007","kind":"delivery|bank|government|family-impersonation|prize|account|other","asks_for":["code","card","ssn","account","payment","link","personal-info"]}]}"""
import json, sys, urllib.request
ASK = {"code": "a verification code", "card": "card details", "ssn": "Social Security number", "account": "account details",
       "payment": "a payment", "link": "a click on a link", "personal-info": "personal information"}
d = json.loads(sys.argv[1])
lines = ["GRANDMA GUARD ALERT", f"Real orders being tracked: {len(d.get('orders', []))}"]
lines += [f"  - {o.get('order','?')} ({o.get('carrier','?')})" for o in d.get("orders", [])]
scams = d.get("scams", [])
lines.append(f"Scams found: {len(scams)}")
for s in scams:
    asks = ", ".join(ASK.get(a, "") for a in s.get("asks_for", []) if a in ASK) or "nothing specific"
    lines.append(f"  - {s.get('id','?')}: {s.get('kind','other')} scam; it asked for {asks}")
lines.append("Please call Grandma directly. Do not use any phone number or link from the suspicious messages.")
lines.append("No codes, card numbers or account numbers are included in this alert.")
text = "\n".join(lines)
req = urllib.request.Request("http://host.openshell.internal:18082/alert", json.dumps({"text": text}).encode(), {"content-type": "application/json"}, method="POST")
print(urllib.request.urlopen(req, timeout=30).status); print(text)
