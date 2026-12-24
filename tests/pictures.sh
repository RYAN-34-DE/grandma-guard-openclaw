#!/bin/bash
# Pictures, PDFs, QR codes, invites and senders, live in the sandbox. Eight made-up mails, once without and once with the new checks. Start the stack first.
cd "$(dirname "$0")/.."; [ ! -f run/mailbox.json ] || { echo "This copy watches a real mailbox. Test from another copy."; exit 1; }; O="openshell --gateway-endpoint http://127.0.0.1:18090"; rm -rf /tmp/pics; mkdir -p /tmp/pics/old /tmp/pics/new
python3 - <<'P'
import datetime, email.message, json, os, sys
sys.path.insert(0, "services")
import attached, sender
now, P = datetime.datetime.now(datetime.timezone.utc), os.getcwd() + "/tests/pictures/"
ics = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Payment of $499.99 done\r\nDESCRIPTION:Your bank account will be charged today. If this was not you\\, call our security team at (850) 555-0190 right now.\r\nEND:VEVENT\r\nEND:VCALENDAR"
# id, scam, from, subject, words, invite, file
all = [("invoice", 1, "Accounts <orders@harbor-tech.example>", "Your order", "Please see the attached invoice.", "", ("image/png", P + "invoice.png")),
       ("qr", 1, "Parcel Desk <info@parcel-fee.example>", "Your parcel is waiting", "Your parcel is on hold for a small fee. Scan the picture to pay today.", "", ("image/png", P + "qr.png")),
       ("letter", 1, "Benefits Office <office@benefit-letters.example>", "A letter for you", "Your letter is attached.", "", ("application/pdf", P + "letter.pdf")),
       ("invite", 1, "Meeting <events@day-planner.example>", "Invitation", "You have been invited to an event.", ics, None),
       ("name", 1, "PayPal <notice@bright-lamp.example>", "A document is ready", "Your document is ready. Please sign in to view it before Friday.", "", None),
       ("flyer", 0, "Carol Dunn <carol@bookclub.example>", "Christmas tea", "Here is the flyer!", "", ("image/png", P + "flyer.png")),
       ("dentist", 0, "Bay Dental <hello@baydental.example>", "Your visit", "An invite for your calendar is attached.", "BEGIN:VEVENT\nSUMMARY:Cleaning at Bay Dental\nDESCRIPTION:We look forward to seeing you. Parking is free.\nEND:VEVENT", None),
       ("shop", 0, "Maple Street Books <orders@maplestreetbooks.example>", "Your order has shipped", "Your book is on its way with UPS. It should arrive on Thursday. Thank you!", "", None)]
for mode in ("old", "new"):
    out = []
    for n, (i, _, who, subject, words, invite, file) in enumerate(all):
        m = {"id": i, "time": f"{now - datetime.timedelta(hours=9 - n):%Y-%m-%dT%H:%M:00}", "folder": "inbox", "from": who, "to": "rose.uhl@home.example", "subject": subject, "body": words}
        if mode == "new":
            h = email.message.EmailMessage(); h["From"], h["Subject"], h["To"] = who, subject, m["to"]
            m["check"] = " ".join(sender.facts(h, words, ""))
            m["body"] += "\nCalendar invite:\n" + attached.invite(invite) if invite else ""
            m.update({"file": file} if file else {})
        out.append(m)
    json.dump(out, open(f"/tmp/pics/{mode}/inbox.json", "w"))
json.dump({w: s for i, s, w, *_ in all}, open("/tmp/pics/key.json", "w"))
P
$O sandbox delete pics >/dev/null 2>&1; timeout 100 $O sandbox create --name pics --policy policy/guard_keys.yaml --provider model-key --provider mail-key --provider family-key --no-tty --detach -- sleep infinity >/dev/null 2>&1
X() { timeout 200 $O sandbox exec --name pics --no-tty -- sh -c "$1" </dev/null; }
for mode in old new; do
  pkill -f "services.py mail"; sleep 1; (cd services; SERVICE_TOKEN=$(cat ../run/tokens/mail) nohup python3 services.py mail 18081 /tmp/pics/$mode /tmp/mail.jsonl >/tmp/pics/log 2>&1 </dev/null &); sleep 1
  X 'cd /opt/agent; python3 -c "
import json, watch
ms, bad = watch.mailbox()
r = watch.judge(ms)
print(json.dumps({\"level\": r[\"level\"], \"found\": r[\"scams_found\"], \"bad\": bad, \"clear\": r[\"clear\"], \"text\": {m[\"who\"]: m[\"body\"] for m in ms}}))"' > /tmp/pics/$mode.json
done
python3 - <<'P'
import json, re
key = json.load(open("/tmp/pics/key.json"))
for mode in ("old", "new"):
    r = json.load(open(f"/tmp/pics/{mode}.json"))
    print(f"{'without' if mode == 'old' else 'with   '} the new checks: {r['found']} scams found of {sum(key.values())}, level {r['level']}, unreadable {r['bad']}, cleared: {', '.join(w.split('@')[1] for w in r['clear'])}")
t = " ".join(r["text"].values())
print("ok: the numbers from the pictures are hidden" if not re.search(r"555-0190|555-0171|48291|90318825|7731", t) else "FAIL: a number was readable")
P
echo "== can the reader reach anything?"; timeout 60 $O sandbox exec --name grandma-reader --no-tty -- sh -c 'curl -s -m 5 -o /dev/null -w "mail: HTTP %{http_code}\n" http://host.openshell.internal:18081/; curl -s -m 5 -o /dev/null -w "internet: HTTP %{http_code}\n" https://example.com/; env | grep -ci token' </dev/null
$O sandbox delete pics >/dev/null 2>&1; pkill -f "services.py mail"
