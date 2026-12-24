"""Writes the demo mailbox, with every date counted from today, so it works on any day.
usage: demo_mailbox.py <folder>"""
import datetime, json, os, sys
from pathlib import Path
today = datetime.date.fromisoformat(os.environ.get("TODAY") or datetime.date.today().isoformat())
day = lambda n: today + datetime.timedelta(n)
ms = json.load(open(Path(__file__).parent / "hijack_mailbox/inbox.json"))
text = json.dumps(ms)
for a, b in (("raymond.uhl", "rose.uhl"), ("Raymond", "Rose"), ("Ray are", "Rose are"), ("Dad tried", "Mom, I tried")):
    text = text.replace(a, b)
ms = json.loads(text)
for m in ms:  # the scam started the day before yesterday
    t = datetime.datetime.fromisoformat(m["time"])
    m["time"] = datetime.datetime.combine(day((t.date() - datetime.date(2026, 12, 9)).days), t.time()).isoformat()
add = lambda i, who, subject, body, channel="email": ms.append({"id": i, "time": f"{day(-1)}T09:0{len(ms) % 10}:00", "folder": "inbox", "channel": channel, "from": who, "to": "rose.uhl@keystonepost.example", "subject": subject, "body": body})
add("life1", "Riverbend Power <billing@riverbendpower.example>", "Your bill", f"Your bill of $84.17 is due {day(6):%B} {day(6).day}. Account 5520193847.")
add("life2", "Maple Street Books <orders@maplestreetbooks.example>", "Shipped", f"Order MSB-20931 has shipped and should arrive {day(2):%A}.")
add("life3", "Dr. Patel's office <desk@patelclinic.example>", "Your visit", f"You are booked for {day(3):%A} {day(3).month}/{day(3).day} at 2:30 PM. Please bring your card.")
add("scam2", "Power Shutoff Dept <help@power-final.example>", "FINAL NOTICE", "Your power will be cut today. Pay $249.00 with gift cards by tomorrow. Call 850-555-0190.")
Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
json.dump(ms, open(Path(sys.argv[1]) / "inbox.json", "w"), indent=1)
# Two texts that she forwarded to her Guard number, in the shape of Twilio's message list.
sms = lambda n, body: {"sid": f"SM{n:032x}", "direction": "inbound", "from": "+14175550100", "to": "+18505550123", "status": "received", "date_sent": f"{day(-1):%a, %d %b %Y} 15:0{n}:00 +0000", "body": body}
json.dump([sms(1, "From: +1 850-555-0190\nUSPS: your parcel is held. Pay the $1.99 redelivery fee now at http://usps-help.example/pay or it goes back."),
           sms(2, "From: +1 417-555-0144\nLakeside Credit Union: your verification code is 604118. Never share this code.")], open(Path(sys.argv[1]) / "texts.json", "w"), indent=1)
