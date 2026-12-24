"""Writes test messages as real MIME mail into Maildir folders: encoded headers, quoted-printable, base64, HTML only, attachments."""
import datetime, email.message, email.policy, json, os, sys
D, W, names = sys.argv[1], sys.argv[2], sys.argv[3:]
accounts = {}
for n in names:
    ms = [m for m in json.load(open(f"{D}/inbox.json")) if m.get("user", n) == n]
    for box in ("", ".Gesendet"):
        for d in ("cur", "new", "tmp"): os.makedirs(f"{W}/mail/{n}/{box}/{d}", exist_ok=True)
    for i, m in enumerate(ms):
        e = email.message.EmailMessage(policy=email.policy.SMTP)
        # Text messages have no place in a mailbox. They arrive there through a carrier's mail address.
        addr = lambda a: a if "@" in a else f"{''.join(c for c in a if c.isdigit())}@txt.example"
        e["From"], e["To"], e["Subject"] = addr(m["from"]), addr(m["to"]), m["subject"]
        html = f"<html><body><p>{m['body']}</p></body></html>"
        kind = i % 4
        if kind == 0: e.set_content(m["body"], cte="quoted-printable")
        elif kind == 1: e.set_content(m["body"], cte="base64"); e.add_alternative(html, subtype="html")
        elif kind == 2: e.set_content(html, subtype="html")
        else: e.set_content(m["body"]); e.add_attachment(b"%PDF-1.4 test", maintype="application", subtype="pdf", filename="note.pdf")
        t = datetime.datetime.fromisoformat(m["time"]).replace(tzinfo=datetime.timezone.utc).timestamp()
        p = f"{W}/mail/{n}/{'.Gesendet' if m.get('folder') == 'sent' else ''}/cur/{int(t)}.{i}.test:2,"
        open(p, "wb").write(e.as_bytes()); os.utime(p, (t, t))
    open(f"{W}/pw", "w").write("test-password")
    open(f"{W}/users", "a").write(f"{n}:{{PLAIN}}test-password::::::\n")
    accounts[n] = {"type": "imap", "host": "127.0.0.1", "port": 10143, "user": n, "password_file": f"{W}/pw"}
json.dump(accounts, open(f"{W}/accounts.json", "w"))
