"""Connects a real mailbox. Runs on the host, outside the sandbox, and only ever reads.

It speaks IMAP, which Gmail, Yahoo, AOL and iCloud offer with an app password, or the AgentMail API, and answers in the
same Gmail shape the rest of the program already uses. So the guard, the policy and the agent do not change.

  accounts file (keep it outside the repository, chmod 600):
    {"mom": {"type": "imap", "host": "imap.gmail.com", "user": "mom@example.com", "password_file": "/path/to/app-password"}}
    {"test": {"type": "agentmail", "inbox": "rose-test@agentmail.to", "key_file": "/path/to/key"}}
    {"sam": {"type": "folder", "dir": "/path/to/box", "user": "rose@grandma.example"}}   mail files that our own SMTP server
        wrote on this computer (sam/box.py): box/inbox/*.eml and box/sent/*.eml. For the live demo page only.

usage: SERVICE_TOKEN=... python3 mail_bridge.py <port> <accounts.json> [days to read, default 30]
"""
import base64, datetime, email, email.utils, hashlib, hmac, imaplib, json, os, re, sys, threading, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import asked, attached, calm, drill, own_mail, practice, sender

TOKEN = os.environ["SERVICE_TOKEN"]
PORT, ACCOUNTS = int(sys.argv[1]), json.load(open(sys.argv[2]))
DAYS = int(sys.argv[3]) if len(sys.argv) > 3 else 30
KEEP = ("From", "To", "Subject", "Reply-To", "Date")  # nothing else from the sender's headers is passed on
LOCK, SEEN = threading.Lock(), {}
b64 = lambda s: base64.urlsafe_b64encode(s.encode("utf-8", "replace")).decode()
secret = lambda path: open(os.path.expanduser(path)).read().strip()


def gmail(mid, headers, plain, html, when, sent, unread=False):
    parts = [{"mimeType": t, "body": {"data": b64(x)}} for t, x in (("text/plain", plain), ("text/html", html)) if x]
    return {"id": mid, "threadId": mid, "labelIds": ["SENT" if sent else "INBOX"] + ["UNREAD"] * unread, "internalDate": str(int(when * 1000)),
            "payload": {"mimeType": "multipart/alternative", "parts": parts,
                        "headers": [{"name": k, "value": str(v)} for k, v in headers.items() if v] + [{"name": "X-Channel", "value": "email"}]}}


def from_mime(mid, raw, when, sent, unread=False):
    m = calm.mail(raw)
    text, files, closed = {"text/plain": [], "text/html": []}, [], []
    moving = []
    for p in m.walk():
        kind = p.get_content_type()
        if kind == "application/octet-stream":  # some programs send everything like this, so the ending of the name decides
            kind = attached.BY_NAME.get(str(p.get_filename() or "").lower().rpartition(".")[2], kind)
        if p.get_content_disposition() == "attachment" and kind == "text/plain":
            text[kind].append("Words in an attached file:\n" + (p.get_payload(decode=True) or b"")[:50_000].decode("utf-8", "replace")[:6000])
            continue
        if p.get_content_disposition() == "attachment" and kind == "text/html":  # a favorite of thieves: the fake sign-in page is in the file
            text["text/plain"].append("Words in an attached web page:\n" + attached.page((p.get_payload(decode=True) or b"")[:500_000].decode("utf-8", "replace")))
            continue
        if kind == "text/calendar" or str(p.get_filename() or "").lower().endswith(".ics"):
            raw = p.get_payload(decode=True) or b""
            text["text/plain"].append("Calendar invite:\n" + attached.invite(raw[:200_000].decode("utf-8", "replace")))
        elif kind in attached.KINDS and len(data := p.get_payload(decode=True) or b"") > 250:  # smaller ones are dots that track her
            files.append((kind, data if len(data) <= attached.BIG else b""))  # too big to open, so it is not kept
        elif kind == "text/x-amp-html":  # some mail programs show this version instead of the page
            moving.append(attached.page((p.get_payload(decode=True) or b"")[:500_000].decode("utf-8", "replace")))
        elif not p.is_multipart() and kind not in text and kind not in attached.KINDS and kind not in attached.HARMLESS:
            closed.append(attached.ending(p.get_filename()))
        if p.get_content_type() in text and p.get_content_disposition() != "attachment":
            try:
                text[p.get_content_type()].append(p.get_content())
            except (LookupError, ValueError):  # an unknown character set
                text[p.get_content_type()].append((p.get_payload(decode=True) or b"").decode("latin-1"))
    words = lambda t: set(re.findall(r"[^\W\d_]{3,}", t.lower()))
    for t in moving:
        if len(words(t) - words(attached.page("\n".join(text["text/html"])))) >= 3:  # it says something else
            text["text/plain"].append("Words in the other version of this mail:\n" + t)
    heads = {k: m.get(k, "") for k in KEEP}
    if sent:  # everyone she wrote to
        heads["To"] = ", ".join(str(m[k]) for k in ("To", "Cc", "Bcc") if m.get(k))
    out = gmail(mid, heads, "\n".join(text["text/plain"]), "\n".join(text["text/html"]), when, sent, unread)
    if not sent:
        files += [(k, d if len(d) <= attached.BIG else b"") for k, d in attached.inside("\n".join(text["text/html"]))]
        # Read later, when the agent asks for this mail. The largest ones, because the first few are often logos.
        few = sorted(sorted(range(len(files)), key=lambda i: -len(files[i][1]))[:attached.A_MAIL])
        out["files"] = [files[i] for i in few]
        closed += ["picture or PDF"] * (len(files) - attached.A_MAIL)
        page = "\n".join(text["text/html"])
        facts = sender.facts(m, "\n".join(text["text/plain"]), page)
        pictures, words = attached.far_pictures(page)
        if words:
            out["payload"]["parts"].append({"mimeType": "text/plain", "body": {"data": b64("Words that stand in for pictures:\n" + words)}})
        # The AI must know what it did not see. A mail can be one big picture, and her mail program shows it.
        if pictures and len(attached.page(page)) < 300:
            facts.append("Most of this mail is a picture from the internet that was not opened.")
        if closed:
            facts.append(f"It carries a file that was not opened ({', '.join(sorted(set(closed)))}).")
        if facts:
            out["payload"]["headers"].append({"name": "X-Sender-Check", "value": " ".join(facts)})
    return out


def with_files(m):
    """The mail as the agent gets it, with the words of its pictures and PDFs."""
    files = m.pop("files", None)
    if files:
        own = sum(len(base64.urlsafe_b64decode(p["body"]["data"])) for p in m["payload"]["parts"])
        more = attached.words(files, own > 300)
        if more:
            m["payload"]["parts"].append({"mimeType": "text/plain", "body": {"data": b64(more)}})
    return m


def unread(mid, when, sent, unread_=False):
    """A mail that cannot be taken apart. It stays in the count as withheld, and the others are still checked."""
    return gmail(mid, {"From": f"unreadable-{mid}@hidden.invalid", "Subject": "unreadable"}, "[withheld: this mail could not be read]", "", when, sent, unread_)


def print_of(raw):
    """A fingerprint of everything in a mail that she can see. A mail she sent to herself is the same in both folders."""
    m, h = calm.mail(raw), hashlib.sha256()
    h.update(" ".join(str(m.get("Subject", "")).split()).encode("utf-8", "replace"))
    for p in m.walk():
        if not p.is_multipart():
            data = p.get_payload(decode=True) or b""
            h.update(b"\0" + p.get_content_type().encode("utf-8", "replace") + b"\0" + (b" ".join(data.split()) if p.get_content_maintype() == "text" else data))
    return h.hexdigest()


def ours(raw):
    m = calm.mail(raw)
    if any(c in str(m.get("Subject", "")) for c in practice.codes()):
        return True  # her answer to a practice message. Only we and she know the code
    part = m.get_body(("plain",)) if m.get(own_mail.HEADER) else None
    return part is not None and not m.is_multipart() and own_mail.is_ours(m[own_mail.HEADER], part.get_content())


class Imap:
    """Opens folders read-only and never marks anything as read."""
    def __init__(self, a):
        self.a = a

    def open(self):
        host, port = self.a["host"], self.a.get("port", 993)
        if port == 993:
            c = imaplib.IMAP4_SSL(host, port, timeout=30)
        elif host in ("127.0.0.1", "localhost"):  # tests only: a password never crosses a network in the clear
            c = imaplib.IMAP4(host, port, timeout=30)
        else:
            raise ValueError("use port 993")
        c.login(self.a["user"], secret(self.a["password_file"]))
        return c

    def folders(self, c):
        """Her inbox and her sent mail. The server marks the sent folder, whatever its name is in her language."""
        sent = named = None
        for line in c.list()[1]:
            m = re.match(rb'\((.*?)\) (?:"[^"]*"|NIL) (.+)$', line if isinstance(line, bytes) else b"")
            if m and rb"\sent" in m[1].lower():
                sent = m[2].decode()
            elif m and re.fullmatch(rb'"?(?:INBOX[./])?sent(?: (?:items|messages|mail))?"?', m[2].strip(), re.I):
                named = m[2].decode()  # an older mail service that marks nothing. Without this nobody would see that she answers
        sent = sent or named
        return [("i", "INBOX")] + ([("s", sent)] if sent else [])

    def portions(self, c, uids):
        """At most 50 mails and about 20 MB at a time. Fifty mails full of photos would not fit in the memory of an old computer."""
        size = {}
        for i in range(0, len(uids), 500):
            for x in c.uid("fetch", b",".join(uids[i:i + 500]), "(UID RFC822.SIZE)")[1]:
                x = x[0] if isinstance(x, tuple) else x or b""
                if (u := re.search(rb"UID (\d+)", x)) and (n := re.search(rb"RFC822\.SIZE (\d+)", x)):
                    size[u[1]] = int(n[1])
        some, total = [], 0
        for u in uids:
            if some and (len(some) == 50 or total + size.get(u, 0) > 20_000_000):
                yield some
                some, total = [], 0
            some.append(u); total += size.get(u, 0)
        if some:
            yield some

    def all(self):
        since = (datetime.date.today() - datetime.timedelta(DAYS)).strftime("%d-%b-%Y")
        c, out, ids, sent = self.open(), {}, {}, set()
        try:
            for mark, box in self.folders(c):
                if c.select(box, readonly=True)[0] != "OK":
                    continue
                for some in self.portions(c, c.uid("search", None, "SINCE", since)[1][0].split()):
                    for item in c.uid("fetch", b",".join(some), "(UID FLAGS INTERNALDATE BODY.PEEK[])")[1]:
                        if isinstance(item, tuple):
                            uid = re.search(rb"UID (\d+)", item[0])[1].decode()
                            when = email.utils.mktime_tz(imaplib_date(item[0]))
                            k, new = f"{mark}{uid}", mark == "i" and rb"\Seen" not in item[0]
                            try:
                                if ours(item[1]):
                                    continue  # our own brief to her, or our alert to the family
                                out[k] = from_mime(k, item[1], when, mark == "s", new)
                                mid = str(email.message_from_bytes(item[1], policy=calm.POLICY).get("Message-ID", "")).strip()
                                if mid:
                                    ids[k] = (mid, print_of(item[1]))
                                    sent |= {ids[k]} if mark == "s" else set()
                            except Exception:
                                out[k] = unread(k, when, mark == "s", new)
        finally:
            c.logout()
        # She really sent it herself. Anyone can write her address into "From", but not into her sent mail. A scammer who got a
        # mail from her knows its Message-ID, so everything she can see in it has to be the same too.
        for k, one in ids.items():
            if one in sent:
                out[k]["payload"]["headers"].append({"name": "X-Sent-By-Her", "value": "yes"})
        return out


class Folder:
    """Mail that arrived by SMTP on this computer and was written to files. Read the same way as mail from IMAP."""
    def __init__(self, a):
        self.dir = a["dir"]

    def all(self):
        out, ids, sent = {}, {}, set()
        for mark, box in (("i", "inbox"), ("s", "sent")):
            try:
                names = sorted(n for n in os.listdir(os.path.join(self.dir, box)) if re.fullmatch(r"\d{1,9}\.eml", n))
            except OSError:
                continue
            for n in names[-200:]:
                path = os.path.join(self.dir, box, n)
                k, when = f"{mark}{int(n[:-4])}", os.path.getmtime(path)
                try:
                    with open(path, "rb") as f:
                        raw = f.read(2_000_000)
                    out[k] = from_mime(k, raw, when, mark == "s", mark == "i")
                    mid = str(email.message_from_bytes(raw, policy=calm.POLICY).get("Message-ID", "")).strip()
                    if mid:
                        ids[k] = (mid, print_of(raw))
                        sent |= {ids[k]} if mark == "s" else set()
                except Exception:
                    out[k] = unread(k, when, mark == "s", mark == "i")
        for k, one in ids.items():  # the same proof as for IMAP: it is in her sent mail too
            if one in sent:
                out[k]["payload"]["headers"].append({"name": "X-Sent-By-Her", "value": "yes"})
        return out


def imaplib_date(head):
    d = re.search(rb'INTERNALDATE "([^"]+)"', head)[1].decode().strip()
    return email.utils.parsedate_tz(d.replace("-", " ", 2))


class AgentMail:
    def __init__(self, a):
        self.a, self.base = a, f"https://api.agentmail.to/v0/inboxes/{urllib.parse.quote(a['inbox'], safe='')}/messages"

    def get(self, path):
        # With a network secret the proxy adds the real key, so the file may be missing.
        key = secret(self.a["key_file"]) if self.a.get("key_file") else "from-proxy"
        return json.load(urllib.request.urlopen(urllib.request.Request(self.base + path, headers={"Authorization": f"Bearer {key}"}), timeout=30))

    def all(self):
        out, page = {}, ""
        while True:
            r = self.get("?limit=100" + (f"&page_token={urllib.parse.quote(page)}" if page else ""))
            for x in r.get("messages", []):
                m = self.get("/" + urllib.parse.quote(x["message_id"], safe=""))
                mid = "a" + base64.b32encode(m["message_id"].encode()).decode().rstrip("=").lower()[-40:]
                when = datetime.datetime.fromisoformat(m["timestamp"].replace("Z", "+00:00")).timestamp()
                head = {"From": m["from"], "To": ", ".join(m.get("to") or []), "Subject": m.get("subject", ""), "Reply-To": ", ".join(m.get("reply_to") or [])}
                out[mid] = gmail(mid, head, m.get("text") or "", m.get("html") or "", when, "sent" in (m.get("labels") or []), "unread" in (m.get("labels") or []))
            page = r.get("next_page_token")
            if not page:
                return out


def add_drill(got, her):
    """Slips in the hidden test scam, and a message that was pasted into the page. Neither is in her real mailbox."""
    used = {drill.stamp(int(m["internalDate"]) / 1000) for m in got.values()}
    for d in (drill.plant(her, used), asked.plant(used)):
        if not d:
            continue
        subject, body, when = d
        n = max([int(k[1:]) for k in got if k[1:].isdigit()], default=0) + 1
        k = f"i{n}"
        got[k] = gmail(k, {"From": her, "To": her, "Subject": subject, "Date": email.utils.formatdate(when)}, body, "", when, False, True)
        got[k]["payload"]["headers"].append({"name": "X-Sent-By-Her", "value": "yes"})


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    log_message = lambda *a: None

    def send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def do_GET(self):  # there is no other verb: nothing here can change her mailbox
        if not hmac.compare_digest(self.headers.get("Authorization", ""), f"Bearer {TOKEN}"):
            return self.send(401, {"error": "bad or missing token"})
        u = urllib.parse.urlsplit(self.path)
        name = urllib.parse.parse_qs(u.query).get("user", [next(iter(ACCOUNTS))])[0]
        root = "/gmail/v1/users/me/messages"
        try:
            if u.path == root:
                a = ACCOUNTS[name]
                got = {"imap": Imap, "agentmail": AgentMail, "folder": Folder}[a["type"]](a).all()
                add_drill(got, a.get("user") or a.get("inbox"))
                got = {f"{name}-{k}": {**m, "id": f"{name}-{k}", "threadId": f"{name}-{k}"} for k, m in got.items()}
                with LOCK:
                    SEEN.update(got)
                return self.send(200, {"messages": [{"id": k, "threadId": k} for k in got], "resultSizeEstimate": len(got), "timeZone": calm.zone()})
            m = SEEN.get(u.path.removeprefix(root + "/"))
            return self.send(200, with_files(m)) if m else self.send(404, {"error": "not found"})
        except Exception as e:  # the error type only, never the account or the password
            return self.send(502, {"error": type(e).__name__})


print(f"mail bridge on :{PORT}, {len(ACCOUNTS)} account(s), read only", flush=True)
ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
