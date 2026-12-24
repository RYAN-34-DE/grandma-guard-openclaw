"""Stops bad mail, only after a person pressed a button. The AI has no way to call this: it runs on the host.

  block        moves all mail from one address to her spam folder, now and every minute from then on. Nothing is deleted,
               and the scammer hears nothing. A link in a scam mail is never opened: that would tell them somebody reads it.
  scams        only if a person switched it on: a mail that the check called a scam goes to her spam folder by itself. The AI
               can name a mail number and nothing else. A proven company, her family and she herself are never moved, at
               most five a day are, and each can be put back with one button.
  unsubscribe  only for real newsletters: her mail service confirmed the sender, and the sender offers the one-click way
               (RFC 8058) in a signed part of the mail.
"""
import email, email.utils, hashlib, http.client, imaplib, ipaddress, json, re, socket, ssl, time, urllib.parse
from pathlib import Path

import calm
import sender

RUN = Path(__file__).resolve().parent.parent / "run"
BLOCKED, LEFT = RUN / "blocked.json", RUN / "unsubscribed.json"
AUTO, MOVED, KEPT, A_DAY = RUN / "auto_spam", RUN / "moved.json", RUN / "kept.json", 5
WANTED = "MESSAGE-ID FROM TO REPLY-TO SUBJECT LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST AUTHENTICATION-RESULTS DKIM-SIGNATURE"


def load(path):
    try:
        got = json.loads(path.read_text())
        return got if isinstance(got, dict) else {}
    except (OSError, ValueError):
        return {}


def save(path, x):
    path.write_text(json.dumps(x))


def connect(a):
    c = imaplib.IMAP4_SSL(a["host"], 993, timeout=20, ssl_context=ssl.create_default_context())
    c.login(a["user"], Path(a["password_file"]).read_text().strip())
    return c


def address(value):
    return email.utils.parseaddr(str(value))[1].lower()


def heads(c, uids):
    """The first lines of mails, never their text."""
    out = {}
    uids = sorted(uids)
    for i in range(0, len(uids), 100):
        for item in c.uid("fetch", ",".join(map(str, uids[i:i + 100])), f"(UID BODY.PEEK[HEADER.FIELDS ({WANTED})])")[1] or []:
            if isinstance(item, tuple) and (m := re.search(rb"UID (\d+)", item[0])):
                out[int(m[1])] = email.message_from_bytes(item[1], policy=calm.POLICY)
    return out


def recent(c, days=30):
    since = time.strftime("%d-%b-%Y", time.gmtime(time.time() - days * 86400))
    return heads(c, map(int, c.uid("search", None, "SINCE", since)[1][0].split()))


def way_out(m):
    """The address for leaving a real newsletter, or None. A scam mail can carry the same lines, so three things must fit."""
    signed = any("list-unsubscribe" in re.sub(r"\s", "", str(d)).lower().partition("h=")[2].partition(";")[0].split(":") for d in m.get_all("DKIM-Signature") or [])
    one_click = re.sub(r"\s", "", str(m.get("List-Unsubscribe-Post", ""))).lower() == "list-unsubscribe=one-click"
    link = re.search(r"<\s*(https://[^>\s]+)\s*>", str(m.get("List-Unsubscribe", "")))
    if link and one_click and signed and "pass" in sender.proof(m, "dkim") and "pass" in sender.proof(m, "dmarc") \
            and not sender.check(str(m.get("From", "")), str(m.get("Reply-To", ""))):
        return link[1]


def lists(mails, bad):
    """Newsletters she can leave: address -> (name, uid of the newest). A sender with one bad mail is not a newsletter."""
    wicked = {address(m["From"]) for u, m in mails.items() if u in bad}
    left, out = load(LEFT), {}
    for uid, m in sorted(mails.items()):
        a = address(m.get("From", ""))
        if a and a not in wicked and a not in left and way_out(m):
            out[a] = (email.utils.parseaddr(str(m["From"]))[0] or a, uid)
    return out


def unsubscribe(url):
    """True if the sender said yes."""
    try:
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" or u.port not in (None, 443):
            return False
        found = [x[4][0] for x in socket.getaddrinfo(u.hostname, 443, type=socket.SOCK_STREAM)]
        if not found or not all(ipaddress.ip_address(x).is_global for x in found):
            return False  # never something inside the home network
    except (OSError, ValueError):
        return False
    return post(url, found[0])


def post(url, ip=None):
    """One request with one fixed word in it, and no sign-in. With ip it goes to that address and no other: the name is not
    looked up a second time, when its owner could point it into the home network. The certificate is still checked against
    the name. No redirect is followed: RFC 8058 allows none."""
    u = urllib.parse.urlsplit(url)
    kind = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    try:
        c = kind(u.hostname, u.port, timeout=15)
        if ip:
            c._create_connection = lambda where, *a, **k: socket.create_connection((ip, where[1]), *a, **k)
        try:
            c.request("POST", (u.path or "/") + (f"?{u.query}" if u.query else ""), b"List-Unsubscribe=One-Click",
                      {"content-type": "application/x-www-form-urlencoded", "user-agent": "mail"})
            return c.getresponse().status < 300
        finally:
            c.close()
    except (OSError, ValueError, http.client.HTTPException):
        return False


def leave(c, uid, who):
    m = heads(c, [uid]).get(uid)
    link = m is not None and address(m["From"]) == who and way_out(m)
    if link and unsubscribe(link):
        save(LEFT, {**load(LEFT), who: time.time()})
        return True
    return False


def really_hers(c, uids):
    """Which of these mails from her own address she really sent: the same mail is in her sent folder. Anyone can fake the address,
    and without this a scammer could use up the day's answers. The mail bridge compares the text as well, before anything is answered."""
    sent = marked_folder(c, rb"\sent")
    ids = {u: str(m.get("Message-ID", "")).strip() for u, m in heads(c, uids).items()} if uids else {}
    if not ids or not sent or c.select(sent, readonly=True)[0] != "OK":
        return []
    return [u for u, i in sorted(ids.items()) if re.fullmatch(r'<[!#-;=?-\[\]-~]{3,250}>', i) and c.uid("search", None, "HEADER", "Message-ID", f'"{i}"')[1][0].split()]


def marked_folder(c, mark):
    """The mail service marks its folders, whatever their names are."""
    for line in c.list()[1]:
        m = re.match(rb'\((.*?)\) (?:"[^"]*"|NIL) (.+)$', line if isinstance(line, bytes) else b"")
        if m and mark in m[1].lower():
            return m[2].decode()


def spam_folder(c):
    return marked_folder(c, rb"\junk")


def sweep(c):
    """Moves mail from blocked addresses out of her inbox. Returns how many, or None if this mail service cannot do it."""
    names, folder = load(BLOCKED), None
    if not names:
        return 0
    folder = spam_folder(c)
    if not folder or "MOVE" not in c.capabilities and b"MOVE" not in b" ".join(c.capability()[1]).upper():
        return None
    if c.select("INBOX")[0] != "OK":
        return None
    n = 0
    for who in names:
        found = heads(c, map(int, c.uid("search", None, "FROM", f'"{who}"')[1][0].split()))
        mine = [u for u, m in found.items() if address(m["From"]) == who]  # the search also finds longer addresses
        for i in range(0, len(mine), 100):
            n += len(mine[i:i + 100]) if c.uid("MOVE", ",".join(map(str, mine[i:i + 100])), folder)[0] == "OK" else 0
    return n


def can_move(c):
    folder = spam_folder(c)
    return folder if folder and ("MOVE" in c.capabilities or b"MOVE" in b" ".join(c.capability()[1]).upper()) else None


def tag(m):
    """A steady name for one mail, so it can be put back after a move changes its number. The Message-ID when the mail has
    a real one, otherwise a short code made from who sent it, the subject and the date. Scam mail often has no Message-ID."""
    mid = str(m.get("Message-ID", "")).strip()
    if re.fullmatch(r"<[^\s\"\\<>]{3,200}>", mid):
        return mid
    raw = "\n".join(str(m.get(k, "")) for k in ("From", "Subject", "Date"))
    return "sha:" + hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:24]


def in_spam(c, folder, key, x):
    """UIDs in her spam folder that match this moved mail, by Message-ID or by sender and subject."""
    if c.select(folder)[0] != "OK":
        return []
    if key.startswith("<"):
        return c.uid("search", None, "HEADER", "Message-ID", f'"{key}"')[1][0].split()
    found = c.uid("search", None, "FROM", f'"{x["from"]}"')[1][0].split()
    hits = [u for u, mm in heads(c, map(int, found)).items() if tag(mm) == key]
    return [str(u).encode() for u in hits]


def proven(m):
    """Her mail service confirmed the sender, it is a company's own address, and nothing about it is odd. A tricked AI must
    not be able to hide her bank's real mail."""
    host = address(m.get("From", "")).rpartition("@")[2]
    return "pass" in sender.proof(m, "dmarc") and host not in sender.FREE and not sender.check(str(m.get("From", "")), str(m.get("Reply-To", "")))


def scams(c, bad, never):
    """Moves mails that the check called scams to her spam folder. Returns how many."""
    if not AUTO.exists() or not bad:
        return 0
    folder, moved, kept, now = can_move(c), load(MOVED), load(KEPT), time.time()
    room = A_DAY - sum(1 for x in moved.values() if x["t"] > now - 86400)
    if not folder or room <= 0 or c.select("INBOX")[0] != "OK":
        return 0
    n, never = 0, {x.lower() for x in never}
    for uid, m in sorted(heads(c, bad).items()):
        key, who = tag(m), address(m.get("From", ""))
        if n >= room or key in kept or who in never or proven(m):
            continue
        if c.uid("MOVE", str(uid), folder)[0] == "OK":
            moved[key] = {"from": who, "subject": str(m.get("Subject", ""))[:90], "t": now}
            n += 1
    if n:
        save(MOVED, dict(sorted(moved.items(), key=lambda x: -x[1]["t"])[:200]))
    return n


def put_back(c, key):
    """A person says this one was no scam. It returns to her inbox and is never moved again."""
    moved = load(MOVED)
    if key not in moved:
        return "That mail is not on the list."
    folder = can_move(c)
    if not folder:
        return "Her spam folder could not be opened. Move the mail back in her mail program."
    found = in_spam(c, folder, key, moved[key])
    save(KEPT, {**load(KEPT), key: time.time()})
    if not found or c.uid("MOVE", found[0].decode(), "INBOX")[0] != "OK":
        return "The mail is no longer in her spam folder. It will not be moved again."
    save(MOVED, {k: v for k, v in moved.items() if k != key})
    return "It is back in her inbox, and it will not be moved again."


def block(c, who, never):
    """Returns a sentence for the page."""
    if not re.fullmatch(r"[^\s\"\\<>@(){}%*]+@[^\s\"\\<>@(){}%*]+", who):
        return "That address could not be read, so nothing was changed."
    if who in {x.lower() for x in never}:
        return "That is her own address or the family's, so it was not blocked. A scammer may have faked it."
    old = load(BLOCKED)
    save(BLOCKED, {**old, who: time.time()})
    n = sweep(c)
    if n is None:
        save(BLOCKED, old)
        return "Her mail service cannot move mail for us. Open the mail there and mark it as spam."
    return f"Blocked. {n} mail{'s' if n != 1 else ''} went to her spam folder, and new ones will follow. Nothing was deleted, and the sender was not told."


def unblock(who):
    save(BLOCKED, {k: v for k, v in load(BLOCKED).items() if k != who})
