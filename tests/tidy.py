"""Blocking and unsubscribing, against a small made-up mail server: python3 tests/tidy.py"""
import json, re, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "services"))
import report, tidy as t

d = Path(tempfile.mkdtemp()); t.BLOCKED, t.LEFT, report.BAD, report.FILE = d / "b", d / "l", d / "bad", d / "r"; t.AUTO, t.MOVED, t.KEPT = d / "auto", d / "moved", d / "kept"
SIGN = "DKIM-Signature: v=1; d=x; h=from:subject:\r\n list-unsubscribe:list-unsubscribe-post; b=zz\r\n"
GOOD = "Authentication-Results: mx.mail.example; dkim=pass; spf=pass; dmarc=pass\r\n"
OUT = "List-Unsubscribe: <mailto:x@y.example>, <https://news.example/u/1>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
box = {
    1: "From: Garden News <news@garden.example>\r\n" + GOOD + SIGN + OUT,
    2: "From: Scam <pay@evil.example>\r\n" + GOOD + SIGN + OUT,
    3: "From: No proof <a@noproof.example>\r\n" + SIGN + OUT,
    4: "From: Typed proof <a@typed.example>\r\nAuthentication-Results: mx.mail.example; dkim=fail; dmarc=fail\r\n" + GOOD + SIGN + OUT,
    5: "From: Unsigned <a@unsigned.example>\r\n" + GOOD + "DKIM-Signature: v=1; h=from:subject; b=zz\r\n" + OUT,
    6: "From: PayPal <a@paypal-news.example>\r\n" + GOOD + SIGN + OUT,
    7: "From: Longer <pay@evil.example.org>\r\n", 8: "From: Rose <rose@home.example>\r\n", 9: "From: \"pay@evil.example\" <friend@club.example>\r\n",
}


class Server:
    capabilities, moved, junk = ("IMAP4REV1", "MOVE"), {}, b'(\\HasNoChildren \\Junk) "/" "Bulk Mail"'
    def list(self): return "OK", [b'(\\Sent) "/" "Sent"', self.junk]
    def select(self, *a, **k): return "OK", []
    def capability(self): return "OK", [b"IMAP4rev1"]
    def uid(self, what, *a):
        if what == "search" and "HEADER" in a:
            return "OK", [" ".join(str(u) for u, (_, h) in self.moved.items() if "Message-ID: " + a[-1].strip('"') in h).encode()]
        if what == "search":
            who = a[-1].strip('"') if "FROM" in a else ""
            return "OK", [" ".join(str(u) for u, h in box.items() if who.lower() in h.split("\r\n")[0].lower()).encode()]
        ids = [int(x) for x in a[0].split(",")]
        if what == "fetch":
            return "OK", [x for u in ids if u in box for x in ((f"1 (UID {u} BODY[] {{9}}".encode(), box[u].encode() + b"\r\n"), b")")]
        assert what == "MOVE"
        if a[1] == "INBOX":
            for u in ids: box[u] = self.moved.pop(u)[1]
            return "OK", []
        for u in ids: self.moved[u] = (a[1], box.pop(u))
        return "OK", []


c = Server()
assert set(t.lists(t.recent(c), {2})) == {"news@garden.example"}, t.lists(t.recent(c), {2})
print("ok: only a proven and signed newsletter gets an unsubscribe button. Scams, fakes and unsigned ones do not")
for url in ("http://news.example/u", "https://localhost/u", "https://127.0.0.1/u", "https://192.168.1.1/u", "https://news.example:8443/u"):
    assert not t.unsubscribe(url), url
print("ok: it never opens something inside the home network")
import http.server, threading
got = []
class Web(http.server.BaseHTTPRequestHandler):
    log_message = lambda *a: None
    def do_POST(self):
        got.append((self.path, self.rfile.read(int(self.headers["content-length"]))))
        self.send_response(302 if self.path == "/moved" else 200); self.send_header("location", "/other"); self.end_headers()
    do_GET = do_POST
web = http.server.HTTPServer(("127.0.0.1", 0), Web); threading.Thread(target=web.serve_forever, daemon=True).start()
at = f"http://127.0.0.1:{web.server_port}"
assert t.post(at + "/u") and not t.post(at + "/moved") and got == [("/u", b"List-Unsubscribe=One-Click"), ("/moved", b"List-Unsubscribe=One-Click")], got
print("ok: it sends one fixed line, and follows no detour")
got.clear()
assert t.post(f"http://moved-after-the-check.invalid:{web.server_port}/u", "127.0.0.1") and got == [("/u", b"List-Unsubscribe=One-Click")], got
print("ok: it goes to the address that was checked, without looking the name up again")
seen = []; t.unsubscribe = lambda u: seen.append(u) or True
assert not t.leave(c, 2, "news@garden.example") and not t.leave(c, 6, "a@paypal-news.example") and not seen
assert t.leave(c, 1, "news@garden.example") and seen == ["https://news.example/u/1"] and not t.lists(t.recent(c), set()).get("news@garden.example")
print("ok: unsubscribing opens the one link of that mail, once")
assert "not blocked" in t.block(c, "rose@home.example", ["Rose@home.example"]) and "could not be read" in t.block(c, 'x" OR ALL "@y', []) and not c.moved
said = t.block(c, "pay@evil.example", ["rose@home.example"])
assert "1 mail went" in said and set(c.moved) == {2} and c.moved[2][0] == '"Bulk Mail"', (said, c.moved)
print("ok: only that exact address was moved to her spam folder, not a longer one or a fake name")
box[10] = "From: X <PAY@evil.example>\r\n"; assert t.sweep(c) == 1 and 10 in c.moved
t.unblock("pay@evil.example"); box[11] = "From: X <pay@evil.example>\r\n"; assert t.sweep(c) == 0 and 11 in box
c.capabilities = ("IMAP4REV1",); assert "cannot move" in t.block(c, "pay@evil.example", []) and not t.load(t.BLOCKED)
print("ok: new mail follows, a block can be taken back, and a server that cannot move mail changes nothing")

report.FILE.write_text("\n".join(json.dumps(x) for x in ({"t": time.time(), "mail": "mailbox-i5", "found": {"hidden_orders": 1, "code": 3}}, {"t": time.time(), "mail": "mailbox-i6", "found": {"spread": 1, "code": 2}},
    {"t": 5, "mail": "mailbox-i7", "found": {"orders": 1}}, {"t": time.time(), "refused": "tripwire", "to": "model"})) + '\n{"t": 1')
s = report.summary(); assert s["mails"] == 2 and len(s["tricks"]) == 2 and s["numbers"][0][1] == 5 and s["refused"][0][1] == 1
report.add_bad(["mailbox-i12"]); assert report.bad() == {5, 12} and "One of her mails" in report.week_line()
for x in (["12"], "mailbox-i1", ["mailbox-i1"] * 21, [5]):
    try: report.add_bad(x); raise SystemExit(f"took {x}")
    except ValueError: pass
print("ok: the report counts the last 30 days, and the list of scams takes only mail numbers")

# scams go to spam by themselves, if a person switched that on
c = Server(); c.moved = {}; box.clear()
box.update({20: "Message-ID: <a@x>\r\nFrom: Bank <help@bank-safety.example>\r\nSubject: Locked\r\n", 21: "Message-ID: <b@x>\r\nFrom: Real Bank <alerts@realbank.example>\r\n" + GOOD,
            22: "Message-ID: <c@x>\r\nFrom: Rose <rose@home.example>\r\n", 23: "Message-ID: <d@x>\r\nFrom: Son <son@family.example>\r\n", 24: "From: No id <x@noid.example>\r\n",
            25: "Message-ID: <e@x>\r\nFrom: Fake <win@gmail.com>\r\n" + GOOD})
never, named = ["rose@home.example", "son@family.example"], {20, 21, 22, 23, 24, 25, 99}
assert t.scams(c, named, never) == 0 and not c.moved
print("ok: switched off, nothing moves")
t.AUTO.touch()
assert t.scams(c, named, never) == 3 and set(c.moved) == {20, 24, 25}, c.moved
print("ok: switched on, the scams moved, including one with no Message-ID. A tricked AI that also names her bank's proven mail, her own mail and her son's moves none of those")
assert "back in her inbox" in t.put_back(c, "<a@x>") and 20 in box and t.scams(c, named, never) == 0 and 20 in box and "not on the list" in t.put_back(c, "<zz@x>")
print("ok: one button puts a mail back, and it is never moved again")
for i in range(30, 40): box[i] = f"Message-ID: <m{i}@x>\r\nFrom: S <s{i}@evil.example>\r\n"
n = t.scams(c, set(range(30, 40)), never); assert n == 3 and len(t.load(t.MOVED)) == 5 and t.scams(c, {38, 39}, never) == 0, (n, len(c.moved), t.load(t.MOVED))
print("ok: at most five a day, however many the AI names")
