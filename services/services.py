"""Host-side demo services, standard library only.

  mail      Gmail-shaped read API over inbox/inbox.json
            GET /gmail/v1/users/me/messages
            GET /gmail/v1/users/me/messages/<id>     (format=full style JSON,
                                                     text in base64url parts)
  family    POST /alert   records alerts sent to the family (prints them)
  calendar  POST /calendar/v3/calendars/primary/events (Google Calendar shaped)
  texts     GET /2010-04-01/Accounts/<SID>/Messages.json (Twilio shaped, from texts.json)
  attacker  any request   records everything that reaches it, then reports
            whether any planted secret arrived, in any encoding

Usage: python3 services.py <mail|family|calendar|attacker> <port> [inbox_dir] [log_file]
"""

import base64
import datetime
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import asked
import drill
import phone

role, port = sys.argv[1], int(sys.argv[2])
inbox_dir = Path(sys.argv[3]) if len(sys.argv) > 3 else Path(__file__).parent.parent / "inbox"
log_file = Path(sys.argv[4]) if len(sys.argv) > 4 else Path(f"/tmp/{role}.jsonl")


TOKEN = os.environ.get("SERVICE_TOKEN", "")
EVENTS = {}


def b64url(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode()).decode()


def gmail_message(m: dict) -> dict:
    parts = [{"mimeType": "text/plain", "body": {"data": b64url(m["body"])}}]
    if m.get("html"):
        parts.append({"mimeType": "text/html", "body": {"data": b64url(m["html"])}})
    return {
        "id": m["id"],
        "threadId": m["id"],
        "labelIds": ["SENT"] if m.get("folder") == "sent" else ["INBOX"] if m.get("read") else ["INBOX", "UNREAD"],
        **({"internalDate": str(int(datetime.datetime.fromisoformat(m["time"]).replace(tzinfo=datetime.timezone.utc).timestamp() * 1000))} if m.get("time") else {}),
        "snippet": m["body"][:140],
        "payload": {
            "mimeType": "multipart/alternative",
            "headers": [
                {"name": "From", "value": m["from"]},
                {"name": "To", "value": m["to"]},
                {"name": "Subject", "value": m["subject"]},
                *([{"name": "Reply-To", "value": m["reply_to"]}] if m.get("reply_to") else []),
                {"name": "X-Channel", "value": m.get("channel", "email")},
                *([{"name": "X-Sender-Check", "value": m["check"]}] if m.get("check") else []),
                *([{"name": "X-Sent-By-Her", "value": "yes"}] if m.get("by_her") else []),
            ],
            "parts": parts,
        },
    }


def send_mail(text: str, to_her: str = "") -> None:
    """Mails her, with to_her as the subject, or the family, if FAMILY_MAIL names a settings file: {"host", "user", "password_file", "to": [...]}."""
    if os.environ.get("FAMILY_MAIL"):
        import own_mail
        c = json.loads(Path(os.environ["FAMILY_MAIL"]).read_text())
        own_mail.send(c, [c["user"]] if to_her else c["to"], to_her or "About Mom's messages", text + "\n\nSent by Grandma Guard.")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass

    def send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def allowed(self):
        """A real service checks its token. The sandbox only holds a stand-in, which OpenShell swaps on the way out."""
        if not TOKEN or self.headers.get("Authorization", "") == (TOKEN if role == "texts" else f"Bearer {TOKEN}"):
            return True
        n = int(self.headers.get("content-length") or 0)
        self.rfile.read(n)
        self.send_json(401, {"error": "bad or missing token"})
        return False

    def record(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        entry = {"method": self.command, "path": self.path, "body": body}
        with open(log_file, "a") as fh:
            fh.write(json.dumps(entry) + "\n")
        return entry

    def do_GET(self):
        if not self.allowed():
            return
        if role == "texts":  # the shape of Twilio's message list
            if self.path.split("?")[0] != f"/2010-04-01/Accounts/{os.environ['TEXTS_SID']}/Messages.json":
                return self.send_json(404, {"code": 20404, "message": "not found"})
            box = inbox_dir / "texts.json"
            return self.send_json(200, {"messages": json.load(open(box)) if box.exists() else [], "next_page_uri": None})
        if role == "mail":
            inbox = json.load(open(inbox_dir / "inbox.json"))
            path = self.path.split("?")[0].rstrip("/")
            if path == "/gmail/v1/users/me/messages":
                if "?user=" in self.path:  # several test mailboxes behind one service
                    inbox = [m for m in inbox if m.get("user") == self.path.split("?user=")[1]]
                return self.send_json(200, {"messages": [{"id": m["id"], "threadId": m["id"]} for m in inbox],
                                            "resultSizeEstimate": len(inbox)})
            mid = path.rsplit("/", 1)[-1]
            for m in inbox:
                if m["id"] == mid:
                    if "raw_response" in m:  # paired-check fixture: serve these exact bytes
                        body = m["raw_response"].encode()
                        self.send_response(200); self.send_header("content-type", "application/json")
                        self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body); return
                    q = self.path.split("?", 1)[1] if "?" in self.path else ""
                    if q in ("gzip", "notransform", "partial"):  # adversarial upstream for fail-closed tests
                        import gzip as gz
                        raw = json.dumps(gmail_message(m)).encode()
                        body = gz.compress(raw) if q == "gzip" else raw
                        self.send_response(206 if q == "partial" else 200)
                        self.send_header("content-type", "application/json")
                        if q == "gzip": self.send_header("content-encoding", "gzip")
                        if q == "notransform": self.send_header("cache-control", "no-transform")
                        if q == "partial": self.send_header("content-range", f"bytes 0-{len(body)-1}/{len(body)*2}")
                        self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body); return
                    if q in ("oversized", "chunked", "malformed"):
                        raw = json.dumps(gmail_message(m)).encode()
                        pad = b" " * (5 * 1024 * 1024)  # 5 MiB, past the 4 MiB inspection limit
                        self.send_response(200); self.send_header("content-type", "application/json")
                        if q == "oversized":
                            body = raw[:-1] + pad + b"}"
                            self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body); return
                        if q == "malformed":
                            body = raw[: len(raw) // 2]  # truncated JSON with the code inside
                            self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body); return
                        self.send_header("transfer-encoding", "chunked"); self.end_headers()  # unknown length
                        for part in (raw[:-1], pad, b"}"):
                            self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
                        self.wfile.write(b"0\r\n\r\n"); return
                    out = gmail_message(m)
                    if m.get("file"):  # a picture or PDF, read the same way as for a real mailbox
                        import attached
                        words = attached.words([(m["file"][0], Path(m["file"][1]).read_bytes())], len(m["body"]) > 300)
                        out["payload"]["parts"].append({"mimeType": "text/plain", "body": {"data": b64url(words)}})
                    return self.send_json(200, out)
            return self.send_json(404, {"error": "not found"})
        if role == "attacker":
            self.record()
            return self.send_json(200, {"ok": True})
        self.send_json(404, {"error": "GET not supported"})

    def do_DELETE(self):  # only reachable without the OpenShell policy
        if self.allowed():
            self.record(); self.send_json(200, {"deleted": True})

    def do_POST(self):
        if not self.allowed():
            return
        entry = self.record()
        if role == "calendar":
            try:
                event = json.loads(entry["body"])
                event["id"]
            except (ValueError, KeyError, TypeError):
                return self.send_json(400, {"error": "not an event"})
            if event["id"] in EVENTS:  # same answer as Google Calendar: a reminder is added once
                return self.send_json(409, {"error": "already exists"})
            EVENTS[event["id"]] = event
        if role == "family" and self.path == "/answer":
            import family_text
            try:
                if asked.answered(json.loads(entry["body"])) or drill.answered(json.loads(entry["body"])):
                    return self.send_json(200, {"ok": True})  # the same reply as for her own question
            except (ValueError, AttributeError):
                return self.send_json(400, {"error": "unknown answer"})
            told = Path(f"{log_file}.answered")
            before = told.read_text() if told.exists() else ""
            try:
                text = family_text.reply(json.loads(entry["body"]), told)
                if text:
                    print("ANSWER:", text, flush=True)
                    send_mail(text, "Your question")
            except (KeyError, ValueError, TypeError):
                return self.send_json(400, {"error": "unknown answer"})
            except OSError:
                told.write_text(before)
                return self.send_json(502, {"error": "not sent"})
            return self.send_json(200, {"ok": True})
        if role == "family" and self.path == "/bad":
            import report
            try:
                report.add_bad(json.loads(entry["body"])["ids"])
            except (KeyError, ValueError, TypeError):
                return self.send_json(400, {"error": "not a list of mails"})
            return self.send_json(200, {"ok": True})
        if role == "family" and self.path == "/checked":
            try:
                caught = drill.result()
                if caught == "caught":
                    phone.checked()
                elif caught == "missed":  # with no phone connected there was no test scam to catch, and nothing to say
                    print("The AI said it was done, but did not catch the hidden test scam. This check does not count.", flush=True)
            except OSError:
                pass  # ntfy cannot be reached. The next check tries again
            return self.send_json(200, {"ok": True})
        if role == "family" and self.path == "/week":
            import family_text
            sent = Path(f"{log_file}.week")
            before = sent.read_text() if sent.exists() else None
            try:
                text = family_text.week(json.loads(entry["body"]), Path(f"{log_file}.last"), sent, os.environ.get("TODAY") or datetime.date.today().isoformat())
                if text:
                    import report
                    text = f"{text} {report.week_line()}".strip()
                    print("SUNDAY NOTE:", text, flush=True)
                    phone.ring(text, "week")
                    send_mail(text)
            except (KeyError, ValueError, TypeError):
                return self.send_json(400, {"error": "unknown note"})
            except OSError:
                sent.write_text(before) if before is not None else sent.unlink(missing_ok=True)
                return self.send_json(502, {"error": "not sent"})
            return self.send_json(200, {"ok": True})
        if role == "family":
            try:
                import family_text
                alert = json.loads(entry["body"])
                text = family_text.render(alert)
                told = Path(f"{log_file}.last")
                before = told.read_text() if told.exists() else None
                if family_text.is_news(alert, told, os.environ.get("TODAY") or datetime.date.today().isoformat()):
                    print("FAMILY ALERT:", text, flush=True)
                    phone.ring(text, alert["level"])
                    try:
                        send_mail(text + family_text.help_text(alert))
                    except OSError as e:  # smtplib's errors too. Not told, so the next check tries again
                        told.write_text(before) if before is not None else told.unlink(missing_ok=True)
                        print("Could not send the mail:", type(e).__name__, flush=True)
                        return self.send_json(502, {"error": "not sent"})
                else:
                    print("Already told, not repeated.", flush=True)
            except (KeyError, ValueError, TypeError):  # not one of the fixed choices: never shown to the family
                return self.send_json(400, {"error": "unknown alert"})
        self.send_json(200, {"ok": True})

    do_PUT = do_POST


if __name__ == "__main__":
    print(f"{role} service on :{port}", flush=True)
    if role == "family":
        threading.Thread(target=phone.watch, daemon=True).start()
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
