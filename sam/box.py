"""A very small SMTP server for the "Bad Man Sam" page. It takes mail for one made-up mailbox and writes each one to a file.

It listens on this computer only (127.0.0.1) and has no code that sends mail anywhere. Mail for any other address is
refused, so it cannot be used to pass mail on. Mail that Rose "sends" is filed in her sent folder and goes nowhere.

  <dir>/inbox/1.eml, 2.eml ...   mail to her
  <dir>/sent/1.eml ...           mail from her
"""
import email.utils, os, re, socketserver, threading
from pathlib import Path

BIG, MANY = 200_000, 30  # bytes in one mail, and mails in the mailbox
LOCK = threading.Lock()


def count(box):
    return sum(len(list((Path(box) / f).glob("*.eml"))) for f in ("inbox", "sent"))


def empty(box):
    with LOCK:
        for f in ("inbox", "sent"):
            for p in (Path(box) / f).glob("*.eml"):
                p.unlink(missing_ok=True)


def store(box, folder, raw):
    with LOCK:
        d = Path(box) / folder
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        n = max([int(p.stem) for p in d.glob("*.eml") if p.stem.isdigit()], default=0) + 1
        tmp = d / f"{n}.tmp"
        tmp.write_bytes(raw)
        tmp.replace(d / f"{n}.eml")
        return n


def serve(port, box, her):
    """Starts the server in a thread and returns it."""
    her = her.lower()

    class Talk(socketserver.StreamRequestHandler):
        timeout = 20

        def say(self, line):
            self.wfile.write(line.encode() + b"\r\n")

        def handle(self):
            sender, to = None, []
            self.say("220 sam.box ESMTP, one mailbox, nothing is passed on")
            while True:
                line = self.rfile.readline(2000)
                if not line:
                    return
                word, _, rest = line.decode("latin-1").strip().partition(" ")
                word = word.upper()
                if word in ("EHLO", "HELO"):
                    self.say("250 sam.box")
                elif word == "MAIL" and (m := re.match(r"(?i)from:\s*<([^>]*)>", rest)):
                    sender, to = m[1].lower(), []
                    self.say("250 ok")
                elif word == "RCPT" and (m := re.match(r"(?i)to:\s*<([^>]*)>", rest)):
                    if sender is None:
                        self.say("503 MAIL first")
                    elif m[1].lower() == her or sender == her:
                        to.append(m[1].lower())
                        self.say("250 ok")
                    else:
                        self.say("550 this server keeps mail for one mailbox and passes nothing on")
                elif word == "DATA":
                    if not to:
                        self.say("503 no recipient")
                        continue
                    if count(box) >= MANY:
                        self.say("452 the mailbox is full")
                        continue
                    self.say("354 go ahead")
                    data, ok = [], True
                    while True:
                        line = self.rfile.readline(100_000)
                        if not line:
                            return
                        if line in (b".\r\n", b".\n"):
                            break
                        data.append(line[1:] if line.startswith(b"..") else line)
                        if sum(map(len, data)) > BIG:
                            ok = False
                            data = []
                    if not ok:
                        self.say("552 too big")
                        continue
                    stamp = f"Received: from {self.client_address[0]} by sam.box (this computer only) with SMTP; {email.utils.formatdate(localtime=True)}\r\n".encode()
                    n = store(box, "sent" if sender == her else "inbox", stamp + b"".join(data))
                    sender, to = None, []
                    self.say(f"250 stored as {n}")
                elif word == "RSET":
                    sender, to = None, []
                    self.say("250 ok")
                elif word == "NOOP":
                    self.say("250 ok")
                elif word == "QUIT":
                    self.say("221 bye")
                    return
                else:
                    self.say("502 not supported")

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address, daemon_threads = True, True

    for f in ("inbox", "sent"):
        (Path(box) / f).mkdir(mode=0o700, parents=True, exist_ok=True)
    s = Server(("127.0.0.1", port), Talk)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s
