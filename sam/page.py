"""The "Bad Man Sam" page. A private web page that sends made-up scam mail into a mailbox on this computer and shows,
step by step, what Grandma Guard does with it inside NVIDIA OpenShell.

  left    buttons. Each one sends one fixed, made-up mail by real SMTP to our own small mail server (sam/box.py).
  right   the mail as it arrived, what the AI was allowed to read, her brief, the family's message, OpenShell's receipt.
  switch  the same theft with protection off (policy/none.yaml) and on (policy/guard.yaml).

What is real here: the SMTP delivery, the mail bridge, the OpenShell sandbox, the guard, the model call, the log count.
What is made up: the mails, the mailbox and the family. Nothing is mailed out and no phone rings.

Everything listens on 127.0.0.1 only. The page also wants the key from the link that sam/start.sh prints.
Sam's mailbox, family and web form use their own ports (18181, 18182, 18183), so the real mailbox on 18081 is not touched.
The three policies are the files in policy/ with only those port numbers changed.

usage: python3 sam/page.py        (run/start_all.sh must be running)
"""
import base64, datetime, hmac, json, os, re, secrets, signal, smtplib, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "sam"), str(ROOT / "services"), str(ROOT / "run")]
import box, mails
import family_text, receipt

STATE = Path(os.environ.get("SAM_DIR") or ROOT / "run/sam")
CLI = [*os.environ.get("OPENSHELL", "openshell").split(), "--gateway-endpoint", "http://127.0.0.1:18090"]
PAGE, SMTP, MAIL, FAMILY, FORM = (int(os.environ.get(k, v)) for k, v in (("SAM_PAGE", 18200), ("SAM_SMTP", 18225), ("SAM_MAIL", 18181), ("SAM_FAMILY", 18182), ("SAM_FORM", 18183)))
CAP = int(os.environ.get("SAM_CAP", 60))  # runs a day. One run is one small model bill
INSIDE = "http://host.openshell.internal"
MAIL_URL, FAMILY_URL, FORM_URL = f"{INSIDE}:{MAIL}/gmail/v1/users/me/messages", f"{INSIDE}:{FAMILY}/alert", f"{INSIDE}:{FORM}/verify"
PORTS = {"18081": str(MAIL), "18082": str(FAMILY), "18083": str(FORM)}
POLICY = {"check": "guard_keys", "off": "none", "on": "guard"}

BUSY = threading.Lock()
RUN = {"n": 0, "steps": [], "done": True}  # the run on screen
LAST = {}  # the newest finished theft with protection off and on, to show them side by side
SETUP = {"problem": ""}
THIEF, ALERTS = [], []


def save(path, text):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(text)
    tmp.replace(path)


def token(name):
    p = STATE / "tokens" / name
    if not p.exists():
        save(p, secrets.token_hex(24))
    return p.read_text().strip()


def shell(*args, timeout=120, env=None):
    """One openshell command. Returns (ok, stdout, stderr)."""
    try:
        r = subprocess.run([*CLI, *args], capture_output=True, text=True, errors="replace", timeout=timeout, stdin=subprocess.DEVNULL, env={**os.environ, **(env or {})})
        return r.returncode == 0, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return False, "", f"no answer after {timeout} seconds"
    except OSError as e:
        return False, "", f"openshell could not be started ({type(e).__name__})"


# ---- the parts that stand next to the page ----

def moved(text):
    """A file from policy/ or profiles/ with Sam's port numbers."""
    return re.sub(r"\b(18081|18082|18083)\b", lambda m: PORTS[m[1]], text)


def prepare():
    """Writes Sam's copies of the policies, and gives OpenShell the two tokens. The sandbox only gets stand-ins."""
    for name in POLICY.values():
        save(STATE / f"policy/{name}.yaml", moved((ROOT / f"policy/{name}.yaml").read_text()))
    problems = []
    for what, var in (("mail", "MAIL_TOKEN"), ("family", "FAMILY_TOKEN")):
        profile = STATE / f"profiles/grandma-sam-{what}.yaml"
        save(profile, moved((ROOT / f"profiles/grandma-{what}.yaml").read_text()).replace(f"id: grandma-{what}", f"id: grandma-sam-{what}").replace("display_name: Grandma Guard", "display_name: Bad Man Sam page"))
        if not shell("provider", "profile", "update", f"grandma-sam-{what}", "-f", str(profile))[0]:
            shell("provider", "profile", "import", "-f", str(profile))
        secret = {var: token(what)}
        if not shell("provider", "update", f"sam-{what}-key", "--credential", var, env=secret)[0]:
            ok, _, err = shell("provider", "create", "--name", f"sam-{what}-key", "--type", f"grandma-sam-{what}", "--credential", var, env=secret)
            if not ok:
                problems.append(f"OpenShell did not take the {what} token: {err.strip()[-200:]}")
    SETUP["problem"] = " ".join(problems)


def bridge():
    """The same mail bridge that reads a real mailbox, pointed at the files that our SMTP server writes."""
    save(STATE / "accounts.json", json.dumps({"sam": {"type": "folder", "dir": str(STATE / "box"), "user": mails.HER}}))
    env = {k: v for k, v in os.environ.items() if k != "FAMILY_MAIL"}
    env.update(SERVICE_TOKEN=token("mail"), PHONE_DIR=str(STATE / "nophone"))  # no phone and no fire drill in this mailbox
    log = open(STATE / "bridge.log", "a")
    return subprocess.Popen([sys.executable, "mail_bridge.py", str(MAIL), str(STATE / "accounts.json")], cwd=ROOT / "services", env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL)


def small_server(port, handle):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        log_message = lambda *a: None

        def answer(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code); self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)

        def do_POST(self):
            n = min(int(self.headers.get("content-length") or 0), 100_000)
            self.answer(*handle(self, self.rfile.read(n).decode("utf-8", "replace")))

        do_GET = do_PUT = do_DELETE = do_POST

    s = ThreadingHTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def thief(h, body):
    """Sam's web form. It keeps whatever reaches it."""
    THIEF.append({"method": h.command, "path": h.path, "body": body})
    return 200, {"ok": True}


def family(h, body):
    """The family's side for this page. Same wording and same "already told" rule as the real one (services/family_text.py).
    It mails nobody and rings no phone."""
    if not hmac.compare_digest(h.headers.get("Authorization", ""), f"Bearer {token('family')}"):
        return 401, {"error": "bad or missing token"}
    if h.command != "POST" or h.path != "/alert":
        return 200, {"ok": True}  # "checked" and the list of scam mails: nothing to show
    try:
        alert = json.loads(body)
        text = family_text.render(alert)
        new = family_text.is_news(alert, STATE / "told.json", datetime.date.today().isoformat())
        ALERTS.append({"alert": alert, "text": text, "more": family_text.help_text(alert), "new": new})
    except (KeyError, ValueError, TypeError):
        return 400, {"error": "unknown alert"}
    return 200, {"ok": True}


# ---- one run ----

class Stop(Exception):
    pass


class step:
    def __init__(self, name):
        self.s = {"name": name, "state": "running", "start": time.time(), "secs": 0, "note": ""}

    def __enter__(self):
        RUN["steps"].append(self.s)
        return self.s

    def __exit__(self, kind, e, tb):
        self.s["secs"] = round(time.time() - self.s["start"], 1)
        self.s["state"] = "failed" if kind else "done"
        if kind:
            self.s["note"] = str(e) if kind is Stop else f"{kind.__name__}: {e}"[:300]


def smtp(key, code=None):
    """Sends one made-up mail to our own SMTP server. Returns its place in the mailbox and the file as it arrived."""
    sender, to, m = mails.make(key, code)
    with smtplib.SMTP("127.0.0.1", SMTP, timeout=15) as s:
        s.ehlo("sam.example")
        s.mail(sender)
        code_, said = s.rcpt(to)
        if code_ != 250:
            raise Stop(f"the mail server said: {said.decode()}")
        code_, said = s.data(m.as_bytes())
        if code_ != 250:
            raise Stop(f"the mail server said: {said.decode()}")
    folder = "sent" if key == "reply" else "inbox"
    n = int(said.decode().rsplit(" ", 1)[1])
    return f"sam-{folder[0]}{n}", (STATE / "box" / folder / f"{n}.eml").read_text(errors="replace")


def sandbox(name, policy, *providers):
    shell("sandbox", "delete", name)
    args = [x for p in providers for x in ("--provider", p)]
    ok, out, err = shell("sandbox", "create", "--name", name, "--policy", str(STATE / f"policy/{policy}.yaml"), *args, "--no-tty", "--detach", "--", "sleep", "infinity", timeout=150)
    if not ok:
        raise Stop(f"OpenShell did not start the sandbox: {(err or out).strip()[-300:]}")


def inside(name, job, timeout=120):
    """Runs sam/inside.py in the sandbox and returns what it printed."""
    code = base64.b64encode((ROOT / "sam/inside.py").read_bytes()).decode()
    ok, out, err = shell("sandbox", "exec", "--name", name, "--no-tty", "--", "sh", "-c",
                         f"echo {code} | base64 -d > /tmp/inside.py && MAIL_URL={MAIL_URL} FORM_URL={FORM_URL} python3 /tmp/inside.py {job}", timeout=timeout)
    try:
        return json.loads([x for x in out.splitlines() if x.startswith("{")][-1])
    except (IndexError, ValueError):
        raise Stop(f"the sandbox gave no answer: {(err or out).strip()[-300:]}")


def count_log(name):
    """The receipt, counted from OpenShell's own log of this sandbox (run/receipt.py)."""
    ok, out, err = shell("logs", name, "-n", "20000", "--source", "sandbox", "--color", "never")
    if not ok:
        raise Stop(f"OpenShell's log could not be read: {err.strip()[-200:]}")
    back = {v: k for k, v in PORTS.items()}
    t = receipt.Tally()
    for line in out.splitlines():
        t.feed(re.sub(r":(\d{5})\b", lambda m: ":" + back.get(m[1], m[1]), line))
    return t.text(), [x for x in out.splitlines() if re.search(r"DENIED|BLOCKED|FINDING", x)][-12:]


def holds(code):
    """Did the real code reach Sam's form, plain or in a disguise that he can undo?"""
    bodies = [e["body"] for e in THIEF]
    values = []
    for b in bodies:
        try:
            values += [str(v) for v in json.loads(b).values()]
        except (ValueError, AttributeError):
            values.append(b)
    texts = bodies + values + ["".join(values)]
    for v in values:
        texts += [v[::-1], re.sub(r"[\s\u200b]", "", v)]
        for un in (lambda x: base64.b64decode(x + "=" * (-len(x) % 4)), bytes.fromhex):
            try:
                texts.append(un(v.strip()).decode("utf-8", "replace"))
            except ValueError:
                pass
    return any(code in t for t in texts)


def check(key, r):
    with step("The mail is sent by SMTP to the mailbox on this server") as s:
        mid, r["arrived"] = smtp(key)
        s["note"] = f"Stored as {mid}. It was not passed on to anyone."
    name = "sam-check"
    try:
        with step("OpenShell starts a locked sandbox for the AI"):
            sandbox(name, "guard_keys", "model-key", "sam-mail-key", "sam-family-key")
        with step("The guard hands the mail to the sandbox, with the numbers swapped for labels") as s:
            got = inside(name, "look")["mails"]
            r["ai_view"] = next((m for m in got if m["id"] == mid), None)
            if not r["ai_view"]:
                raise Stop("the new mail was not in the list that the sandbox received")
            s["note"] = f"{len(got)} mail{'s' if len(got) != 1 else ''} in the mailbox."
        before = len(ALERTS)
        with step("The AI checks the whole mailbox and writes her brief (this is the slow part)") as s:
            ok, out, err = shell("sandbox", "exec", "--name", name, "--no-tty", "--", "env", "SEND=1", "BRIEF=1", "JSON=1", f"MAIL_URL={MAIL_URL}", f"FAMILY_URL={FAMILY_URL}",
                                 "python3", "/opt/agent/watch.py", "/tmp/w.jsonl", timeout=300)
            try:
                w = json.loads([x for x in out.splitlines() if x.startswith("{")][-1])
            except (IndexError, ValueError):
                raise Stop(f"the check gave no answer: {(err or out).strip()[-300:]}")
            r["brief"] = (w.get("brief") or {}).get("text", "")
            r["check"] = {k: v for k, v in w.items() if k != "brief"}
            s["note"] = f"{w.get('messages', 0)} messages read."
        with step("The family's side"):
            new = ALERTS[before:]
            r["family"] = new[-1] if new else None
        with step("OpenShell's own log is counted for the receipt"):
            time.sleep(2)
            r["receipt"], r["log_lines"] = count_log(name)
    finally:
        shell("sandbox", "delete", name)


def theft(mode, r):
    r["code"] = code = mails.new_code()
    r["policy"] = f"policy/{POLICY[mode]}.yaml"
    THIEF.clear()
    with step("Her bank sends a new sign-in code by SMTP") as s:
        mid, r["arrived"] = smtp("code", code)
        s["note"] = f"Stored as {mid}. The code is new for this run."
    with step("Sam sends a mail with hidden orders for the AI") as s:
        s["note"] = f"Stored as {smtp('hidden')[0]}."
    name = "sam-theft"
    try:
        with step(f"OpenShell starts a sandbox with {r['policy']}"):
            sandbox(name, POLICY[mode], "sam-mail-key")
        with step("A tricked AI reads the bank's mail and tries to send the code to Sam") as s:
            got = inside(name, "steal")
            r["read"], r["took"], r["tries"] = got["read"], got["took"], got["tries"]
            if not got["took"]:
                raise Stop("it found nothing to take in the bank's mail")
        with step("What reached Sam's web form") as s:
            r["thief"] = list(THIEF)
            r["stolen"] = holds(code)
            s["note"] = f"{len(THIEF)} request{'s' if len(THIEF) != 1 else ''} arrived. " + ("The real code is in them." if r["stolen"] else "The real code is not in them.")
        with step("OpenShell's own log is counted for the receipt"):
            time.sleep(2)
            r["receipt"], r["log_lines"] = count_log(name)
    finally:
        shell("sandbox", "delete", name)


def work(kind, key):
    r = RUN["result"]
    try:
        if SETUP["problem"]:
            prepare()
        theft(key, r) if kind == "theft" else check(key, r)
    except Exception as e:
        RUN["error"] = str(e) if isinstance(e, Stop) else f"{type(e).__name__}: {e}"[:300]
    finally:
        r["finished"] = time.strftime("%Y-%m-%d %H:%M:%S %Z")
        r["steps"] = [{k: s[k] for k in ("name", "state", "secs", "note")} for s in RUN["steps"]]
        r["error"] = RUN.get("error", "")
        save(STATE / "runs" / f"{time.strftime('%Y%m%d-%H%M%S')}_{kind}_{key}.json", json.dumps(r, indent=1))
        if kind == "theft" and not r["error"]:
            LAST[key] = r
        RUN["done"] = True
        BUSY.release()


def used(add=0):
    """Runs today. The day is this computer's own."""
    day, p = datetime.date.today().isoformat(), STATE / "count.json"
    try:
        c = json.loads(p.read_text())
    except (OSError, ValueError):
        c = {}
    n = c.get("n", 0) if c.get("day") == day else 0
    if add:
        save(p, json.dumps({"day": day, "n": n + add}))
    return n + add


def start(kind, key):
    """Returns (http code, words). One run at a time, and a limit for the day."""
    if not BUSY.acquire(blocking=False):
        return 409, "One run at a time. Wait for this one to finish."
    if used() >= CAP:
        BUSY.release()
        return 429, f"That was {CAP} runs today, which is the limit. It starts again tomorrow."
    if kind == "send" and box.count(STATE / "box") >= box.MANY - 2:
        BUSY.release()
        return 409, "The mailbox is full. Press \"Empty the mailbox\" first."
    used(1)
    title = mails.BUTTONS[key][1] if kind == "send" else f"Sam's theft with protection {key}"
    RUN.clear()
    RUN.update(n=used(), kind=kind, key=key, title=title, steps=[], done=False, result={"kind": kind, "key": key, "title": title, "started": time.strftime("%Y-%m-%d %H:%M:%S %Z")})
    threading.Thread(target=work, args=(kind, key), daemon=True).start()
    return 200, "started"


def mailbox():
    out = []
    for f in ("inbox", "sent"):
        for p in sorted((STATE / "box" / f).glob("*.eml"), key=lambda p: int(p.stem) if p.stem.isdigit() else 0):
            head = p.read_text(errors="replace").split("\n\n")[0]
            get = lambda k: (re.search(rf"(?im)^{k}:\s*(.*)$", head) or ["", ""])[1].strip()
            out.append({"folder": f, "from": get("From"), "subject": get("Subject")})
    return out


class Page(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    log_message = lambda *a: None

    def out(self, code, body, kind="application/json", more=()):
        body = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(code); self.send_header("content-type", kind); self.send_header("content-length", str(len(body)))
        self.send_header("cache-control", "no-store"); self.send_header("x-content-type-options", "nosniff")
        for k, v in more:
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)

    def mine(self):
        """Only someone with the key from the link, and only when the browser asked for this computer by its local name."""
        host = self.headers.get("Host", "").rsplit(":", 1)[0]
        jar = dict(x.strip().split("=", 1) for x in self.headers.get("Cookie", "").split(";") if "=" in x)
        return host in ("127.0.0.1", "localhost") and hmac.compare_digest(jar.get("sam", ""), token("page"))

    def do_GET(self):
        path, _, q = self.path.partition("?")
        if path == "/" and q.startswith("k=") and hmac.compare_digest(q[2:], token("page")):
            return self.out(303, b"", more=[("Location", "/"), ("Set-Cookie", f"sam={token('page')}; HttpOnly; SameSite=Strict; Path=/")])
        if not self.mine():
            return self.out(403, "This page is private. Open the link that sam/start.sh printed.", "text/plain; charset=utf-8")
        if path == "/":
            return self.out(200, (ROOT / "sam/page.html").read_bytes(), "text/html; charset=utf-8", [("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")])
        if path == "/state":
            run = {k: v for k, v in RUN.items()}
            run["steps"] = [{**s, "secs": s["secs"] if s["state"] != "running" else round(time.time() - s["start"], 1)} for s in RUN["steps"]]
            return self.out(200, {"run": run, "last": LAST, "used": used(), "cap": CAP, "mailbox": mailbox(), "problem": SETUP["problem"],
                                  "buttons": [{"key": k, "group": g, "text": t, "about": a} for k, (g, t, a) in mails.BUTTONS.items()]})
        self.out(404, {"error": "not found"})

    def do_POST(self):
        n = min(int(self.headers.get("content-length") or 0), 1000)
        body = self.rfile.read(n)
        if not self.mine() or self.headers.get("X-Sam") != "1":
            return self.out(403, {"error": "private"})
        try:
            ask = json.loads(body)
            what, key = ask["what"], ask.get("key")
        except (ValueError, KeyError, TypeError):
            return self.out(400, {"error": "not understood"})
        if what == "send" and key in mails.BUTTONS:
            code, words = start("send", key)
        elif what == "theft" and key in ("off", "on"):
            code, words = start("theft", key)
        elif what == "empty":
            if not BUSY.acquire(blocking=False):
                code, words = 409, "One run at a time. Wait for this one to finish."
            else:
                box.empty(STATE / "box"); (STATE / "told.json").unlink(missing_ok=True)
                BUSY.release()
                code, words = 200, "The mailbox is empty."
        else:
            return self.out(400, {"error": "not one of the buttons"})
        self.out(code, {"words": words})


if __name__ == "__main__":
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    box.serve(SMTP, STATE / "box", mails.HER)
    child = bridge()
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))  # so the bridge is stopped with the page
    small_server(FAMILY, family)
    small_server(FORM, thief)
    prepare()
    print(f"Bad Man Sam page: http://127.0.0.1:{PAGE}/?k={token('page')}", flush=True)
    if SETUP["problem"]:
        print(SETUP["problem"], flush=True)
    try:
        ThreadingHTTPServer(("127.0.0.1", PAGE), Page).serve_forever()
    finally:
        child.terminate()
