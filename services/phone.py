"""Rings the family's phones through ntfy (ntfy.sh, a free app), next to the mail. Runs on the family's side, outside the
sandbox. The AI never sees the channel, and the text is the same fixed one as in the mail: no names, amounts or messages.

An urgent alert comes back every 15 minutes, up to four times, until someone taps "I'm calling her".
If no check has finished for a day, the phones hear that too, even when this computer is off: the warning waits at ntfy and
every finished check pushes it a day further away.

run/phone.json: {"server": "https://ntfy.sh", "topic": "a long random name"}   Whoever knows the topic can read the alerts.
"""
import hashlib, json, os, secrets, time, urllib.error, urllib.request
from pathlib import Path

RUN = Path(os.environ.get("PHONE_DIR") or Path(__file__).resolve().parent.parent / "run")
WAIT, TRIES = float(os.environ.get("PHONE_WAIT", 900)), 4
PRIORITY = {"urgent": 5, "check_in": 4}  # 5 rings longest. Everything else is 3, a normal notification


def settings():
    try:
        return json.loads((RUN / "phone.json").read_text())
    except (OSError, ValueError):
        return None


def new_topic():
    return "grandma-" + secrets.token_hex(12)


def save(path, text):
    """Only this user may read it, and a crash never leaves half a file."""
    path.parent.mkdir(mode=0o700, exist_ok=True)
    tmp = path.with_suffix(f".{secrets.token_hex(4)}.tmp")
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(text)
    tmp.replace(path)


def publish(c, message, priority=3, **more):
    q = urllib.request.Request(c["server"], json.dumps({"topic": c["topic"], "title": "Grandma Guard", "message": message, "priority": priority, **more}).encode())
    urllib.request.urlopen(q, timeout=15).close()


def button(c, label, key):
    return [{"action": "http", "label": label, "url": f"{c['server']}/{c['topic']}-ok", "method": "POST", "body": key, "clear": True}]


def ring(text, level):
    """Hands an alert to the phones. It is written down first, so tend() sends it later if ntfy cannot be reached now."""
    if not settings():
        return
    key = hashlib.sha256(f"{time.strftime('%F')} {text}".encode()).hexdigest()[:16]
    path = RUN / "phone" / f"{key}.json"
    if level == "test":
        path = path.with_name("test.json")
        key = secrets.token_hex(8)
    elif path.exists():
        return  # the same alert again on the same day, because the mail failed and the check tried again
    save(path, json.dumps({"key": key, "text": text, "level": level, "since": int(time.time()), "tries": 0, "last": 0, "done": False}))
    tend()


def answered(c, since):
    """The keys of the alerts that someone in the family has tapped."""
    r = urllib.request.urlopen(f"{c['server']}/{c['topic']}-ok/json?poll=1&since={since}", timeout=15).read().decode()
    return {m.get("message") for m in map(json.loads, r.splitlines()) if m.get("event") == "message"}


def tend():
    """One round over all alerts: send, look for an answer, or send again."""
    c, now = settings(), time.time()
    for path in sorted((RUN / "phone").glob("*.json")) if c else []:
        a = json.loads(path.read_text())
        if a["done"]:
            if now - a["since"] > 7 * 86400:
                path.unlink(missing_ok=True)
            continue
        try:
            asks = a["level"] in ("urgent", "check_in", "test")
            if a["tries"] and asks and a["key"] in answered(c, a["since"]):
                a["done"], a["answered"] = True, int(now)
                save(path, json.dumps(a))
                publish(c, "The test worked. The button works too." if a["level"] == "test" else "Someone in the family is calling her. You will not be reminded again.", 3)
            elif not a["tries"] or a["level"] == "urgent" and a["tries"] < TRIES and now - a["last"] >= WAIT:
                again = f"Nobody has answered yet. {a['text']}" if a["tries"] else a["text"]
                publish(c, again, PRIORITY.get(a["level"], 3), **({"actions": button(c, "It works" if a["level"] == "test" else "I'm calling her", a["key"])} if asks else {}))
                a.update(tries=a["tries"] + 1, last=now)
                a["done"] = not asks
                save(path, json.dumps(a))
            elif now - a["since"] > 86400:
                a["done"] = True
                save(path, json.dumps(a))
        except (OSError, ValueError):
            continue  # ntfy cannot be reached. The next round tries again


def checked():
    """Call this after every check that finished. ntfy keeps one waiting warning and moves it a day further away."""
    c = settings()
    if c:
        publish(c, "Her messages have not been checked for a day. Please see if her computer is on and online.", 4, delay="24h", sequence_id="last-check")


def watch():
    while True:
        try:
            tend()
        except Exception as e:  # never stop looking because of one bad file
            print("Phones:", type(e).__name__, flush=True)
        time.sleep(min(60, WAIT / 3))
