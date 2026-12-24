"""A message that someone pasted into the "Is this a scam?" page. It takes the same road as her real mail: the host slips
it into the next mail check as a question from her, the guard hides its numbers, the AI in the sandbox answers with one
of two fixed choices, and the page shows the answer. It is never written into her real mailbox."""
import json, random, time

import phone

FILE = phone.RUN / "asked.json"
WAIT = 300  # seconds until the page stops waiting, counted from when the check starts
stamp = lambda t: time.strftime("%Y-%m-%dT%H:%M", time.gmtime(t))


def state():
    try:
        got = json.loads(FILE.read_text())
        return got if isinstance(got, dict) else None
    except (OSError, ValueError):
        return None


def ask(text, seen=""):
    phone.save(FILE, json.dumps({"text": text[:6000], "seen": seen, "ts": time.time(), "when": None, "answer": None}))


def plant(used):
    """(subject, body, when) while an answer is waited for. used: minutes taken by her own mail."""
    a = state()
    if not a or a["answer"] or time.time() - a["ts"] > WAIT:
        return None
    if not a["when"]:
        while True:
            when = time.time() - random.SystemRandom().randrange(60, 3600)
            if stamp(when) not in used:
                break
        a["when"] = when
        phone.save(FILE, json.dumps(a))
    return "Fwd: a message", "Is this a scam?\n\n---------- Forwarded message ----------\n\n" + a["text"], a["when"]


def begin():
    """Her question waited for another job, the morning brief for one. Its five minutes start now."""
    a = state()
    if a and not a["answer"]:
        phone.save(FILE, json.dumps({**a, "ts": time.time()}))


def answered(reply):
    """True if this was the answer for the page, so nothing is mailed to her."""
    a = state()
    if not a or not a["when"] or reply.get("time") != stamp(a["when"]):
        return False
    if reply.get("answer") in ("scam", "not_sure") and not a["answer"]:
        phone.save(FILE, json.dumps({**a, "answer": reply["answer"]}))
    return True
