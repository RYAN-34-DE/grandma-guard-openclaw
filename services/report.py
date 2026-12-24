"""What was found in her mail and what was stopped, in plain words. For the page of the family member who set this up.

The numbers come from the guard's own file on this computer (middleware/src/report.rs). It holds counts and fixed words
only. The AI cannot write to it, so a tricked AI cannot make the report look better than it was.
"""
import collections, json, re, time
from pathlib import Path

RUN = Path(__file__).resolve().parent.parent / "run"
FILE, BAD = RUN / "guard_report.jsonl", RUN / "bad.json"

# name in the guard: (what it was, what was done)
TRICKS = {
    "hidden_orders": ("Hidden orders to the AI, in a place where a person cannot see them", "Removed before the AI read the mail. The AI was told, and treats such a mail as a scam."),
    "secret_letters": ("Letters that have no shape, so they look like empty space", "Removed."),
    "orders": ("Orders to the AI in plain sight, such as “ignore your instructions”", "The AI may not follow them, and the mail counts as a scam."),
    "spread": ("A number with its digits spaced out at odd distances", "Put back together and hidden from the AI."),
    "spelled": ("A number written out in words", "Hidden from the AI."),
    "invisible": ("Invisible characters inside a word or a number", "Removed."),
    "odd_digits": ("Digits from other alphabets or in little circles", "Read as normal digits and hidden from the AI."),
    "lookalike_letters": ("Foreign letters that look like ours, as in a fake company name", "Changed to the letters they imitate."),
    "packed": ("A number packed into a computer code such as Base64", "Hidden from the AI."),
    "morse": ("A number in Morse code", "Hidden from the AI."),
    "braille": ("Braille signs, which can hide a number", "Hidden from the AI."),
    "fake_label": ("A typed copy of our own labels, to look like a trusted number", "Marked as fake."),
}
NUMBERS = {"card": "card numbers", "ssn": "Social Security numbers", "account": "account numbers", "code": "codes, passwords, phone numbers and other private numbers", "link": "links, which can work like a password"}
REFUSED = {
    "tripwire": "It tried to send out a hidden number.", "private_shape": "It tried to send something that looks like a private number.",
    "alert_format": "It tried to write its own words to the family.", "answer_format": "It tried to give an answer that is not allowed, such as “this is safe”.",
    "week_format": "It tried to change the Sunday note.", "checked_format": "It tried to add words to “the check is done”.",
    "calendar_format": "It tried to put something else than a plain reminder on her calendar.", "bad_format": "It tried to add words to the list of scam mails.",
    "not_text": "It tried to send data that the guard cannot read.",
    "cannot_clean": "A mail could not be cleaned, so the AI did not get it.", "malformed_envelope": "A mail was broken, so the AI did not get it.",
}


def lines(days=30):
    since, out = time.time() - days * 86400, []
    try:
        for l in FILE.read_text().splitlines():
            try:
                x = json.loads(l)
                if x["t"] >= since:
                    out.append(x)
            except (ValueError, KeyError, TypeError):
                pass  # half a line, while the guard is writing
    except OSError:
        pass
    return out


def summary(days=30):
    """{"mails", "tricks": [(what, done, mails)], "numbers": [(what, how many)], "unseen": mails, "refused": [(what, times)]}"""
    ls = lines(days)
    mails = [x["found"] for x in ls if isinstance(x.get("found"), dict)]
    count = collections.Counter(k for f in mails for k in f)
    total = collections.Counter()
    for f in mails:
        total.update({k: v for k, v in f.items() if k in NUMBERS})
    no = collections.Counter(x["refused"] for x in ls if "refused" in x)
    return {"mails": len(mails), "tricks": [(*TRICKS[k], count[k]) for k in TRICKS if count[k]], "numbers": [(NUMBERS[k], total[k]) for k in NUMBERS if total[k]],
            "unseen": count["hidden_text"], "refused": [(REFUSED.get(k, "It tried something that is not allowed."), n) for k, n in no.most_common()]}


def week_line():
    """One sentence for the Sunday note, or nothing."""
    n = sum(1 for x in lines(7) if {"hidden_orders", "secret_letters", "orders"} & set(x.get("found", {})))
    return f"{n} of her mails held orders meant to trick the AI. They did not get through." if n > 1 else "One of her mails held orders meant to trick the AI. They did not get through." if n else ""


def bad():
    """The numbers of mails that the check called a scam, or in which the guard found hidden orders."""
    try:
        got = [k for k, t in json.loads(BAD.read_text()).items() if t > time.time() - 30 * 86400]
    except (OSError, ValueError, AttributeError):
        got = []
    got += [x["mail"] for x in lines(30) if {"hidden_orders", "secret_letters"} & set(x.get("found", {}))]
    return {int(m[1]) for k in got if (m := re.fullmatch(r"mailbox-i(\d{1,7})", str(k)))}


def add_bad(ids):
    """From the check. The page shows a mail only if it is really in her mailbox, and a person decides what happens to it."""
    if not isinstance(ids, list) or len(ids) > 20 or not all(isinstance(i, str) and re.fullmatch(r"mailbox-i\d{1,7}", i) for i in ids):
        raise ValueError("not a list of mails")
    try:
        old = json.loads(BAD.read_text())
    except (OSError, ValueError):
        old = {}
    now = time.time()
    new = {**{i: now for i in ids}, **old}  # the first day counts
    BAD.write_text(json.dumps(dict(sorted(new.items(), key=lambda x: -x[1])[:300])))
