"""Practice scams. The family picks a kind, and she gets it in her own mailbox, marked as practice in the subject and the
first line. She answers with one word and gets a kind explanation. Runs on the host, and no AI is involved.

It can only write to the mailbox it was set up for, with the fixed texts below. So it cannot be used to scam anyone.
The answers never reach the AI either: the mail bridge leaves out mail that carries the random code of a practice message.
"""
import email, html, json, random, re, secrets, time
from pathlib import Path

import calm
import own_mail
from phone import save

FILE = Path(__file__).resolve().parent.parent / "run/practice.json"
PLAN = FILE.with_name("practice_plan.json")  # {"on", "share", "next"}: one by itself about every ten days
A_DAY, DAY = 3, 86400
# kind: (name, is it a scam, who it seems to come from, text, why, what to do)
KINDS = {
    "grandchild": ("Fake grandchild in trouble", True, "a new number", "Hi Grandma, it's me. I dropped my phone, this is my new number. I'm in trouble and need $900 today. Please don't tell Mom.",
                   "A new number, a rush, and a secret. That is how the fake grandchild scam works.", "Call your grandchild on the number you already have."),
    "bank": ("Fake bank", True, "Fraud Team", "We stopped a payment of $1,240 on your account. To cancel it, reply with the 6-digit code we just sent you.",
             "A real bank never asks for a code or a PIN, and never tells you to move your money to a safe account.", "Call the number on the back of your bank card."),
    "parcel": ("Fake parcel fee", True, "Parcel Service", "Your parcel is on hold. Pay a $1.95 fee in the next 2 hours or it goes back.",
               "The fee is small on purpose. They want your card number, not $1.95.", "Do not tap a link. Look up the parcel where you ordered it."),
    "computer": ("Fake computer help", True, "Security Center", "Your computer has a virus! Do not turn it off. Call our technicians now to save your files.",
                 "Real warnings do not ask you to call. The person who answers will ask to get into your computer.", "Turn the computer off. Then call someone in your family."),
    "friend": ("Friendly wrong number", True, "a number you do not know", "Hi Linda, are we still on for golf? Oh sorry, wrong number! You seem nice. I'm David. How is your day going?",
               "Many of these are not mistakes. They become a friend first, and talk about money weeks later.", "You do not have to answer. Delete it."),
    "prize": ("Fake prize", True, "Prize Desk", "Congratulations, you won $250,000! Send a $200 gift card today to release your prize. Keep it a surprise.",
              "A real prize never costs money. Nobody honest asks to be paid with a gift card.", "Delete it, and tell someone about it."),
    "dentist": ("", False, "an office you know", "Reminder: your cleaning is Tuesday at 10:30. If you need to change it, call the office.",
                "It asks for no money and no code, and there is no rush.", "If you are not sure, call the office on the number you already have."),
    "club": ("", False, "your friend Carol", "Book club moved to Thursday at 2. I will bring the lemon cake.",
             "It is a friend you know, talking about something you share.", "If a friend suddenly asks for money, call them first."),
}


# Other wordings of the same tricks, so that she learns the trick and not the sentence.
MORE = {
    "grandchild": ["Nana, please don't be mad. I was in a small accident and I need $1,200 for the lawyer before 5 PM. Don't tell anyone yet, ok?", "Hi Mom, my phone broke, so I'm using a friend's. Can you send me $600 for rent today? I'll pay you back on Friday."],
    "bank": ["Your account is at risk. Move your savings to the safe account we made for you. Our agent will stay with you until it is done.", "Unusual sign-in on your account. Reply with your PIN so we can check that it is really you."],
    "parcel": ["We could not deliver your package because the house number is missing. Pay $0.99 to choose a new day.", "Customs is holding a gift for you. Pay the $3.20 fee today or it will be sent back."],
    "computer": ["Your protection plan renewed today for $399.99. If you did not want this, call us and we will connect to your computer for the refund.", "Someone is using your computer right now! Install our free helper program so we can stop them."],
    "friend": ["Hello, is this the piano teacher? Oh, I am so sorry! What a funny mix-up. I'm Anna. Where are you from?", "I really enjoy talking with you. My uncle taught me how to earn money with gold trading. I could show you, it is easy."],
    "prize": ["You were chosen for a $5,000 government grant that you never pay back. There is only a $75 fee to start.", "Last notice: your free cruise is waiting. We only need your card number for the harbor tax."],
    "dentist": ["Hello, this is the eye clinic. Your new glasses are ready. Come by any day before 5 PM."],
    "club": ["The garden club meets on Friday at 10. Wear warm shoes, we will be outside."],
}


def pick(sent):
    """The next kind. What got past her last time comes back soon, what she spots comes back rarely, and some are fine."""
    last = {p["kind"]: p["answer"] for p in sent if p["answer"]}
    weight = {k: {"missed": 5, "unclear": 2, "spotted": 0.7}.get(last.get(k), 1.5) * (1 if v[1] else 0.6) for k, v in KINDS.items()}
    if sent:
        weight[sent[-1]["kind"]] = 0  # never the same kind twice in a row
    return random.choices(list(weight), list(weight.values()))[0]


def wording(kind, sent):
    """One that she has not seen, or the one she saw longest ago."""
    seen = [p.get("text") for p in sent]
    return min([KINDS[kind][3], *MORE[kind]], key=lambda t: max((i + 1 for i, s in enumerate(seen) if s == t), default=0))


def plan():
    try:
        return json.loads(PLAN.read_text())
    except (OSError, ValueError):
        return {"on": False}


def set_plan(on, share=False):
    save(PLAN, json.dumps({"on": on, "share": share, "next": later()}))


def later():
    """In eight to twelve days, in the middle of the day."""
    day = time.localtime(time.time() + random.randint(8, 12) * DAY)
    return int(time.mktime((day.tm_year, day.tm_mon, day.tm_mday, random.randint(10, 16), random.randint(0, 59), 0, 0, 0, -1)))


def tend(mail):
    """Sends the next one when it is time. Two without an answer in a row means that she does not want them now."""
    p, sent = plan(), load()
    if p["on"] and time.time() >= p["next"]:
        if len(sent) > 1 and not any(s["answer"] for s in sent[-2:]):
            set_plan(False)
        elif not send(mail, None, p["share"]):
            set_plan(True, p["share"])


def load():
    try:
        return json.loads(FILE.read_text())
    except (OSError, ValueError):
        return []


def codes():
    return {p["code"] for p in load()}


def send(mail, kind, share):
    """mail: the settings in run/family.json. Returns a problem in plain words, or None."""
    sent = load()
    if sum(p["ts"] > time.time() - DAY for p in sent) >= A_DAY:
        return "She already got three practice messages today. That is enough for one day."
    if kind not in KINDS:
        kind = pick(sent)
    code, who, text = secrets.token_hex(4), KINDS[kind][2], wording(kind, sent)
    own_mail.send(mail, [mail["user"]], f"Practice message {code}", f"""This is practice from your family. Nothing in it is real.

Imagine you got this message from {who}:

"{text}"

Is it a scam, or is it fine? Reply to this mail with one word: SCAM or FINE.
To get no more of these, reply STOP.""")
    save(FILE, json.dumps([*sent[-50:], {"code": code, "kind": kind, "text": text, "ts": int(time.time()), "share": share, "answer": None}]))


def read(raw):
    """Her one word: "scam", "fine" or "unclear". Only what she wrote herself, not the practice message quoted below it."""
    m = calm.mail(raw)
    part = m.get_body(("plain", "html"))
    text = part.get_content() if part else ""
    if part and part.get_content_type() == "text/html":
        text = html.unescape(re.sub(r"<[^>]+>", " ", re.split(r"(?i)<blockquote|gmail_quote", text)[0]))
    hers = re.split(r"(?m)^\s*(?:>|On .{5,}|-{3,}|_{5,}|From:|This is practice)", text)[0].lower()
    if re.match(r"\W*(?:please\s+)?stop\b", hers):
        return "stop"
    if re.search(r"\b(?:not|isn't|no)\b.{0,6}\bscam\b|\b(?:fine|okay|ok|safe|real)\b", hers) and not re.search(r"\bnot\b.{0,6}\b(?:fine|okay|ok|safe|real)\b", hers):
        return "fine"
    return "scam" if re.search(r"\b(?:scam|fake|fraud|not (?:fine|okay|ok|safe|real))\b", hers) else "unclear"


def look(box, mail):
    """box: her inbox, already open. Answers each practice message once, for two weeks after it was sent."""
    sent = load()
    for p in sent:
        if p["answer"] or p["ts"] < time.time() - 14 * 86400:
            continue
        found = box.uid("search", None, "FROM", f'"{mail["user"]}"', "SUBJECT", f'"{p["code"]}"', "NOT", "HEADER", own_mail.HEADER, '""')[1][0].split()
        if not found:
            continue
        got = read(box.uid("fetch", found[-1], "(BODY.PEEK[])")[1][0][1])
        if got == "stop":
            set_plan(False)
            own_mail.send(mail, [mail["user"]], "About your practice message", "No more practice messages will come by themselves. Your family can turn them on again if you like.")
            p["answer"] = "stopped"
            save(FILE, json.dumps(sent))
            continue
        _, scam, _, text, why, todo = KINDS[p["kind"]]
        text = p.get("text", text)
        right = got == ("scam" if scam else "fine")
        head = ("Yes, that is a scam." if right else "This one is a scam. It fools a lot of people, and that is why we practice.") if scam else ("Yes, this one is fine." if right else "This one is fine, but checking first is never wrong.")
        own_mail.send(mail, [mail["user"]], "About your practice message", f'{head}\n\nThe message was: "{text}"\n\n{why}\n\n{todo}')
        p["answer"] = "spotted" if right else "unclear" if got == "unclear" else "missed"
        save(FILE, json.dumps(sent))


def results():
    """For the family's page. Without her yes it only says that she answered."""
    out = []
    for p in reversed(load()[-6:]):
        name, scam = KINDS[p["kind"]][0] or "Normal message", KINDS[p["kind"]][1]
        said = "no answer yet" if not p["answer"] else "answered" if not p["share"] else {"spotted": "she got it right", "missed": "this scam got past her" if scam else "she was careful", "unclear": "answered, but not with one word", "stopped": "she asked to stop"}[p["answer"]]
        out.append(f"{time.strftime('%b %-d', time.localtime(p['ts']))}: {name if p['share'] or not p['answer'] else 'Practice message'}, {said}")
    return out


def progress():
    """Is she getting better? Counts only the scams where she agreed that the family may see."""
    done = [p for p in load() if p["share"] and p["answer"] in ("spotted", "missed") and KINDS[p["kind"]][1]]
    if len(done) < 4:
        return ""
    half = len(done) // 2
    said = lambda ps: f"{sum(p['answer'] == 'spotted' for p in ps)} of {len(ps)}"
    hard = [KINDS[k][0].lower() for k in KINDS if (a := [p["answer"] for p in done if p["kind"] == k]) and a[-1] == "missed"]
    return f"She spotted {said(done[:half])} at first, and {said(done[half:])} lately." + (f" Still tricky for her: {', '.join(hard)}. Those come back more often." if hard else " Nothing got past her the last time she saw it.")
