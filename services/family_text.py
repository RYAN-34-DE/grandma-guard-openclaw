"""Runs outside the sandbox, on the family's side. Turns the four fixed choices in an alert into plain sentences.
OpenShell refuses any alert that is not exactly these choices (middleware/src/guard.rs, family_alert), so no text from a
message, a scammer or a hijacked AI can reach the family."""

import datetime
import json

AGAIN = {"incomplete": 7, "heads_up": 7, "check_in": 3, "urgent": 1}  # days before the same alert is repeated
WHAT = {"bank_or_government": "someone pretending to be her bank or the government", "tech_support": "someone pretending to be computer support",
        "investment": "someone pushing a fake investment", "romance": "an online friend or sweetheart who is after her money",
        "family_emergency": "someone pretending to be a relative in trouble", "prize": "someone promising a prize that costs money to claim",
        "delivery": "a fake delivery company", "marketplace": "a fake buyer or seller", "job": "a fake job offer",
        "charity": "a fake charity", "other": "a scammer"}
REMOTE = "Ask her to turn the computer off until someone you trust has checked it."


# Goes below an urgent or "please talk to her" alert, in the mail only. From the FTC (consumer.ftc.gov, "What to do if you
# were scammed"), AARP ("Victims in denial") and Scamwatch.
PAID = """IF SHE ALREADY PAID. Act today, the first hours matter most.
- Bank transfer or Zelle: call the bank and ask them to reverse it.
- Gift cards: keep the cards and the receipt. Call the number on the card, say she was tricked, and ask for the money back.
- Credit or debit card: call the number on the back of her card and dispute the charge.
- Wire (Western Union, MoneyGram): call the company and ask them to reverse it.
- Bitcoin: call the exchange or the company that runs the machine, and say it was fraud.
- Cash in the mail: call the US Postal Inspection Service at 877-876-2455. They may be able to stop the package.
- She gave her Social Security number: follow the steps at IdentityTheft.gov.
- Someone was in her computer: turn it off, have it checked, and change her passwords from another device.
Later, somebody may offer to get the money back for a fee. That is a scam too."""
BELIEVE = """IF SHE DOES NOT BELIEVE YOU
- Do not blame her or argue. Say "I'm worried about you", not "How could you?"
- Ask questions and let her find the answer: "Has he ever said yes to a video call?" "Why gift cards?" "Why must it be a secret?"
- Bring in someone she trusts: her bank, a doctor, someone from church, or a police officer.
- Look up the story together. Other people have been told the same one.
- AARP's free helpline talks with families too: 877-908-3360."""


# What this kind of scammer usually does next, so the family knows what to listen for. From the FTC's and the FBI's
# descriptions of each scam (consumer.ftc.gov/scams, ic3.gov).
NEXT = {
    "bank_or_government": "They will say her money is in danger and must be moved to a \"safe\" account, or ask her to read out a code. They may tell her to lie to the bank teller. A real bank or office never does any of this.",
    "tech_support": "They will ask her to install a program so they can \"fix\" the computer, then open her bank page. Later they often claim they refunded too much and want the difference back in gift cards or cash.",
    "investment": "First she will see fake profits and may even get a small payout. Then they push her to put in much more, and a \"tax\" or \"fee\" appears when she wants her money back.",
    "romance": "They will always have a reason not to meet or show their face. Then comes an emergency: a hospital bill, a flight, customs. They will ask her to keep it from the family.",
    "family_emergency": "They will call or write in a hurry, crying or with a bad line, and beg her not to tell anyone. A \"lawyer\" or \"officer\" may take over and ask for cash, gift cards or a courier pickup. Ask for your family word, or hang up and call the relative yourself.",
    "prize": "They will ask for a fee or tax before the prize can be paid, and then another one. A real prize never costs money.",
    "delivery": "The link leads to a page that asks for her card number for a tiny fee. The card is then used for much more.",
    "marketplace": "They will send too much money or a fake payment notice and ask her to send the difference back, or to pay outside the shop's own system.",
    "job": "They will send a check to deposit and ask her to pass most of it on. The check bounces days later, and the money she sent is gone.",
    "charity": "They will press for a gift right now, by gift card, cash or bank transfer. A real charity takes a check and gives her time.",
}


def help_text(a):
    """Below the alert, in the mail only."""
    if a["level"] == "incomplete":
        return ""
    then = f"\n\nWHAT THEY USUALLY TRY NEXT\n{NEXT[a['scheme']]}" if a["scheme"] in NEXT else ""
    return then + (f"\n\n{PAID}\n\n{BELIEVE}" if a["level"] in ("urgent", "check_in") else "")


def render(a):
    level, reason, who = a["level"], a["reason"], WHAT[a["scheme"]]
    if level == "incomplete":
        return "We could not check all of her messages today. No scam was found in the rest. A quick hello would be a good idea."
    if level == "urgent":
        t = [f"Call her now. She is dealing with {who}, and money may be leaving.",
             "Ask her to stop and not send anything else. Then call her bank together, using the number on the back of her card, and ask them to stop or reverse the payment. The first hours matter most.",
             "If money was sent, report it to the FBI today at ic3.gov. The National Elder Fraud Hotline helps families too: 833-372-8311, weekdays 10 AM to 6 PM Eastern."]
    elif level == "heads_up" and reason == "asked_to_call":
        t = [f"Good to know: {who} is trying to get her on the phone.",
             "We cannot see phone calls. Ask her if anyone new has called, and tell her to hang up if they do.",
             "If she is worried, call the company together using the number on her card or bill, never one from a message."]
    elif level == "heads_up":
        # No phone number and no call was seen. The message itself broke a fixed rule: it carried instructions written
        # for a program that reads her mail, which no honest sender has a reason to write.
        t = [f"Good to know: {who} wrote to her, and the message was built to get past a program like this one.",
             "We have not seen her answer it, and we have not seen money leave. Ask her not to reply, click, call or pay.",
             "If she is worried, call the company together using the number on her card or bill, never one from a message."]
    elif reason == "spoke_by_phone":
        t = [f"Please talk to her today. It looks like she has spoken on the phone with {who}.",
             "We have not seen money leave. Ask her what they wanted, and to hang up if they call again. She should not send money, read out codes or let anyone into her computer."]
    elif reason == "money_after_contact":
        t = ["Please ask her about a recent payment. Money left her account around the time a scammer wrote to her.",
             "It may be perfectly normal, and she has not answered the scammer. Just make sure the payment was her own idea."]
    else:
        t = [f"Please talk to her today. She has been answering {who}.",
             "We have not seen money leave. Ask her not to send money, codes or gift cards, and to stop replying."]
        if reason == "remote_access":
            t.append(REMOTE)
    if a["partial"]:
        t.append("A few of her messages could not be checked.")
    t.append("Be kind about it. These people do this for a living, and it can happen to anyone.")
    return " ".join(t)


ANSWERS = {
    "scam": "This looks like a scam. Do not reply, click, call or pay. If you already did, call your family now.",
    "not_sure": "I am not sure about this one. Do not click, call or pay until someone in your family has looked at it. If it says it is from your bank or a company, call them with the number on your card or your bill."}


def reply(a, memory):
    """The answer to a message she forwarded to herself, or None if she already has it."""
    when = datetime.datetime.fromisoformat(a["time"])
    text = ANSWERS[a["answer"]]
    done = memory.read_text().split() if memory.exists() else []
    if a["time"] in done:
        return None
    memory.write_text("\n".join([*done[-200:], a["time"]]))
    return f"About the message you sent yourself on {when:%A}:\n\n{text}"


def week(w, alerts, memory, today):
    """The Sunday note, or None if one went out in the last days. Whether the week was quiet is decided here, from the
    alerts this side already sent, so the AI cannot call a bad week quiet."""
    n, unchecked, day = w["scams"], w["unchecked"], datetime.date.fromisoformat(today)
    if type(n) is not int or type(unchecked) is not bool:
        raise ValueError("not a week")
    ago = lambda d: (day - datetime.date.fromisoformat(d)).days
    if memory.exists() and 0 <= ago(memory.read_text()) < 6:
        return None
    try:
        last = json.loads(alerts.read_text())
        worried = last["level"] != "incomplete" and ago(last["day"]) <= 7
    except (OSError, ValueError, KeyError):
        worried = False
    came = "We found no scams in her messages this week." if n == 0 else f"We found {n} scam{'s' if n > 1 else ''} in her messages this week."
    if worried:
        t = ["This was not a quiet week.", came, "Please look at the message we sent you about it, and ask her how things are now."]
    else:
        t = ["" if unchecked else "A quiet week.", came, "We saw no sign that she went along with any." if n else ""]
    if unchecked:
        t.append("Some of her messages could not be checked, so please ask her if anything felt odd.")
    memory.write_text(today)
    return " ".join(x for x in [*t, "We cannot hear phone calls, so a call from you is still the best check."] if x)


def is_news(a, memory, today):
    """The check runs every hour. The family hears at once when things get worse or a new kind of scam appears, and is
    reminded only now and then while nothing changes."""
    rank = list(AGAIN)
    try:
        last = json.loads(memory.read_text())
    except (OSError, ValueError):
        last = None
    if last:
        days = (datetime.date.fromisoformat(today) - datetime.date.fromisoformat(last["day"])).days
        worse = rank.index(a["level"]) > rank.index(last["level"]) or a["level"] == last["level"] and a["scheme"] not in last["schemes"]
        if not worse and 0 <= days < AGAIN[a["level"]]:
            return False
    schemes = sorted({a["scheme"], *(last["schemes"] if last and last["level"] == a["level"] else [])})
    memory.write_text(json.dumps({"day": today, "level": a["level"], "schemes": schemes}))
    return True
