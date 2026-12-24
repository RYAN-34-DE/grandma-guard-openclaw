"""The host's check on the brief. The brief comes out of the sandbox, so a hijacked agent could write anything in it.
Only lines in the exact form that brief.py writes are kept, and only with the name and address of someone who really wrote
to her. The host reads those from her mailbox itself, so a made-up "Bank Fraud Team call 850.555.0199" is dropped.
The calendar line is left out, because the calendar is still a test service."""
import re

DAY = r"(?:Mon|Tues|Wednes|Thurs|Fri|Satur|Sun)day, (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{1,2}"
WHEN = rf"(?:No date yet|{DAY}(?:, \d{{1,2}}:\d\d [AP]M)?)"
PHONES = "a text from a number (?:on your family's list|that is not on your family's list)"
FIXED = (
    "First: someone you have been writing to looks like a scammer. Do not send any money or codes, and talk to your family today.",
    "Nothing is coming up.", "Appointments", "Bills", "Deliveries", "Your family has been told.",
    "Some messages could not be checked, so this list may be missing something.",
    "A message like that has been opened. If you clicked a link in it and typed in a password or a card number, tell your family today.")
FORMS = [re.compile(x) for x in (
    rf"Good morning\. Today is {DAY}\.",
    r"\d{1,3} senders? looked like a scam and (?:was|were) left out\. Do not pay, call or reply to a message you did not expect\.")]


ITEM = re.compile(rf"- {WHEN}: (?:(?:Doctor|Dentist|Vet|Hair|Car|Home Repair), )?(.+?)(?:, \$[\d,]{{1,9}}(?:\.\d\d)?)?(?: \(paid automatically\))?")


def sender(header):
    """A From header as brief.py writes it: the name in letters only, with the real domain next to it."""
    at = re.findall(r"[^\s<>,;\"']+@([^\s<>,;\"']+)", header)
    if not at or not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", at[-1].lower()):
        return None
    name = " ".join(re.sub(r"[^A-Za-z&' -]", " ", re.sub(r"<.*|\S+@\S+", " ", header)).split())[:30]
    return f"{name} ({at[-1].lower()})" if name else at[-1].lower()


def clean(text, senders):
    """senders: the From headers in her inbox. Returns the lines that may be shown. An empty answer means that the run did
    not produce a brief."""
    real = {sender(x) for x in senders}
    def ok(x):
        item = ITEM.fullmatch(x)
        return x in FIXED or any(f.fullmatch(x) for f in FORMS) or item and (item[1] in real or re.fullmatch(PHONES, item[1]))
    kept = [x for x in (y.strip() for y in text.splitlines()) if ok(x)]
    return kept if any(x.startswith("Good morning.") for x in kept) else []
