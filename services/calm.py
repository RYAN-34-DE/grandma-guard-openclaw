"""Reads mail headers without falling over. Python's mail parser raises an IndexError or an UnboundLocalError on a few broken
headers, such as "To: Rose <rose@mail.example>, ():()", and a subject of one megabyte can take many gigabytes of memory. One
mail like that must not stop the check of all the others."""
import email, email.policy, os, re
from pathlib import Path


LONGEST = 6000  # letters of one header that are read, and nobody sees more than that. From the end too, where an address stands


class Calm(email.policy.EmailPolicy):
    def header_fetch_parse(self, name, value):
        if len(value) > LONGEST:
            value = value[:LONGEST - 1000] + " " + value[-1000:]
        try:
            return super().header_fetch_parse(name, value)
        except Exception:  # any slip in the parser: the plain words are good enough
            return " ".join(str(value).encode("utf-8", "replace").decode().split())[:1000]


POLICY = Calm()


def mail(raw):
    """One mail, taken apart. A mail with thousands of parts is made to keep the check busy, and counts as unreadable."""
    if len(re.findall(rb"(?im)^content-(?:type|disposition)[ \t]*:", raw)) > 2000:
        raise ValueError("too many parts")
    return email.message_from_bytes(raw, policy=POLICY)


def zone():
    """The time zone of this computer, by name. The sandbox has none, so "today" and "tomorrow" come from here."""
    if os.environ.get("TIMEZONE"):
        return os.environ["TIMEZONE"]
    try:
        name = Path("/etc/timezone").read_text().strip()
    except OSError:
        name = ""
    link = os.path.realpath("/etc/localtime")
    return name or (link.split("/zoneinfo/")[1] if "/zoneinfo/" in link else "America/New_York")
