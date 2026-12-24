"""Is the sender who they say they are? Plain code, no AI. It compares the name on a mail with the address behind it.

This runs on the host, where the whole mail can be seen. The sandbox only gets a short list of fixed sentences, and the
model gets them as facts next to the message.
"""
import html.parser, re, unicodedata

# name -> the endings of addresses that really belong to it
BRANDS = {
    "paypal": "paypal.com", "amazon": "amazon.com amazon.co.uk amazon.ca amazonses.com aboutamazon.com", "apple": "apple.com icloud.com", "microsoft": "microsoft.com live.com outlook.com office.com azure.com microsoftonline.com",
    "netflix": "netflix.com", "norton": "norton.com nortonlifelock.com gendigital.com", "mcafee": "mcafee.com", "geek squad": "geeksquad.com bestbuy.com", "best buy": "bestbuy.com",
    "walmart": "walmart.com", "costco": "costco.com", "ebay": "ebay.com", "facebook": "facebook.com facebookmail.com meta.com", "whatsapp": "whatsapp.com", "docusign": "docusign.com docusign.net",
    "zelle": "zellepay.com zelle.com", "venmo": "venmo.com", "cash app": "cash.app square.com", "coinbase": "coinbase.com",
    "bank of america": "bankofamerica.com bofa.com", "wells fargo": "wellsfargo.com", "chase": "chase.com jpmorgan.com jpmchase.com", "citibank": "citi.com citibank.com", "capital one": "capitalone.com",
    "american express": "americanexpress.com aexp.com", "discover card": "discover.com", "pnc bank": "pnc.com", "truist": "truist.com", "us bank": "usbank.com",
    "usps": "usps.com usps.gov", "postal service": "usps.com usps.gov", "fedex": "fedex.com", "ups": "ups.com", "dhl": "dhl.com",
    "social security": "ssa.gov", "medicare": "medicare.gov cms.gov hhs.gov", "irs": "irs.gov treasury.gov", "internal revenue service": "irs.gov treasury.gov", "publishers clearing house": "pch.com",
    "sunpass": "sunpass.com fdot.gov", "e-zpass": "ezpassnj.com e-zpassny.com ezpassva.com ezpassmd.com", "comcast": "comcast.com comcast.net xfinity.com", "xfinity": "comcast.com comcast.net xfinity.com",
    "verizon": "verizon.com verizon.net verizonwireless.com", "at&t": "att.com att.net", "t-mobile": "t-mobile.com", "aarp": "aarp.org",
}
FREE = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com", "icloud.com", "live.com", "msn.com", "proton.me", "protonmail.com", "mail.com", "gmx.com", "yandex.com"}
SHAPES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "|": "l", "$": "s", "@": "a"})
OFFICIAL = re.compile(r"\b(?:security|support|service|billing|account|alert|team|help|fraud|customer|notice|notification|department|dept|payment|refund|no-?reply)\w*", re.I)
named = {b: re.compile(rf"(?<![a-z0-9]){re.escape(b).replace(chr(92) + ' ', '[ _.-]?')}(?![a-z0-9])", re.I) for b in BRANDS}
for b, other in {"paypal": "pay pal", "facebook": "face book", "whatsapp": "whats app", "microsoft": "micro soft", "netflix": "net flix", "fedex": "fed ex", "bank of america": r"b ?of ?a"}.items():
    named[b] = re.compile(rf"{named[b].pattern}|(?<![a-z0-9]){other}(?![a-z0-9])", re.I)
# Chase is also a first name: "Chase Miller" is a person, "Chase", "Chase Bank" and "Chase Fraud Alert" are not.
named["chase"] = re.compile(r"(?<![a-z0-9])chase(?![a-z0-9])(?!\s+(?!(?:bank|card|credit|online|mobile|alert|fraud|security|support|service|customer|account|team|notice|notification|billing|payment|visa|freedom|sapphire|jp|j\.p)\w*\b)[a-z][a-z'-]+)", re.I)


ANY = "|".join(re.escape(b).replace("\\ ", "[ _.-]?") for b in BRANDS)
SPEAKS = re.compile(rf"\b(?:dear|your|the|our|from|with)\s+({ANY})\s+(?:account|customer|client|member|user|team|security|support|card|online|billing|membership|subscription|order|department|help)\b|"
                    rf"\b({ANY})\s+(?:security|support|billing|fraud|customer|account)\s+(?:team|department|center|service|desk|review)\b", re.I)


nice = lambda b: {'paypal': 'PayPal', 'mcafee': 'McAfee', 'docusign': 'DocuSign'}.get(b) or (b.upper() if len(b) < 5 else b.title())


def domain(value):
    at = re.findall(r"@([^\s<>,;\"'\]]+)", value)
    return at[-1].lower().strip(".") if at else ""


# Letters of other alphabets that look like ours, small and capital: "Рaypal" with a Russian P.
TWINS = str.maketrans("аеорсухіјѕԁһӏАВЕКМНОРСТУХІЈЅαοιρνκΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "aeopcyxijsdhlABEKMHOPCTYXIJSaoipvkABEZHIKMNOPTYX")


def spellings(name):
    """The ways a person can read a name: "PayPaI" with a capital i, "P.a.y.P.a.l", bold letters, "Arnazon"."""
    plain = "".join(c for c in unicodedata.normalize("NFKD", name) if unicodedata.category(c) not in ("Mn", "Cf")).translate(TWINS)
    plain = re.sub(r"(?<![A-Za-z])(?:[A-Za-z][ ._-]){3,}[A-Za-z](?![A-Za-z])", lambda m: re.sub(r"[ ._-]", "", m[0]), plain)
    tall = re.sub(r"(?<=[a-z])I(?![A-Z])", "l", plain)
    return list(dict.fromkeys([name, plain, tall, plain.translate(SHAPES), tall.translate(SHAPES), re.sub("rn", "m", tall), re.sub("(?i)vv", "w", tall)]))


def shown_hosts(name):
    """Addresses that stand in the place of the name: "service@paypal.com" <x@evil.example>."""
    return [h.lower().strip(".") for h in re.findall(r"(?:@|\b(?:www\.)?)((?:[a-z0-9-]+\.)+(?:com|gov|net|org))\b", name, re.I)]


def belongs(host, brand):
    return any(host == d or host.endswith("." + d) for d in BRANDS[brand].split())


def looks_like(host):
    """paypa1.com, paypal-help.com, amazon.com.account-check.net: a real name inside somebody else's address."""
    labels = host.split(".")
    # The part somebody registered, and names that are followed by their own ending: "amazon.com.check.net", but not "apple.news.example".
    parts = [labels[-2] if len(labels) > 1 else host] + [a for a, b in zip(labels, labels[1:-1]) if b in ("com", "gov")] + ([labels[-3]] if len(labels) > 2 and len(labels[-2]) <= 3 else [])
    parts = re.split(r"[.\-]", ".".join(parts).translate(SHAPES))
    for brand in BRANDS:
        flat = re.sub(r"[^a-z&]", "", brand)
        if len(flat) >= 5 and not belongs(host, brand) and any(p == flat or len(flat) >= 6 and p.startswith(flat) for p in parts):
            return brand
    return None


def check(sender, reply_to="", links=(), authentic=None, text=""):
    """Fixed sentences about the sender. Empty when nothing is odd, or when it is a text without an address."""
    # No real name is this long, and a very long one would take minutes. The address stands at the end.
    sender, reply_to = (v if len(v) <= 600 else v[:300] + " " + v[-300:] for v in (sender, reply_to))
    host, facts = domain(sender), []
    if not host or host == "hidden.invalid":
        return facts
    shown = re.sub(r"<[^>]*>\s*$", " ", sender) if "<" in sender else ""
    name = re.sub(r"<[^>]*>|\S+@\S+", " ", sender)
    ways = spellings(name)
    claimed = [b for b, rx in named.items() if any(rx.search(w) for w in ways) or any(belongs(h, b) for h in shown_hosts(shown))]
    real = any(belongs(host, b) for b in BRANDS)
    if claimed and not any(belongs(host, b) for b in claimed):
        facts.append(f"The name on this mail says {nice(claimed[0])}, but the address does not belong to {nice(claimed[0])}.")
    elif not real and not claimed:
        m = SPEAKS.search(text[:4000])
        if m:
            who = next(b for b, rx in named.items() if rx.fullmatch(m[1] or m[2]))
            facts.append(f"The mail speaks for {nice(who)}, but the address does not belong to {nice(who)}.")
    if looks_like(host) and not real:
        facts.append(f"The address imitates {nice(looks_like(host))}.")
    if not host.isascii() or any(label.startswith("xn--") for label in host.split(".")):
        facts.append("The address uses look-alike letters.")
    if any(looks_like(h) for h in links):
        facts.append(f"A link imitates {nice(next(looks_like(h) for h in links if looks_like(h)))}.")
    back = domain(reply_to)
    if back and back != host and back in FREE and host not in FREE:
        facts.append("Answers do not go to the sender. They go to a free mail address.")
    if host in FREE and OFFICIAL.search(name) and not re.search(r"\b(?:mom|dad)\b", name, re.I):
        facts.append("It sounds like a company or an office, but it comes from a free mail address.")
    if authentic is False:
        facts.append("Her mail service could not confirm that this mail really came from that address.")
    return facts


class Links(html.parser.HTMLParser):
    """Every link in a mail: where it goes, and the words she sees."""
    def __init__(self):
        super().__init__()
        self.all, self.open = [], None

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            m = re.match(r"\s*https?://(?:[^/?#@]*@)?([^/?#:]+)", dict(attrs).get("href") or "", re.I)
            self.open = [m[1].lower(), ""] if m else None
            if m:
                self.all.append(self.open)

    def handle_endtag(self, tag):
        if tag == "a":
            self.open = None

    def handle_data(self, data):
        if self.open:
            self.open[1] += data


def proof(m, method):
    """The results that her own mail service wrote for "dmarc" or "dkim", like {"pass"}. The first header is its own. A sender picks
    some words in that header too: a mail from dmarc=pass@evil.example puts "dmarc=pass" in a comment and in an address. So
    comments and quoted words are taken out, and a result counts only at the start of its part."""
    line = re.sub(r'"(?:[^"\\\\]|\\\\.)*"', "", str((m.get_all("Authentication-Results") or [""])[0])[:4000])
    while (shorter := re.sub(r"\([^()]*\)", "", line)) != line:
        line = shorter
    return {r[1].lower() for x in line.split(";")[1:] if (r := re.match(rf"\s*{method}\s*=\s*([a-z]+)(?=\s|$)", x, re.I))}


def facts(m, plain, page):
    """m: the original mail. Returns fixed sentences."""
    p = Links()
    try:
        p.feed(page[:500_000])
    except Exception:
        pass  # broken HTML
    text = f"{m.get('Subject', '')}\n{plain or re.sub(r'<[^>]*>', ' ', page[:50_000])}"
    hosts = [h.lower() for h in re.findall(r"https?://([^\s/?#:\"'<>]+)", plain)] + [h for h, _ in p.all]
    # Only a clear "fail" from her own mail service counts. A scammer can write a "pass" into the mail.
    out = check(str(m.get("From", "")), str(m.get("Reply-To", "")), hosts[:200], False if "fail" in proof(m, "dmarc") else None, text)
    host = domain(str(m.get("From", "")))
    for goes, seen in p.all:
        shown = re.match(r"\s*(?:https?://)?(?:www\.)?([a-z0-9.-]+\.[a-z]{2,})", seen, re.I)
        who = shown and next((b for b in BRANDS if belongs(shown[1].lower(), b)), None)
        if who and not belongs(goes, who) and not belongs(host, who):
            out.append(f"A link shows {nice(who)} but opens another site.")
            break
    if host and host == domain(str(m.get("To", ""))):  # she forwarded it to herself: look at who wrote to her
        for line in re.findall(r"(?im)^[>\s*]*From:\s*(.+@.+)$", plain)[:3]:
            out += check(line, text=text)
    return list(dict.fromkeys(out))[:4]
