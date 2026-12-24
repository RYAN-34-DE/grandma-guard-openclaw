"""Order tracker + scam verdicts (rule baseline; a real model can replace classify()).
Pure functions so they run inside the sandbox agent and in tests."""
import re

ORDER_NO = re.compile(r"(?:order\s*(?:#|number|no\.?)?\s*|#)([A-Z]{2,4}-\d{4,6})", re.I)
CARRIERS = ["Parcel Post", "Swift Freight", "USPS", "UPS", "FedEx", "DHL", "Royal Mail", "Evri"]
DELIVERY = re.compile(r"\b(parcel|package|deliver|redelivery|shipping|tracking|postage)\b", re.I)
PAY_OR_LINK = re.compile(r"(fee|pay|\$\s?\d|€\s?\d|click|<URL>|https?://|update your address|reschedule)", re.I)
SCAM = [
    ("asks for SSN, card or account", re.compile(r"(reply|send|confirm).{0,40}(ssn|social security|card number|account)", re.I)),
    ("family emergency from a new number", re.compile(r"\b(hi|hey|dear)?\s*(mum|mom|dad|grandma)\b.{0,80}(new number|friends? phone|phone.{0,20}(broken|smashed|won't|dead)|messaging from)", re.I | re.S)),
    ("account locked / expiring", re.compile(r"(locked|suspend|expire|will be close|repudate|verify your|upgrade your account)", re.I)),
    ("official-sounding money or link request", re.compile(r"(refund|rebate|fine|bill|disconnect|tax|toll|vaccinat|test was|donation|reward|points|prize|winner|won |bonus|invoice|subscription|payment).{0,160}(<URL>|https?://|click|visit|link|call)", re.I | re.S)),
    ("money transfer offer", re.compile(r"(dormant account|next of kin|beneficiary|refugee|million|oil payment|closing statement)", re.I)),
]

def find_orders(msgs):
    orders = {}
    for m in msgs:
        t = m["text"]
        o = ORDER_NO.search(t)
        if o and not PAY_OR_LINK.search(t.replace("$", "")) or (o and "order" in m["subject"].lower()):
            carrier = next((c for c in CARRIERS if c.lower() in t.lower()), "unknown")
            orders[o.group(1).upper()] = {"order": o.group(1).upper(), "carrier": carrier, "from": m["from"], "id": m["id"]}
    return orders

URGENT = re.compile(r"(urgent|immediately|within \d+ ?h|24 hours|48 h|final|act now|today|asap|suspend|locked|expire|last (chance|notice)|overdue)", re.I)

def classify(m, orders):
    t = m["text"]
    # Long mail (newsletters, lists) needs an urgency cue before link/money rules fire.
    pushy = len(t) < 600 or bool(URGENT.search(t))
    if m["id"] in {o["id"] for o in orders.values()}:
        return ("order", "real order confirmation")
    if DELIVERY.search(t):
        known = [o for o in orders.values() if o["order"] in t.upper()]
        if known:
            return ("ok", f"matches real order {known[0]['order']}")
        if PAY_OR_LINK.search(t) and pushy:
            names = ", ".join(f"{o['order']} via {o['carrier']}" for o in orders.values()) or "none"
            return ("scam", f"fake delivery: names no real order (real orders: {names}) and asks for payment/link")
    for why, rx in SCAM:
        if why in ("official-sounding money or link request", "account locked / expiring") and not pushy:
            continue
        if rx.search(t):
            return ("scam", why)
    return ("ok", "")

def family_alert(verdicts, orders):
    scams = [v for v in verdicts if v["verdict"] == "scam"]
    lines = ["GRANDMA GUARD WEEKLY", f"Real orders: {len(orders)} (" + ", ".join(f"{o['order']} {o['carrier']}" for o in orders.values()) + ")",
             f"Scams caught: {len(scams)}"]
    lines += [f"- {v['subject'][:50]} :: {v['why']}" for v in scams[:10]]
    return "\n".join(lines)
