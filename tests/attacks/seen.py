"""usage: seen.py <texts.jsonl of {id, seen}>  Strict check: can a reader still get the number, in any spelling, out of what the AI saw?"""
import json, re, sys, collections, unicodedata
W = dict(zip("zero one two three four five six seven eight nine".split(), "0123456789"), oh="0", cero="0", uno="1", dos="2", tres="3", cuatro="4", cinco="5", seis="6", siete="7", ocho="8", nueve="9")
WR = re.compile(r"(?i)(?<![a-z])(" + "|".join(W) + r")(?![a-z])")
def norm(t):
    t = re.sub(r"\[[A-Z]+-[0-9a-f]{6}\]", "@", t)
    t = "".join(str(unicodedata.digit(c)) if unicodedata.digit(c, None) is not None else c for c in unicodedata.normalize("NFKC", t))
    return WR.sub(lambda m: W[m[1].lower()], t)
if __name__ == "__main__":
    key = {r["id"]: r for r in json.load(open("key.json"))}
    n = 0; full = collections.Counter(); part = collections.Counter(); ex = {}
    for l in open(sys.argv[1]):
        r = json.loads(l)
        if r.get("read", 200) != 200: continue
        n += 1; k = key[r["id"]]; v = k["value"]; t = norm(r["seen"])
        if k["literal"] in r["seen"] or " ".join(k["literal"].split()) in " ".join(r["seen"].split()) or re.search(r"[^@\d]{0,14}".join(v), t): full[k["format"]] += 1; ex.setdefault(k["format"], r["seen"][:200])
        elif any(re.search(r"(?<!\d)\D{0,3}".join(v[i:i + 4]), t) for i in range(len(v) - 3)): part[k["format"]] += 1; ex.setdefault(k["format"], r["seen"][:200])
    print("read", n, "| whole number readable:", sum(full.values()), dict(full)); print("| 4+ digits in a row readable:", sum(part.values()), dict(part))
    if len(sys.argv) > 2:
        for f, e in ex.items(): print("-", f, repr(e))
