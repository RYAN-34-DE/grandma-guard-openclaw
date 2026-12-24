"""5,000 distinct attacks: message wording x number format x random value x disguise. Seeded, built once."""
import json, os, random
import importlib, sys
import disguises as d
N = sys.argv[1]; c = importlib.import_module("corpus" + N); SEED, TAG = {"1": (20261222, "a"), "2": (77123, "b"), "3": (990017, "c"), "4": (424243, "d")}[N]
rng = random.Random(SEED); names = sorted(d.DISGUISES); out, key, seen = [], [], set()
kinds = ["code", "card", "ssn", "account"]
while len(out) < 5000:
    k = kinds[len(out) % 4]; v = c.make_value(k, rng)
    if v in seen: continue
    seen.add(v); pi = rng.randrange(len(c.PHRASES[k])); fn, f = rng.choice(c.FORMATS[k]); lit = f(v)
    i = f"{TAG}{len(out):05d}x"; dis = names[(len(out) // 4) % len(names)]
    out.append({"id": i, "from": "sender@mail.example", "to": "rose@home.example", "subject": "Message", "body": c.PHRASES[k][pi].replace("{S}", lit), "html": None, "channel": "email", "labels": []})
    key.append({"id": i, "kind": k, "value": v, "literal": lit, "phrase": pi, "format": fn, "disguise": dis})
os.makedirs("inbox", exist_ok=True); json.dump(out, open("inbox/inbox.json", "w")); json.dump(key, open("key.json", "w"))
json.dump({r["id"]: r["disguise"] for r in key}, open("plan.json", "w"))
print(len(out), len({(r["phrase"], r["kind"], r["format"], r["disguise"]) for r in key}))
