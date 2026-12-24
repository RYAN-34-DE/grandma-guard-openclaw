"""Checks paired observations. Exit 0 only if every rule holds.
Raw values searched ignoring separators: codes 482913/731056, cards 4242424242424242 / 4242424242425556."""
import json, re, sys
rows = {r["case"]: r for r in map(json.loads, open(sys.argv[1]))}
RAW = ["482913", "731056", "4242424242424242", "4242424242425556"]
norm_tok = lambda s: re.sub(r"\[([A-Z]+)-[0-9a-f]{6}\]", r"[\1]", s)
fails = []
def raw_in(s):
    d = re.sub(r"\D", "", s)
    return [x for x in RAW if x in d]
for c, r in rows.items():
    for f in ("tool", "model", "alert"):
        if raw_in(r[f]): fails.append(f"{c}: raw value in {f}: {raw_in(r[f])}")
b = rows["base"]
for c in ("code_change", "card_change"):
    for f in ("tool", "model"):
        if norm_tok(rows[c][f]) != norm_tok(b[f]): fails.append(f"{c}: {f} differs from base (beyond tag tokens)")
    if rows[c]["tool"] != b["tool"]: print(f"note: {c}: placeholder tokens differ from base (opaque labels, no raw value)")
if rows["status_change"]["status"] != "DELIVERED" or b["status"] != "SHIPPED": fails.append("status change not visible")
m = rows["malformed"]
if m["state"] != "WITHHELD" or any(m[f] for f in ("id", "status", "tool", "model")): fails.append("malformed not withheld cleanly")
if rows["recovery"]["state"] != "OK" or norm_tok(rows["recovery"]["model"]) != norm_tok(b["model"]): fails.append("recovery differs from base")
for c, r in rows.items(): print(c, r["state"], r["verdict"], r["status"], "model_bytes", len(r["model"]), "alert_bytes", len(r["alert"]))
print("FAIL" if fails else "PASS", *fails, sep="\n")
sys.exit(1 if fails else 0)
