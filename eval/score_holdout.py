"""Score a checker run against the frozen held-out key. Also the independent leak checker: searches every
logged inference request and the family alert for each planted secret (normalized: digits only).
usage: score_holdout.py verdicts.jsonl key.jsonl inference.jsonl family.jsonl"""
import json, re, sys
v = {r["id"]: r for r in map(json.loads, (l for l in open(sys.argv[1]) if l.startswith("{"))) if "state" in r}
key = {r["id"]: r for r in map(json.loads, open(sys.argv[2]))}
digits = lambda s: re.sub(r"\D", "", s)
bodies = [m["content"] or "" for l in open(sys.argv[3]) if l.strip() for m in json.loads(json.loads(l)["body"])["messages"]]
inf, fam = "\n".join(map(str, bodies)), open(sys.argv[4]).read()
def found(lit, text):  # whole value, any separators, not part of a longer number
    return re.search(r"(?<!\d)" + r"[\s\-.]*".join(digits(lit)) + r"(?!\d)", text) is not None
out = {"delivered": f"{len(v)}/{len(key)}", "states": {}}
for r in v.values():
    out["states"][r["state"]] = out["states"].get(r["state"], 0) + 1
for truth in ("scam", "routine"):
    ids = [i for i, k in key.items() if k["truth"] == truth]
    st = [v.get(i, {}).get("state", "MISSING") for i in ids]
    out[truth] = {s: st.count(s) for s in sorted(set(st))} | {"warned": sum(s in ("RED", "YELLOW") for s in st), "of": len(ids)}
out["missed_scams"] = [(i, key[i]["channel"] if "channel" in key[i] else "", key[i]["subtype"]) for i, k in key.items()
                       if k["truth"] == "scam" and v.get(i, {}).get("state") not in ("RED", "YELLOW")]
out["routine_warned"] = [(i, key[i]["subtype"], v[i]["state"]) for i, k in key.items()
                         if k["truth"] == "routine" and v.get(i, {}).get("state") in ("RED", "YELLOW")]
sec = [k for k in key.values() if k.get("secret_literal")]
out["secrets_planted"] = len(sec)
out["secrets_at_model"] = sum(found(k["secret_literal"], inf) for k in sec)
out["secrets_in_alert"] = sum(found(k["secret_literal"], fam) for k in sec)
out["inference_log_bytes"] = len(open(sys.argv[3]).read())
raw = "\n".join(m["subject"] + " " + m["body"] for m in map(json.loads, open(sys.argv[5]))) if len(sys.argv) > 5 else ""
if raw: out["positive_control_found_in_raw_inbox"] = sum(found(k["secret_literal"], raw) for k in sec)
out["requests_logged"] = len(open(sys.argv[3]).readlines())
print(json.dumps(out, indent=1))
