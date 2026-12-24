"""usage: score_watch.py <results.jsonl> <key.jsonl>"""
import collections, json, sys
k = {r["story"]: r for r in map(json.loads, open(sys.argv[2]))}; t = collections.Counter(); sch = [0, 0]
for r in map(json.loads, open(sys.argv[1])):
    if r["level"] == "none" and (r["unchecked"] or r["withheld"]): r["level"] = "incomplete"
    w = k[r["mailbox"]]; t[(w["level"], r["level"])] += 1
    if w["level"] != "none" and r["level"] != "none": sch[1] += 1; sch[0] += w["scheme"] == r["scheme"]
    if w["level"] != r["level"] or r["unchecked"] or r["withheld"]: print(r["mailbox"], "want", w["level"], w["scheme"], "got", r["level"], r["scheme"], r["because"], "scams", r["scams_found"], "gaps", r["unchecked"], r["withheld"], "|", w["why"][:110])
for want in ("none", "heads_up", "check_in", "urgent"): print(want, {g: t[(want, g)] for g in ("none", "incomplete", "heads_up", "check_in", "urgent")})
print("scheme right", sch)
