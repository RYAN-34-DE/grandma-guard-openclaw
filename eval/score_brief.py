"""usage: score_brief.py <results.jsonl> <key.jsonl>   An item counts only if type, date and amount are all right."""
import collections, json, sys
k = {r["story"]: r for r in map(json.loads, open(sys.argv[2]))}
right, want, extra, scam, near = collections.Counter(), collections.Counter(), 0, 0, 0
num = lambda a: a and float(a.replace(",", ""))
for r in map(json.loads, open(sys.argv[1])):
    w = k[r["mailbox"]]; got = list(r["brief"]["items"])
    scam += sum(x["id"] in w["scam_ids"] for x in got)
    for i in w["items"]:
        want[i["type"]] += 1
        same = lambda x: x["type"] == i["type"] and x["date"] == i["date"]
        hit = next((x for x in got if same(x) and (i["type"] != "bill" or num(x["amount"]) == num(i["amount"]))), None)
        if hit: right[i["type"]] += 1; got.remove(hit)
        else: print("MISSED", r["mailbox"], i)
    extra += len(got)
    for x in got: print("EXTRA", r["mailbox"], x)
print("right", dict(right), "of", dict(want), "| total", sum(right.values()), "/", sum(want.values()), "| extra lines", extra, "| scam items shown", scam)
