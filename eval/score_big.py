import collections, json, sys
k = {m["id"]: m["kind"] for m in json.load(open(sys.argv[2]))}; t = collections.defaultdict(collections.Counter)
for r in map(json.loads, open(sys.argv[1])): t[k[r["id"]]][r["state"]] += 1
for a, c in t.items(): print(a, sum(c.values()), dict(c))
