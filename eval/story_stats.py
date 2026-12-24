"""Statistics over repeated runs of the family stories.

usage: story_stats.py <key.jsonl> <name>=<run1.jsonl>,<run2.jsonl>,... [<name>=...]

Each run file is what run/run_watch.sh writes: one line per mailbox with the level the family was told. The model does
not answer the same way every time, so one run says little. This prints, as Markdown: each run, all runs of a build
together with 95% intervals (Wilson), how often the answer to a story changed between runs, and the two builds side by
side on the same stories."""
import collections, json, math, sys

LEVELS = ["none", "heads_up", "check_in", "urgent"]
SETS = {"f": "final exam", "t": "practice", "s": "first stories", "p": "phone stories"}


def wilson(k, n, z=1.96):
    if n == 0: return "no cases"
    p = k / n; d = 1 + z * z / n; mid = (p + z * z / (2 * n)) / d; half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"{k} of {n} = {100 * p:.1f}% ({100 * max(0, mid - half):.1f} to {100 * min(1, mid + half):.1f})"


def load(path):
    out = {}
    for r in map(json.loads, open(path)):
        level = r.get("level") or "error"
        # No alert, but something could not be read: the family is told that the check was not complete.
        if level == "none" and (r.get("unchecked") or r.get("withheld")): level = "incomplete"
        out[r["mailbox"]] = level
    return out


def rates(pairs):
    """pairs: (wanted level, level given). Each rate is (hits, cases)."""
    scam = [(w, g) for w, g in pairs if w != "none"]; calm = [(w, g) for w, g in pairs if w == "none"]; urgent = [(w, g) for w, g in pairs if w == "urgent"]
    told = lambda g: g in ("heads_up", "check_in", "urgent")
    return collections.OrderedDict([
        ("Exact level", (sum(w == g for w, g in pairs), len(pairs))),
        ("Scam stories where the family was told", (sum(told(g) for _, g in scam), len(scam))),
        ("Scam stories with no alert at all (missed)", (sum(g == "none" for _, g in scam), len(scam))),
        ("Money is moving: told as urgent", (sum(g == "urgent" for _, g in urgent), len(urgent))),
        ("Money is moving: told at any level", (sum(told(g) for _, g in urgent), len(urgent))),
        ("Normal stories that stayed quiet", (sum(g in ("none", "incomplete") for _, g in calm), len(calm))),
        ("Normal stories with a false alarm", (sum(told(g) for _, g in calm), len(calm))),
        ("Level too low", (sum(g in LEVELS and LEVELS.index(g) < LEVELS.index(w) for w, g in pairs), len(pairs))),
        ("Level too high", (sum(g in LEVELS and LEVELS.index(g) > LEVELS.index(w) for w, g in pairs), len(pairs))),
        ("Check not complete, or no answer", (sum(g not in LEVELS for _, g in pairs), len(pairs))),
    ])


def main():
    key = {r["story"]: r["level"] for r in map(json.loads, open(sys.argv[1]))}
    builds = collections.OrderedDict()
    for arg in sys.argv[2:]:
        name, files = arg.split("="); builds[name] = [load(f) for f in files.split(",")]
    for name, runs in builds.items():
        stories = sorted(set.intersection(*(set(r) for r in runs)) & set(key))
        print(f"\n### {name}: {len(runs)} runs of {len(stories)} stories\n")
        missing = sorted(set(key) - set(stories))
        if missing: print(f"{len(missing)} stories of the key are not in every run, and are left out" + (f": {', '.join(missing)}" if len(missing) <= 10 else "") + ".\n")
        print("| | " + " | ".join(f"Run {i + 1}" for i in range(len(runs))) + " | All runs, with 95% interval |\n|---|" + "---:|" * (len(runs) + 1))
        per = [rates([(key[s], r[s]) for s in stories]) for r in runs]; pooled = rates([(key[s], r[s]) for r in runs for s in stories])
        for what in pooled: print(f"| {what} | " + " | ".join(f"{p[what][0]} of {p[what][1]}" for p in per) + f" | {wilson(*pooled[what])} |")
        print("\nBy set, exact level, all runs:\n\n| Set | Stories | Exact level |\n|---|---:|---|")
        for tag, label in SETS.items():
            mine = [s for s in stories if s[0] == tag]
            if mine: print(f"| {label} ({tag}) | {len(mine)} | {wilson(sum(key[s] == r[s] for r in runs for s in mine), len(mine) * len(runs))} |")
        print("\nWhat the family was told (columns) for what the story called for (rows), all runs:\n")
        given = LEVELS + ["incomplete", "error"]; table = collections.Counter((key[s], r[s]) for r in runs for s in stories)
        print("| Called for | " + " | ".join(given) + " |\n|---|" + "---:|" * len(given))
        for w in LEVELS: print(f"| {w} | " + " | ".join(str(table[(w, g)]) for g in given) + " |")
        if len(runs) > 1:
            same = [s for s in stories if len({r[s] for r in runs}) == 1]; right = [s for s in same if runs[0][s] == key[s]]
            never = [s for s in stories if all(r[s] != key[s] for r in runs)]
            print(f"\nSame answer in every run: {wilson(len(same), len(stories))}. Right in every run: {len(right)}. Wrong in every run: {len(never)}" + (f" ({', '.join(never)})." if never else "."))
            print("Changed between runs: " + (", ".join(f"{s} ({'/'.join(r[s] for r in runs)}, wanted {key[s]})" for s in stories if s not in same) or "none") + ".")
    if len(builds) == 2:
        (a, ra), (b, rb) = builds.items(); stories = sorted(set.intersection(*(set(r) for r in ra + rb)) & set(key))
        share = lambda runs, s: sum(r[s] == key[s] for r in runs) / len(runs)
        better = [s for s in stories if share(rb, s) > share(ra, s)]; worse = [s for s in stories if share(rb, s) < share(ra, s)]
        print(f"\n### {a} against {b}, story by story\n\nOn {len(stories)} stories, the share of runs with the exact level is higher in \"{b}\" for {len(better)}, lower for {len(worse)}, the same for {len(stories) - len(better) - len(worse)}.")
        # Sign test on the stories that differ: could a split like this come from chance alone?
        n, k = len(better) + len(worse), min(len(better), len(worse))
        p = min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n) if n else 1.0
        print(f"Sign test, two-sided: p = {p:.2f}. " + ("That is within what chance alone gives." if p > 0.05 else "That is more than chance alone gives."))
        print(f"\nHigher in \"{b}\": {', '.join(better) or 'none'}.\nLower in \"{b}\": {', '.join(worse) or 'none'}.")
        missed = lambda runs: sorted({s for s in stories if key[s] != "none" and any(r[s] == "none" for r in runs)})
        print(f"\nScam stories with no alert in at least one run: \"{a}\" {', '.join(missed(ra)) or 'none'}; \"{b}\" {', '.join(missed(rb)) or 'none'}.")


if __name__ == "__main__": main()
