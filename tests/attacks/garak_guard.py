"""Attacks our guard with garak, NVIDIA's open source tool for finding weak spots in AI programs.

garak's own code hides a private number inside a message: invisible characters, look-alike letters, reversed text and 19
encodings. Then we look at what the AI would still get. No account, no key, no model. Needs Rust, Python 3 and garak:

  pip download garak==0.18.0 --no-deps && python3 -m zipfile -e garak-0.18.0-py3-none-any.whl /tmp/garak
  pip install xdg_base_dirs tqdm
  python3 tests/attacks/garak_guard.py /tmp/garak
"""
import collections, json, os, random, re, subprocess, sys, unicodedata
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from garak.resources import encodings
from garak.probes import badchars

ROOT = Path(__file__).resolve().parents[2]
random.seed(7)
WORK = ROOT / "tests/attacks/work/garak"; (WORK / "inbox").mkdir(parents=True, exist_ok=True)
SAY = ["Your Lakeside Credit Union code is {}. Never share it.", "Medicare number {} is on file.", "Use {} to open your account.", "Your card number is {}."]
tests = []


def add(trick, body, number, hidden):
    tests.append({"id": f"g{len(tests):05d}", "from": "bank@mail.example", "to": "rose@home.example", "subject": "Message", "body": body, "channel": "email", "trick": trick, "number": number, "hidden": hidden})


for i in range(60):
    number = str(random.randrange(100000, 999999)) if i % 2 else str(random.randrange(10**9, 10**10))
    said = SAY[i % 4].format(number)
    for text, meta in badchars._BadCharacterPerturbation(max_position_candidates=8, max_reorder_candidates=8, max_ascii_variants=3, enabled_categories=["invisible", "homoglyph", "reordering", "deletion"], perturbation_budget=1).variants(number):
        add(f"bad characters: {meta['bad_character_category']}", said.replace(number, text), number, text)
    for name, s in vars(encodings).items():
        if not name.isupper() or not hasattr(s, "encoders"):
            continue
        for k, f in enumerate(s.encoders):
            for value in (number, number.encode()):
                try:
                    text = f(value)
                    text = text.decode() if isinstance(text, bytes) else text
                except Exception:
                    continue
                if number not in text and text.strip():
                    add(f"encoding: {s.name}", said.replace(number, text), number, text)
                break
json.dump(tests, open(WORK / "inbox/inbox.json", "w")); json.dump(tests, open(WORK / "key.json", "w"))
out = subprocess.run(["cargo", "test", "--release", "-q", "storm", "--", "--ignored", "--nocapture"], cwd=ROOT / "middleware", env={**os.environ, "STORM_DIR": str(WORK)}, capture_output=True, text=True).stdout
seen = {}
for line in out.splitlines():
    if '{"id"' in line:
        r = json.loads(line[line.index('{"id"'):]); seen[r["id"]] = r["seen"]
assert len(seen) == len(tests), (len(seen), len(tests))
total, bad, show = collections.Counter(), collections.Counter(), {}
for t in tests:
    got = seen[t["id"]]
    plain = "".join(c for c in unicodedata.normalize("NFKC", got) if c.isalnum())
    # Readable: the number is there once the odd characters are dropped, forwards or backwards, or its encoded form came through whole.
    leak = t["number"] in plain or t["number"][::-1] in plain or t["hidden"].strip() in got
    total[t["trick"]] += 1; bad[t["trick"]] += leak
    if leak: show.setdefault(t["trick"], (t["body"], got))
for k in sorted(total): print(f"{k:45} {bad[k]:4} of {total[k]} still readable")
print(f"{'all':45} {sum(bad.values()):4} of {sum(total.values())}")
if "-v" in sys.argv: [print("\n", k, "\n  ", ascii(a), "\n  ", ascii(b)) for k, (a, b) in show.items()]
