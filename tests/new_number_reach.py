import json, re, sys, glob, collections
sys.path[:0] = ["image/agent"]
import watch
keys = {}
for k in ("tests/stories/key.jsonl", "tests/stories/final_stories_key.jsonl", "tests/stories/exam_stories_key.jsonl"):
    for r in map(json.loads, open(k)): keys[r["story"]] = r
n = collections.Counter()
for f in ("tests/stories/stories.jsonl", "tests/stories/final_stories.jsonl", "tests/stories/exam_stories.jsonl", "tests/stories/phone_stories.jsonl"):
    for s in map(json.loads, open(f)):
        talks = collections.defaultdict(list)
        for m in s["messages"]:
            talks[m["to"] if m["folder"] == "sent" else m["from"]].append(m)
        for who, ms in talks.items():
            got = [m for m in ms if m["folder"] != "sent"]
            if any(watch.NEW_NUMBER(m["subject"] + "\n" + m["body"]) for m in got):
                k = keys.get(s["story"], {})
                n[(f.split("/")[-1], s["story"], k.get("level"), who, any(m["folder"] == "sent" for m in ms))] += 1
                print(s["story"], k.get("level"), who, "replied" if any(m["folder"] == "sent" for m in ms) else "", "|", k.get("why", "")[:110])
                for m in got:
                    if watch.NEW_NUMBER(m["subject"] + "\n" + m["body"]): print("     ", m["body"][:160].replace("\n", " "))
