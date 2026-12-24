import sys, collections
sys.path.insert(0, "/opt/agent")
import watch
for s in sys.argv[1:]:
    ms, w = watch.mailbox(s); talks = collections.defaultdict(list)
    for m in ms: talks[m["who"]].append(m)
    for who, t in talks.items():
        got = [m for m in t if not m["sent"]]
        hit = [watch.NEW_NUMBER(m["subject"] + "\n" + m["body"]) for m in got]
        print(s, "| who:", who, "| channel:", t[0]["channel"], "| known:", t[0].get("known"), "| sent:", [m["sent"] for m in t], "| rule words match:", hit, "| first text:", repr(got[0]["body"][:110]) if got else "")
