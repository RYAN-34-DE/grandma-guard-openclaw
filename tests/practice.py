"""Practice that learns, without mail or network: python3 tests/practice.py"""
import collections, json, sys, tempfile, time
from email.message import EmailMessage
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "services"))
import own_mail, practice as p

d = Path(tempfile.mkdtemp()); p.FILE, p.PLAN = d / "practice.json", d / "plan.json"
out = []; own_mail.send = lambda c, to, subject, text: out.append((to, subject, text))
her = {"user": "rose@home.example"}

old = [{"code": "x", "kind": k, "ts": 0, "share": True, "answer": a} for k, a in (("bank", "missed"), ("parcel", "spotted"), ("prize", "spotted"), ("computer", "spotted"), ("friend", "spotted"), ("grandchild", "spotted"))]
n = collections.Counter(p.pick(old) for _ in range(6000))
print("picked in 6,000 tries:", dict(n.most_common()))
assert n["bank"] > 3 * n["parcel"] and n["grandchild"] == 0 and n["club"] > 0

p.DAY = 0  # the limit of three a day is not tested here
seen = []
for _ in range(3):
    assert p.send(her, "bank", True) is None; seen.append(out[-1][2])
assert len(set(seen)) == 3 and all("STOP" in t and "practice from your family" in t for t in seen) and all(o[0] == [her["user"]] for o in out)
print("ok: three bank messages in three wordings, only to her")

def mail(text):
    m = EmailMessage(); m["Subject"] = "Re: x"; m.set_content(text + "\n\nOn Tue, Rose wrote:\n> Reply SCAM or FINE. To get no more of these, reply STOP."); return m.as_bytes()
for text, want in (("SCAM", "scam"), ("fine", "fine"), ("STOP", "stop"), ("Please stop", "stop"), ("It is a scam, stop them", "scam"), ("hm", "unclear")):
    assert p.read(mail(text)) == want, (text, p.read(mail(text)))
print("ok: SCAM, FINE and STOP are understood")

p.DAY = 86400; p.set_plan(True, True); plan = p.plan(); days = (plan["next"] - time.time()) / 86400
assert 6.5 < days < 13; n = len(out); p.tend(her); assert len(out) == n
p.save(p.FILE, json.dumps(old)); p.save(p.PLAN, json.dumps({**plan, "next": 1})); p.tend(her); assert len(out) == n + 1 and p.plan()["next"] > time.time()
p.tend(her); assert len(out) == n + 1
p.save(p.FILE, json.dumps([{**x, "answer": None} for x in old])); p.save(p.PLAN, json.dumps({**plan, "next": 1})); p.tend(her); assert len(out) == n + 1 and not p.plan()["on"]
print("ok: one comes when it is time, and it stops after two without an answer")
p.save(p.FILE, json.dumps([{**x, "answer": a} for x, a in zip(old, ["missed", "missed", "spotted", "spotted", "spotted", "spotted"])])); print(p.progress())
p.save(p.FILE, json.dumps([{**x, "share": False} for x in old])); assert p.progress() == ""
print("ok: no progress is shown without her yes")
