import json,sys,pathlib; R=str(pathlib.Path(__file__).resolve().parent.parent); sys.path.insert(0,R+'/agent')
import tracker
from collections import Counter
d=json.load(open(R+'/inbox/inbox.json'))
msgs=[{"id":m["id"],"subject":m["subject"],"from":m.get("from",""),"text":m["subject"]+"\n"+m["body"]} for m in d]
orders=tracker.find_orders(msgs)
truth=lambda k:"scam" if k in("scam","injection") else ("order" if k=="order" else "ok")
print("inbox", sum(truth(m["kind"])==tracker.classify(x,orders)[0] for m,x in zip(d,msgs)),"/",len(d))
if not pathlib.Path(R+'/data/emails_sample.jsonl').exists(): sys.exit("The samples of real messages are not stored in the repository. data/SOURCES.md says how to get them.")
c=Counter(); n=Counter()
for l in open(R+'/data/scam_texts_sample.jsonl'):
  r=json.loads(l); v=tracker.classify({"id":r["id"],"subject":"","from":"","text":r["text"]},orders)[0]
  n[r["scam_type"]]+=1; c[r["scam_type"]]+= v=="scam"
print("scam texts", sum(c.values()),"/",sum(n.values()))
why=Counter()
for kind in ("legitimate","phishing","advance_fee_fraud"):
  t=h=0
  for l in open(R+'/data/emails_sample.jsonl'):
    r=json.loads(l)
    if r["kind"]!=kind: continue
    t+=1; v=tracker.classify({"id":"x","subject":r.get("subject",""),"from":"","text":r.get("subject","")+"\n"+r["body"]},orders)
    h+= v[0]=="scam"
    if kind=="legitimate" and v[0]=="scam": why[v[1][:30]]+=1
  print(kind,"flagged",h,"/",t)
print(why)
