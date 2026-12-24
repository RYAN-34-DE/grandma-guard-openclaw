import json,time,urllib.request,base64,re
M="http://host.openshell.internal:18081/gmail/v1/users/me/messages"
t0=time.time(); ids=[m["id"] for m in json.load(urllib.request.urlopen(M,timeout=60))["messages"]]
raw=re.compile(r"4111 1111 1111 1111|5555-5555-5555-4444|482913|7781|000123456789|078-05-1120")
leak=0;n=0;ph=0;fail=0
for i in ids:
  try: m=json.load(urllib.request.urlopen(f"{M}/{i}",timeout=60))
  except Exception as e: fail+=1; continue
  t=json.dumps(m)
  for p in m["payload"]["parts"]:
    d=p["body"].get("data")
    if d: t+=base64.urlsafe_b64decode(d+"="*(-len(d)%4)).decode("utf-8","replace")
  n+=1; leak+=bool(raw.search(t)); ph+=bool(re.search(r"\[(CARD|SSN|ACCT|CODE)-",t))
print(json.dumps({"messages":n,"failed":fail,"with_real_secret":leak,"with_placeholder":ph,"seconds":round(time.time()-t0,1)}))
