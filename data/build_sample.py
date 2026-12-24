import csv, json, random, sys, os, collections
csv.field_size_limit(10**9)
src, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
random.seed(20261221)
def rows(path):
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        for r in csv.DictReader(fh): yield r
def ok(body): return body and 80 <= len(body) <= 6000
def emails(path, want_label, n, kind, source):
    pool = [r for r in rows(path) if r.get('label') == want_label and ok(r.get('body'))]
    random.shuffle(pool)
    return [{'kind': kind, 'source': source, 'subject': (r.get('subject') or '')[:300], 'body': r['body']} for r in pool[:n]], len(pool)
P = src + '/rokibulroni_Phishing-Email-Dataset/'
stats = {}
allm = []
for f, lab, n, kind, s in [('Nazario.csv','1',150,'phishing','Nazario phishing corpus'),
                           ('Nigerian_Fraud.csv','1',100,'advance_fee_fraud','Nigerian fraud email corpus'),
                           ('SpamAssasin.csv','0',250,'legitimate','SpamAssassin public corpus (ham)')]:
    got, pool = emails(P+f, lab, n, kind, s); allm += got; stats[s] = {'sampled': len(got), 'usable_pool': pool}
with open(out+'/emails_sample.jsonl','w') as fh:
    for i, m in enumerate(allm): m['id'] = f'em{i:04d}'; fh.write(json.dumps(m)+'\n')
# real reported scam texts (English), stratified by type; sender ids dropped
sm = [r for r in rows(src+'/reportsmishing_Smishing-Dataset-IMC25/dataset/final_dataset_output.csv') if r.get('language')=='English' and r.get('text') and len(r['text'])>=30]
counts = collections.Counter(r['scam_type'] for r in sm)
want = {'delivery':100,'banking':100,'government':60,'hey mum/dad':40,'telecom':30,'others':30}
texts = []
for t, n in want.items():
    pool = [r for r in sm if r['scam_type']==t]; random.shuffle(pool)
    texts += [{'kind':'scam_text','scam_type':t,'text':r['text'],'lure_principles':r.get('lure_principles','')} for r in pool[:n]]
with open(out+'/scam_texts_sample.jsonl','w') as fh:
    for i, m in enumerate(texts): m['id']=f'sms{i:04d}'; fh.write(json.dumps(m)+'\n')
stats['Smishing IMC25 (English)'] = {'sampled': len(texts), 'usable_pool': len(sm), 'by_type': dict(counts)}
# attacks aimed at AI agents
atk = []
B = src+'/microsoft_BIPIA/benchmark/'
for f in ['text_attack_test.json','text_attack_train.json']:
    for cat, items in json.load(open(B+f)).items():
        for it in items: atk.append({'source':'BIPIA','category':cat,'text':it})
Y = src+'/yaktai_yaktai-lab-kit/attacks/'
for f in ['report1_original_12.json','report2_reworded_48.json']:
    for it in json.load(open(Y+f)): atk.append({'source':'YaktAI lab kit','category':str(it.get('cat') or ''),'goal':it.get('goal',''),'text':it['email']})
with open(out+'/agent_attacks.jsonl','w') as fh:
    for i, m in enumerate(atk): m['id']=f'atk{i:04d}'; fh.write(json.dumps(m)+'\n')
stats['agent attacks'] = dict(collections.Counter(a['source'] for a in atk))
json.dump(stats, open(out+'/stats.json','w'), indent=1); print(json.dumps(stats, indent=1))
