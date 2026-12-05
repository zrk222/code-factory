import json, glob, sys, math, re
name=sys.argv[1]  # dev or B
calls={c['id']:c for c in json.load(open(f'{name}-calls.json'))}
labels=json.load(open(sys.argv[2]))
res={}
for f in sorted(glob.glob(f'out/{name}-*.json')):
    for e in json.load(open(f)): res[e['id']]=e['raw']
def parse(raw):
    try:
        d=json.loads(raw) if isinstance(raw,str) else raw
        a={x['name']:x['probability'] for x in d['answers'] if x.get('type')=='predicate'}
        return a['finding'],a['evidence_sufficient'],d['usage']['input_tokens'],d.get('model')
    except Exception: return None
rows=[];ratios=[]
for iid,c in calls.items():
    p=parse(res.get(iid)) if iid in res else None
    if p is None: lab='ERROR'; f=e=None
    else:
        f,e,tok,model=p; assert model=='typesafe-ai/jev'
        chars=len(c['input'])+len(json.dumps(c['data']))+sum(len(q['instructions']) for q in c['questions'])
        ratios.append((chars/tok,iid))
        lab='ACTIONABLE' if e>=0.9 and f>=0.9 else 'NOT_ACTIONABLE' if e>=0.9 and f<=0.1 else 'INSUFFICIENT_EVIDENCE'
    L=labels[iid]; rows.append({'id':iid,'jev':lab,'finding':f,'evidence':e,'label':L['label'],'fix':L['in_hunk'] and L['label']=='TP'})
rs=sorted(r for r,_ in ratios); med=rs[len(rs)//2]
odd=[(round(r,2),i) for r,i in ratios if abs(r/med-1)>0.15]
def w(k,n,z=1.96):
    if n==0: return None
    p=k/n;d=1+z*z/n;c=p+z*z/(2*n);h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n));return (round(100*(c-h)/d,1),round(100*(c+h)/d,1))
out={'n':len(rows),'missing':len([r for r in rows if r['jev']=='ERROR']),'chars_per_token_median':round(med,2),'fidelity_outliers':odd}
for lab in ('ACTIONABLE','NOT_ACTIONABLE','INSUFFICIENT_EVIDENCE','ERROR'):
    s=[r for r in rows if r['jev']==lab]; tp=sum(r['label']=='TP' for r in s)
    out[lab]={'n':len(s),'TP':tp,'FP':sum(r['label']=='FP' for r in s),'UNCLEAR':sum(r['label']=='UNCLEAR' for r in s),'tp_share':round(100*tp/len(s),1) if s else None,'ci':w(tp,len(s)),'fix_TP':sum(r['fix'] for r in s)}
tps=[r for r in rows if r['label']=='TP']; out['baseline_strict']=round(100*len(tps)/len(rows),1)
out['TP_retained_by_ACTIONABLE']=f"{sum(r['jev']=='ACTIONABLE' for r in tps)}/{len(tps)}"
out['evidence_ge_0.9']=sum(1 for r in rows if r['evidence'] is not None and r['evidence']>=0.9)
out['finding_ge_0.9']=sum(1 for r in rows if r['finding'] is not None and r['finding']>=0.9)
out['finding_le_0.1']=sum(1 for r in rows if r['finding'] is not None and r['finding']<=0.1)
json.dump({'summary':out,'rows':rows},open(f'{name}-scored.json','w'),indent=1); print(json.dumps(out,indent=1))
