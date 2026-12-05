import json, gzip, sys
sys.path.insert(0,'seed'); from evaluate import score_lex
meta=json.load(open('cohortB/meta.json'))
for cid,m in meta.items():
    pass
    n=m['n']; L={r[0]:r[1] for r in m['rows']}
    lo=[r[0] for r in sorted(m['rows'],key=lambda r:(-score_lex(r),r[1]))]
    if sum(L.values())<=10000: rk=[]  # router rule 1: review every file
    else:
        try: rk=[p for p in json.load(open(f'cohortB/skimout/O{n}.json'))['ranked'] if p in L]
        except Exception as e: print('missing skim',n); continue
    sel=[]; b=10000
    for p in dict.fromkeys(rk+lo):
        if L[p]<=b: sel.append(p); b-=L[p]
        if b<50: break
    src=json.load(gzip.open(f'cohortB/src/{cid}.json.gz','rt'))
    miss=[p for p in sel if p not in src]
    if miss: print(cid,'missing source for',len(miss)); sel=[p for p in sel if p in src]
    files=[{'path':p,'numbered_source':''.join(f'{k+1:5d}  {l}\n' for k,l in enumerate(src[p]))} for p in sel]
    json.dump({'part':n,'items':[{'case':cid,'repository':m['repo'],'files':files}]},open(f'cohortB/parts/SKIM{n}.json','w'))
    m['skim']=sel
json.dump(meta,open('cohortB/meta.json','w'))
print('skim fix in budget',sum(bool(set(m['hunks'])&set(m.get('skim',[]))) for m in meta.values()),'lex',sum(bool(set(m['hunks'])&set(m['lex'])) for m in meta.values()))
for cid,m in meta.items():
    p=json.load(open(f"cohortB/parts/SKIM{m['n']}.json")); p['items'][0]['files']=list(reversed(p['items'][0]['files']))
    json.dump(p,open(f"cohortB/parts/REV{m['n']}.json",'w'))
