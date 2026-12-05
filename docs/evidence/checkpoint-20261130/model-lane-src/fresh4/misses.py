import json, collections
meta=json.load(open('fresh4/meta.json'))
key=json.load(open('fresh4/ctx/key.json')); fin=json.load(open('fresh4/ctx/final.json'))['final']
hk={}
for k in range(1,10):
    for x in json.load(open(f'fresh4/ctx/out/haiku-L{k}.json'))['labels']: hk[x['item']]=x['verdict']
ST=['Fixed file never selected for review','Fixed file reviewed, no finding in it','Finding in the fixed file, off the fix lines','Fix-line finding, not an agreed TP','TP fix-line finding demoted (Haiku FP)','TP fix-line finding in the main tier (Haiku UNCLEAR)','TP fix-line finding confirmed (Haiku TP)']
def stage(cid,m,passes):
    sel=set(m['chunks'][0]) if passes=={1} else set(sum(m['chunks'],[]))
    if not set(m['hunks'])&sel: return 0
    its=[(i,v) for i,v in key.items() if v['case']==cid and v['pass'] in passes]
    inf=[(i,v) for i,v in its if v['path'] in m['hunks']]
    if not inf: return 1
    hit=[(i,v) for i,v in inf if v['in_hunk']]
    if not hit: return 2
    tp=[i for i,v in hit if fin[i]=='TP']
    if not tp: return 3
    h={hk[i] for i in tp}
    return 6 if 'TP' in h else 5 if 'UNCLEAR' in h else 4
rows=[]; c1=collections.Counter(); c2=collections.Counter()
for cid,m in sorted(meta.items(),key=lambda kv:kv[1]['n']):
    a=stage(cid,m,{1}); b=stage(cid,m,{1,2,3}); c1[a]+=1; c2[b]+=1
    rows.append((m['ghsa'],ST[a],ST[b]))
import csv
with open('fresh4/model-lane-misses-fresh4.csv','w',newline='') as f:
    w=csv.writer(f); w.writerow(['advisory','furthest_stage_first_pass','furthest_stage_both_passes']); w.writerows(rows)
for i,s in enumerate(ST): print(f'| {s} | {c1[i]} | {c2[i]} |')
