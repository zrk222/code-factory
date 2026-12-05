import json, os, subprocess, shutil, sys, gzip
sys.path.insert(0,'/home/claude/report/realscope'); sys.path.insert(0,'/home/claude/report/realscope/seed')
from selector import candidates, SINK, SRC
from evaluate import score_lex, pick
D='cohortB'
src_meta=json.load(open('sepoct/meta.json'))
meta=json.load(open(f'{D}/meta.json')) if os.path.exists(f'{D}/meta.json') else {}
B=[(k,v) for k,v in src_meta.items() if v['cohort']=='B']
assert len(B)==40
for n,(cid,v) in enumerate(B,1):
    if cid in meta: continue
    dd=f'/tmp/rs-b/{cid}'; shutil.rmtree(dd,ignore_errors=True); os.makedirs(dd)
    g=lambda *a: subprocess.run(['git','-C',dd,*a],capture_output=True,timeout=900,check=True)
    g('init','-q'); g('remote','add','origin',f"https://github.com/{v['repo']}.git"); g('fetch','-q','--depth=1','origin',v['rev']); g('-c','advice.detachedHead=false','checkout','-q',v['rev'])
    L=dict(candidates(dd,v['eco']))
    rows=v['rows']; assert {r[0] for r in rows}==set(L), cid
    srt=sorted(rows,key=lambda r:(-score_lex(r),r[1])); poolf=[r[0] for r in srt[:400]]
    parts=[]
    for p in poolf:
        hits=[(i,l) for i,l in enumerate(L[p]) if SINK.search(l)]; hits.sort(key=lambda x:(0 if SRC.search(x[1]) else 1,x[0]))
        parts.append(f"## {p} ({len(L[p])} lines)\n"+''.join(f"  {i+1}: {l.strip()[:140]}\n" for i,l in sorted(hits[:6])))
    json.dump({'case':f'E{n}','repository':v['repo'],'outline':'\n'.join(parts)},open(f'{D}/outline/O{n}.json','w'))
    lex=pick(rows,10000,score_lex)
    with gzip.open(f'{D}/src/{cid}.json.gz','wt') as f: json.dump({p:L[p] for p in set(poolf)|set(lex)},f)
    meta[cid]=dict(v,n=n,lex=lex); json.dump(meta,open(f'{D}/meta.json','w'))
    print(n,cid,v['eco'],'lines',sum(r[1] for r in rows),flush=True); shutil.rmtree(dd,ignore_errors=True)
print('done',len(meta))
