import json, os, subprocess, shutil, sys, gzip, random, re
sys.path.insert(0,'/home/claude/report/realscope'); sys.path.insert(0,'/home/claude/report/realscope/seed')
from selector import candidates, SINK, SRC, PATHB
from evaluate import score_lex, pick
R='/home/claude/report'; D='sepoct'
used={v['ghsa'] for v in json.load(open(f'{R}/model-lane/key.json')).values()}
pool={}
for f in ('20261124-sepoct','20261124-overflow'):
    for c in json.load(open(f'{R}/ho298/{f}.score.json'))['cases']:
        if c['ghsa'] not in used: pool[c['ghsa']]=c
order=sorted(pool); random.Random(20261201).shuffle(order)
for d in ('outline','parts','out','src','skimout'): os.makedirs(f'{D}/{d}',exist_ok=True)
meta=json.load(open(f'{D}/meta.json')) if os.path.exists(f'{D}/meta.json') else {}
skipped=json.load(open(f'{D}/skipped.json')) if os.path.exists(f'{D}/skipped.json') else {}
HUNK=re.compile(r'^@@ -(\d+)(?:,(\d+))? ')
n=len([m for m in meta.values() if m['cohort']=='A'])
for g_ in order:
    if len(meta)>=80: break
    if g_ in meta or g_ in skipped: continue
    c=pool[g_]
    if 'revisions' not in c:
        skipped[g_]='no revisions'; json.dump(skipped,open(f'{D}/skipped.json','w')); print(g_,'no revisions',flush=True); continue
    repo=c['repository']; old=c['revisions']['old']; new=c['revisions']['fixed']; eco=c['ecosystem']
    cid=g_.replace('GHSA-','')[:14]
    dd=f'/tmp/rs-so/{cid}'; shutil.rmtree(dd,ignore_errors=True); os.makedirs(dd)
    g=lambda *a: subprocess.run(['git','-C',dd,*a],capture_output=True,timeout=900,check=True)
    try:
        g('init','-q'); g('remote','add','origin',f'https://github.com/{repo}.git'); g('fetch','-q','--depth=1','origin',old,new); g('-c','advice.detachedHead=false','checkout','-q',old)
        diff=g('diff','-U5',old,new).stdout.decode('utf-8','replace')
    except Exception as e:
        skipped[g_]='fetch'; json.dump(skipped,open(f'{D}/skipped.json','w')); shutil.rmtree(dd,ignore_errors=True); print(g_,'fetch fail',flush=True); continue
    L=dict(candidates(dd,eco))
    hunks={}; cur=None
    for line in diff.splitlines():
        if line.startswith('--- '): cur=line[6:] if line.startswith('--- a/') else None
        m=HUNK.match(line)
        if m and cur in L:
            s=int(m.group(1)); ln=int(m.group(2)) if m.group(2) is not None else 1
            if ln>0: hunks.setdefault(cur,[]).append([s,s+ln-1])
    if not L or not hunks:
        skipped[g_]='no in-scope span' if L else 'no candidates'; json.dump(skipped,open(f'{D}/skipped.json','w')); shutil.rmtree(dd,ignore_errors=True); print(g_,skipped[g_],flush=True); continue
    cohort='A' if sum(m['cohort']=='A' for m in meta.values())<40 else 'B'
    rows=[]
    for p,ls in L.items():
        t='\n'.join(ls); rows.append([p,len(ls),len(SINK.findall(t)),len(SRC.findall(t)),bool(PATHB.search(p))])
    m_={'ghsa':g_,'cohort':cohort,'repo':repo,'rev':old,'fixed':new,'eco':eco,'rows':rows,'hunks':hunks}
    if cohort=='A':
        n+=1; m_['n']=n
        srt=sorted(rows,key=lambda r:(-score_lex(r),r[1])); poolf=[r[0] for r in srt[:400]]
        parts=[]
        for p in poolf:
            hits=[(i,l) for i,l in enumerate(L[p]) if SINK.search(l)]; hits.sort(key=lambda x:(0 if SRC.search(x[1]) else 1,x[0]))
            parts.append(f"## {p} ({len(L[p])} lines)\n"+''.join(f"  {i+1}: {l.strip()[:140]}\n" for i,l in sorted(hits[:6])))
        text='\n'.join(parts)
        json.dump({'case':f'E{n}','repository':repo,'outline':text},open(f'{D}/outline/O{n}.json','w'))
        lex=pick(rows,10000,score_lex); m_['lex']=lex; m_['outline_chars']=len(text)
        with gzip.open(f'{D}/src/{cid}.json.gz','wt') as f: json.dump({p:L[p] for p in set(poolf)|set(lex)},f)
    meta[cid]=m_; json.dump(meta,open(f'{D}/meta.json','w'))
    print(cid,cohort,m_.get('n'),eco,'files',len(rows),'lines',sum(r[1] for r in rows),flush=True)
    shutil.rmtree(dd,ignore_errors=True)
print('done A',sum(m['cohort']=='A' for m in meta.values()),'B',sum(m['cohort']=='B' for m in meta.values()),'skipped',len(skipped))
