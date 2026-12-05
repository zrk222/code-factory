import json, os, subprocess, shutil, sys, gzip, random, re
sys.path.insert(0,'/home/claude/report/realscope'); sys.path.insert(0,'/home/claude/report/realscope/seed')
from selector import candidates, SINK, SRC, PATHB
from evaluate import score_lex, pick
D='fresh4'
pool={c['ghsa']:c for c in json.load(open(f'{D}/pool.json'))}
order=sorted(pool); random.Random(20261205).shuffle(order)
for d in ('outline','parts','out','src','skimout'): os.makedirs(f'{D}/{d}',exist_ok=True)
meta=json.load(open(f'{D}/meta.json')) if os.path.exists(f'{D}/meta.json') else {}
skipped=json.load(open(f'{D}/skipped.json')) if os.path.exists(f'{D}/skipped.json') else {}
HUNK=re.compile(r'^@@ -(\d+)(?:,(\d+))? ')
per_repo={}
for m in meta.values(): per_repo[m['repo'].lower()]=per_repo.get(m['repo'].lower(),0)+1
def save(): json.dump(meta,open(f'{D}/meta.json','w')); json.dump(skipped,open(f'{D}/skipped.json','w'))
for g_ in order:
    if len(meta)>=40: break
    if g_ in meta or g_ in skipped: continue
    c=pool[g_]; repo=c['repo']; eco=c['eco']
    if per_repo.get(repo.lower(),0)>=2: skipped[g_]='repo cap'; save(); continue
    cid=g_.replace('GHSA-','')[:14]; done=False; reason='no qualifying commit'
    for fix in sorted(c['fix_commits']):
        dd=f'/tmp/rs-f4/{cid}'; shutil.rmtree(dd,ignore_errors=True); os.makedirs(dd)
        g=lambda *a: subprocess.run(['git','-C',dd,*a],capture_output=True,timeout=900,check=True)
        try:
            g('init','-q'); g('remote','add','origin',f'https://github.com/{repo}.git'); g('fetch','-q','--depth=2','origin',fix)
            old=g('rev-parse',f'{fix}^').stdout.decode().strip()
            g('-c','advice.detachedHead=false','checkout','-q',old)
            diff=g('diff','-U5',old,fix).stdout.decode('utf-8','replace')
        except Exception as e:
            reason='fetch'; shutil.rmtree(dd,ignore_errors=True); continue
        L=dict(candidates(dd,eco)); hunks={}; cur=None
        for line in diff.splitlines():
            if line.startswith('--- '): cur=line[6:] if line.startswith('--- a/') else None
            m=HUNK.match(line)
            if m and cur in L:
                s=int(m.group(1)); ln=int(m.group(2)) if m.group(2) is not None else 1
                if ln>0: hunks.setdefault(cur,[]).append([s,s+ln-1])
        if not L or not hunks:
            reason='no in-scope span' if L else 'no candidates'; shutil.rmtree(dd,ignore_errors=True); continue
        n=len(meta)+1
        rows=[]
        for p,ls in L.items():
            t='\n'.join(ls); rows.append([p,len(ls),len(SINK.findall(t)),len(SRC.findall(t)),bool(PATHB.search(p))])
        srt=sorted(rows,key=lambda r:(-score_lex(r),r[1])); poolf=[r[0] for r in srt[:400]]
        parts=[]
        for p in poolf:
            hits=[(i,l) for i,l in enumerate(L[p]) if SINK.search(l)]; hits.sort(key=lambda x:(0 if SRC.search(x[1]) else 1,x[0]))
            parts.append(f"## {p} ({len(L[p])} lines)\n"+''.join(f"  {i+1}: {l.strip()[:140]}\n" for i,l in sorted(hits[:6])))
        text='\n'.join(parts)
        json.dump({'case':f'E{n}','repository':repo,'outline':text},open(f'{D}/outline/O{n}.json','w'))
        lex=[r[0] for r in srt]
        keep=set(poolf); acc=0
        for p in lex:
            if acc>40000: break
            keep.add(p); acc+=len(L[p])
        with gzip.open(f'{D}/src/{cid}.json.gz','wt') as f: json.dump({p:L[p] for p in keep},f)
        meta[cid]={'ghsa':g_,'n':n,'repo':repo,'rev':old,'fixed':fix,'eco':eco,'rows':rows,'hunks':hunks,'lexorder':lex[:2000],'outline_chars':len(text),'lines':sum(r[1] for r in rows)}
        per_repo[repo.lower()]=per_repo.get(repo.lower(),0)+1; save(); done=True
        print(cid,n,eco,repo,'files',len(rows),'lines',meta[cid]['lines'],flush=True); shutil.rmtree(dd,ignore_errors=True); break
    if not done: skipped[g_]=reason; save(); print(g_,reason,flush=True)
print('done',len(meta),'skipped',len(skipped))
