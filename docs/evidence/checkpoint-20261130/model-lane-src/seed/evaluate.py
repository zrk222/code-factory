import json, sys, math
def score_lex(r): p,n,sk,sr,pb=r; return (sk*2+sr)/max(n,50)*100+(15 if pb else 0)
def pick(rows, budget, key):
    sc=sorted(rows,key=lambda r:(-key(r),r[1])); sel=[]; b=budget
    for r in sc:
        if r[1]<=b: sel.append(r[0]); b-=r[1]
        if b<50: break
    return sel
def fixsel(v,sel): return bool(set(sel)&set(v['hunks']))
def variants(v):
    A={p:len(x) for p,x in v['alerts'].items()}
    dirs={p.rsplit('/',1)[0] if '/' in p else '' for p in A}
    out={}
    out['lex']=lambda r: score_lex(r)
    out['seed_first']=lambda r: (1000+A[r[0]]) if r[0] in A else score_lex(r)
    for w in (10,25,50):
        out[f'boost{w}']=lambda r,w=w: score_lex(r)+w*min(A.get(r[0],0),3)
    out['seed+dir']=lambda r: score_lex(r)+(25 if r[0] in A else 0)+(8 if (r[0].rsplit('/',1)[0] if '/' in r[0] else '') in dirs else 0)
    return out
def run(f, budgets=(10000,20000)):
    d={k:v for k,v in json.load(open(f)).items() if 'error' not in v and v['rows']}
    tot={}
    for v in d.values():
        for name,fn in variants(v).items():
            for b in budgets:
                tot[(name,b)]=tot.get((name,b),0)+fixsel(v,pick(v['rows'],b,fn))
    print(f, 'cases',len(d), 'fix file alerted', sum(bool(set(v['alerts'])&set(v['hunks'])) for v in d.values()),
          'fix file is a candidate', sum(bool({r[0] for r in v['rows']}&set(v['hunks'])) for v in d.values()))
    for (n,b),k in sorted(tot.items(),key=lambda x:(x[0][1],-x[1])): print(f'  {n:12s} {b:6d} {k}')
if __name__=='__main__': run(sys.argv[1])
