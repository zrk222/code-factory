import json, os, re, subprocess, shutil, sys, hashlib, random
sys.path.insert(0,'/home/claude/report/realscope')
from selector import candidates
DEF=re.compile(r'^\s*(?:(?:async\s+)?def\s+(\w+)|(?:export\s+)?(?:async\s+)?function\s*\*?\s*(\w+)|func\s+(?:\([^)]*\)\s*)?(\w+)|(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)|(?:(?:public|private|protected|static|final|abstract|override|virtual|internal|async|synchronized)\s+)+[\w<>\[\],.?\s]*?\b(\w+)\s*\(|(?:public\s+|private\s+|protected\s+|static\s+)*function\s+&?(\w+)|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>|\w+\s*=>)|(\w+)\s*\([^)]*\)\s*\{\s*$|(\w+)\s*[:=]\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>))')
CTRL={'if','for','while','switch','catch','else','elif','with','foreach','return','sizeof','typeof','await'}
SKIP={'if','for','while','switch','catch','function','return','get','set','run','main','init','__init__','new','constructor','render','handle','call','apply','then'}
ind=lambda s: len(s)-len(s.lstrip())
def enclosing(L, ln, ext):
    i=ln-1; base=ind(L[i]); start=None; name=None
    for j in range(i, max(-1,i-400), -1):
        m=DEF.match(L[j])
        if m and ind(L[j])<=base:
            nm=next((g for g in m.groups() if g),None)
            if nm in CTRL: continue
            start=j; name=nm; break
    if start is None: return max(0,i-40), min(len(L)-1,i+40), None
    if ext in ('.py','.rb'):
        e=start+1; di=ind(L[start])
        while e<len(L) and (not L[e].strip() or ind(L[e])>di or (ext=='.rb' and L[e].strip()!='end' and ind(L[e])>di)): e+=1
        end=min(len(L)-1,e if ext=='.rb' else e-1)
    else:
        depth=0; seen=False; end=start
        for e in range(start,min(len(L),start+800)):
            t=re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//.*','',L[e])
            depth+=t.count('{')-t.count('}'); seen=seen or '{' in t; end=e
            if seen and depth<=0: break
    if end<i: end=min(len(L)-1,i+20)
    return start,end,name
def num(L,a,b,mark=None): return '\n'.join(f"{k+1:6d}{'>' if k+1==mark else ' '} {L[k]}" for k in range(a,b+1))

R='/home/claude/report'
mk=json.load(open(f'{R}/model-lane/key.json')); meta=json.load(open('fresh2/meta.json')); cases=json.load(open('fresh2/cases.json'))
B={};P={}
for p,m in meta.items():
    fs=json.load(open(f'fresh2/out/{p}.json'))['findings'][:5]
    fs=[x for x in fs if x.get('case')==m['case'] and x.get('path') in m['files']]
    B.setdefault(m['case'],[]); P.setdefault(m['case'],[])
    if m['chunk']==0: B[m['case']]+=fs; P[m['case']]+=fs
    else: P[m['case']]+=fs[:1]
hit=lambda c,fs: any(any(a<=int(x['line'])<=b for a,b in mk[c]['hunks'].get(x['path'],[])) for x in fs)
sel=lambda c,ch: bool(set(mk[c]['hunks'])&{p for m in meta.values() if m['case']==c and (ch is None or m['chunk']==ch) for p in m['files']})
print('fix file reviewed 10k',sum(sel(c,0) for c in cases),'50k',sum(sel(c,None) for c in cases))
print('hit cases B',sum(hit(c,B.get(c,[])) for c in cases),'P',sum(hit(c,P.get(c,[])) for c in cases),'findings B',sum(map(len,B.values())),'P',sum(map(len,P.values())))
key={}; out={}; os.makedirs('/tmp/rs-f2c',exist_ok=True)
info={m['case']:m for m in meta.values()}
for cid in cases:
    if not P.get(cid): continue
    m=info[cid]; dd=f'/tmp/rs-f2c/{cid}'; shutil.rmtree(dd,ignore_errors=True); os.makedirs(dd)
    g=lambda *a: subprocess.run(['git','-C',dd,*a],capture_output=True,timeout=900,check=True)
    g('init','-q'); g('remote','add','origin',f"https://github.com/{m['repo']}.git"); g('fetch','-q','--depth=1','origin',m['rev']); g('-c','advice.detachedHead=false','checkout','-q',m['rev'])
    files=dict(candidates(dd,m['eco']))
    for x in P[cid]:
        p=x['path']; ln=int(x['line']); L=files.get(p)
        if L is None or not 1<=ln<=len(L): continue
        sig=(cid,p,ln); iid=hashlib.sha256(('f2'+repr(sig)).encode()).hexdigest()[:12]
        if iid in key: continue
        key[iid]={'case':cid,'path':p,'line':ln,'in_hunk':any(a<=ln<=b for a,b in mk[cid]['hunks'].get(p,[])),'in_B':x in B[cid]}
        a,b,name=enclosing(L,ln,os.path.splitext(p)[1])
        body=num(L,a,b,ln) if b-a<=160 else num(L,a,min(a+5,ln-1))+'\n   ...\n'+num(L,max(a+6,ln-70),min(b,ln+70),ln)
        ctx=f"=== {p} lines {a+1}-{b+1} (enclosing function{' '+name if name else ''}) ===\n{body}"
        calls=[]
        if name and name not in SKIP and len(name)>=4:
            pat=re.compile(r'(?<![\w.])(?:\w+\.)?'+re.escape(name)+r'\s*\(')
            for q,QL in sorted(files.items()):
                for j,t2 in enumerate(QL):
                    if pat.search(t2) and not (q==p and a<=j<=b) and not DEF.match(t2):
                        calls.append((q,j))
                        if len(calls)>=3: break
                if len(calls)>=3: break
        for q,j in calls: ctx+=f"\n=== call site {q} line {j+1} ===\n"+num(files[q],max(0,j-8),min(len(files[q])-1,j+8))
        if not calls: ctx+="\n=== no call sites found by name search ==="
        out[iid]={'item':iid,'repository_case':mk[cid]['ghsa'],'file':p,'line':ln,'claimed_weakness':x['weakness'],'context':ctx}
    print(cid,len(P[cid]),flush=True); shutil.rmtree(dd,ignore_errors=True)
its=list(out.values()); random.Random(23).shuffle(its)
q=json.load(open('verify2/L1.json'))
packet={'schema':'factory.label-packet.v2','cohort':'realscope-fresh2-ctx-20261130','instructions':q['instructions'],'items':its}
os.makedirs('fresh2/ctx',exist_ok=True); json.dump(packet,open('fresh2/ctx/packet.json','w'))
for n in range(0,len(its),32): json.dump({**{k:packet[k] for k in ('schema','cohort','instructions')},'part':n//32+1,'items':its[n:n+32]},open(f'fresh2/ctx/L{n//32+1}.json','w'))
json.dump(key,open('fresh2/ctx/key.json','w'))
print('items',len(its),'parts',(len(its)+31)//32,'sha',hashlib.sha256(open('fresh2/ctx/packet.json','rb').read()).hexdigest(),'calls',sum('=== call site' in x['context'] for x in its),'in-hunk',sum(k['in_hunk'] for k in key.values()))
