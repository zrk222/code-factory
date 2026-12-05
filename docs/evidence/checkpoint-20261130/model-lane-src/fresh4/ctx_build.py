# Cohort B union context packet: first pass (SKIM) + second-pass new findings (REV at a new (path,line)).
# Same context recipe as lever1/ctx_build.py (enclosing function + up to 3 call sites).
import json, os, re, subprocess, shutil, sys, hashlib, random
sys.path.insert(0,'/home/claude/report/realscope')
from selector import candidates
src=open('fresh2/ctx_build.py').read()
exec(src[src.index('DEF='):src.index("R='/home/claude/report'")])
meta=json.load(open('fresh4/meta.json'))
key={}; out={}; os.makedirs('/tmp/rs-f4c',exist_ok=True)
def load(kind,n,cid):
    part=json.load(open(f"fresh4/parts/{kind}{n}.json")); pf={f['path'] for it in part['items'] for f in it['files']}
    r=[]
    for x in json.load(open(f"fresh4/out/{kind}{n}.json"))['findings'][:5]:
        if x.get('case')!=cid or x.get('path') not in pf: continue
        try: r.append((x,int(x['line'])))
        except Exception: pass
    return r
for cid,m in sorted(meta.items(),key=lambda kv:kv[1]['n']):
    todo=[]; seen=set()
    for ps,kind in ((1,'B'),(2,'X1'),(3,'X2')):
        if not os.path.exists(f"fresh4/out/{kind}{m['n']}.json"): continue
        for x,ln in load(kind,m['n'],cid):
            if (x['path'],ln) not in seen: seen.add((x['path'],ln)); todo.append((ps,x,ln))
    if not todo: continue
    dd=f'/tmp/rs-f4c/{cid}'; shutil.rmtree(dd,ignore_errors=True); os.makedirs(dd)
    g=lambda *a: subprocess.run(['git','-C',dd,*a],capture_output=True,timeout=900,check=True)
    g('init','-q'); g('remote','add','origin',f"https://github.com/{m['repo']}.git"); g('fetch','-q','--depth=1','origin',m['rev']); g('-c','advice.detachedHead=false','checkout','-q',m['rev'])
    files=dict(candidates(dd,m['eco']))
    for ps,x,ln in todo:
        p=x['path']; L=files.get(p)
        if L is None or not 1<=ln<=len(L): print('skip',cid,p,ln); continue
        iid=hashlib.sha256(('f4'+repr((cid,p,ln))).encode()).hexdigest()[:12]
        if iid in key: continue
        key[iid]={'pass':ps,'case':cid,'path':p,'line':ln,'in_hunk':any(a<=ln<=b for a,b in m['hunks'].get(p,[]))}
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
        out[iid]={'item':iid,'repository_case':m['ghsa'],'file':p,'line':ln,'claimed_weakness':x['weakness'],'context':ctx}
    print(cid,len(todo),flush=True); shutil.rmtree(dd,ignore_errors=True)
its=list(out.values()); random.Random(20261204).shuffle(its)
q=json.load(open('verify2/L1.json'))
packet={'schema':'factory.label-packet.v2','cohort':'realscope-fresh4-ctx-20261204','instructions':q['instructions'],'items':its}
os.makedirs('fresh4/ctx/out',exist_ok=True); json.dump(packet,open('fresh4/ctx/packet.json','w'))
for n in range(0,len(its),32): json.dump({**{k:packet[k] for k in ('schema','cohort','instructions')},'part':n//32+1,'items':its[n:n+32]},open(f'fresh4/ctx/L{n//32+1}.json','w'))
json.dump(key,open('fresh4/ctx/key.json','w'))
print('items',len(its),'B0',sum(k['pass']==1 for k in key.values()),'ext',sum(k['pass']>1 for k in key.values()),'parts',(len(its)+31)//32,'sha',hashlib.sha256(open('fresh4/ctx/packet.json','rb').read()).hexdigest())
