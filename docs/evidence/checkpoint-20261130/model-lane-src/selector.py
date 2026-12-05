import re, os
EXT={'npm':('.js','.ts','.mjs','.cjs','.jsx','.tsx','.vue'),'PyPI':('.py',),'Go':('.go',),'Packagist':('.php',),'Maven':('.java',),'RubyGems':('.rb',),'NuGet':('.cs',),'crates.io':('.rs',)}
BAD=re.compile(r'(^|/)(test|tests|spec|specs|__tests__|__mocks__|e2e|fixtures?|testdata|docs?|examples?|samples?|vendor|node_modules|dist|build|third_party|migrations?|locales?|i18n|benchmarks?)(/|$)|\.(test|spec|min|d|stories)\.|_test\.|\.generated\.|_pb2?\.|\.pb\.go$',re.I)
SINK=re.compile(r'\b(exec|execSync|spawn|system|popen|Popen|subprocess|shell_exec|passthru|proc_open|eval|innerHTML|outerHTML|dangerouslySetInnerHTML|v-html|document\.write|render_template_string|mark_safe|Markup|html_safe|template\.HTML|unserialize|pickle|yaml\.load|ObjectInputStream|readObject|query|execute|rawQuery|sendFile|send_file|readFile|writeFile|createReadStream|createWriteStream|open|join|resolve|Join|Paths\.get|File|include|require_once|redirect|urlopen|Get|fetch|axios|InsecureSkipVerify|rejectUnauthorized|verify|extractall|ZipFile|ZipInputStream|unzip|tar|sanitize|escape|serialize|deserialize|setHeader|Header|html|Write|write|copy|rename|remove|unlink|mkdir|chmod|symlink|realpath|normalize|decode|parse|render|template|url|path|filename|upload|download)\b')
SRC=re.compile(r'(\breq\.|\brequest\.|\bparams\b|\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)|getParameter|FormValue|r\.URL|c\.Param|\bctx\.|\bargv\b|\bheaders?\b|\bbody\b|\bquery\b|upload|filename|input|user)',re.I)
PATHB=re.compile(r'(route|handler|controller|api|view|server|endpoint|upload|download|file|render|template|auth|admin|serve|http|web|sanit|escape|url|path|archive|zip|tar|extract)',re.I)
def candidates(root, eco):
    out=[]
    for r,dirs,fs in os.walk(root):
        dirs[:]=[x for x in dirs if x!='.git']
        for f in fs:
            fp=os.path.join(r,f); p=os.path.relpath(fp,root)
            if not p.endswith(EXT.get(eco,())) or BAD.search(p): continue
            try: t=open(fp,errors='replace').read()
            except OSError: continue
            L=t.split('\n')
            if 5<=len(L)<=3000: out.append((p,L))
    return out
def whole_file(cands, budget):
    sc=[]
    for p,L in cands:
        t='\n'.join(L); s=len(SINK.findall(t))*2+len(SRC.findall(t))
        sc.append(((s/max(len(L),50))*100+(15 if PATHB.search(p) else 0), p, len(L)))
    sc.sort(key=lambda x:(-x[0],x[2])); sel=[]; b=budget
    for s,p,n in sc:
        if n<=b: sel.append((p,1,n)); b-=n
        if b<50: break
    return sel
def windows(cands, budget, radius=30):
    wins=[]
    for p,L in cands:
        pb=8 if PATHB.search(p) else 0
        hits=[i for i,l in enumerate(L) if SINK.search(l)]
        if not hits: continue
        src=[1 if SRC.search(l) else 0 for l in L]
        # merge hits into windows
        cur=None
        for i in hits:
            a,b=max(0,i-radius),min(len(L)-1,i+radius)
            if cur and a<=cur[1]: cur[1]=b; cur[2]+=1
            else:
                if cur: wins.append(cur)
                cur=[a,b,1,p,pb]
        if cur: wins.append(cur)
        for w in wins:
            if w[3]==p and len(w)==5: w.append(sum(src[w[0]:w[1]+1]))
    scored=[]
    for a,b,k,p,pb,sc in wins:
        n=b-a+1
        scored.append(((k*2+sc)/n*60+pb, p, a+1, b+1))
    # add source density
    scored.sort(key=lambda x:-x[0]); sel=[]; used=0
    for s,p,a,b in scored:
        n=b-a+1
        if used+n>budget: continue
        sel.append((p,a,b)); used+=n
        if budget-used<20: break
    return sel
def covers(sel, hunks):
    for p,a,b in sel:
        for x,y in hunks.get(p,[]):
            if a<=y and x<=b: return True
    return False
