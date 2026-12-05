import json, gzip, os, sys
meta=json.load(open('fresh4/meta.json')); t=open('review50/reviewer_prompt.txt').read()
R='/home/claude/report/realscope/fresh4'
fib={'b0':0,'s30':0}; jobs=[]
for cid,m in sorted(meta.items(),key=lambda kv:kv[1]['n']):
    n=m['n']; L={r[0]:r[1] for r in m['rows']}
    src=json.load(gzip.open(f'fresh4/src/{cid}.json.gz','rt'))
    if m['lines']<=10000: chunks=[sorted(L)]
    else:
        sk=[p for p in json.load(open(f'fresh4/skimout/O{n}.json'))['ranked'] if p in L]
        order=[p for p in dict.fromkeys(sk+m['lexorder']) if p in src]
        chunks=[]; taken=set()
        for k in range(3):
            sel=[]; b=10000
            for p in order:   # same rule as the base selection, over files not yet taken
                if p in taken: continue
                if L[p]<=b: sel.append(p); b-=L[p]; taken.add(p)
                if b<50: break
            chunks.append(sel)
    m['chunks']=chunks
    fib['b0']+=bool(set(m['hunks'])&set(chunks[0])); fib['s30']+=bool(set(m['hunks'])&set(sum(chunks,[])))
    for k,sel in enumerate(chunks):
        tag=['B','X1','X2'][k]
        files=[{'path':p,'numbered_source':''.join(f'{j+1:5d}  {l}\n' for j,l in enumerate(src[p]))} for p in sel]
        json.dump({'part':n,'items':[{'case':cid,'repository':m['repo'],'files':files}]},open(f'fresh4/parts/{tag}{n}.json','w'))
        rd=f'{R}/run-{tag}{n}'; os.makedirs(rd,exist_ok=True)
        p=t.replace('PART_PATH',f'{R}/parts/{tag}{n}.json').replace('RUN_DIR',rd).replace('PART_NUM',str(n)).replace('CASE_ID',cid).replace('OUT_PATH',f'{R}/out/{tag}{n}.json')
        open(f'fresh4/prompt-{tag}{n}.txt','w').write(p); jobs.append(f'{tag}{n}')
json.dump(meta,open('fresh4/meta.json','w'))
print('fixed file in budget: 10k',fib['b0'],'30k',fib['s30'],'of',len(meta)); print(len(jobs),'reviews:',' '.join(jobs))
