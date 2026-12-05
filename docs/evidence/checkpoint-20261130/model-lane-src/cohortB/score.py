import json, math
D='cohortB/ctx'; SHA='2beb16ad1d35161503c4776ac1ef86179d2cbb31dcc723b61e4151fd1def4a13'; NP=9
key=json.load(open(f'{D}/key.json')); lab={}; conf_bad=0
for r in ('haiku','opus','fable'):
    lab[r]={}
    for k in range(1,NP+1):
        items={i['item'] for i in json.load(open(f'{D}/L{k}.json'))['items']}
        o=json.load(open(f'{D}/out/{r}-L{k}.json')); assert o.get('packet_sha256')==SHA,(r,k)
        got=[x['item'] for x in o['labels']]; assert sorted(got)==sorted(items),(r,k)
        rs=[x['reason'] for x in o['labels']]; assert len(set(rs))==len(rs),(r,k,'dup')
        for x in o['labels']:
            assert x['verdict'] in ('TP','FP','UNCLEAR'),(r,k,x['verdict'])
            conf_bad+=x.get('confidence') not in ('high','low')
            lab[r][x['item']]=x['verdict']
fin={i:(lab['opus'][i] if lab['opus'][i]==lab['fable'][i] else 'UNCLEAR') for i in key}
agree=sum(lab['opus'][i]==lab['fable'][i] for i in key)
def w(k,n,z=1.96):
    p=k/n;d=1+z*z/n;c=p+z*z/(2*n);h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n));return (round(100*(c-h)/d,1),round(100*(c+h)/d,1))
items=[(v['pass'],v['case'],v['in_hunk'],fin[i],lab['haiku'][i]) for i,v in key.items()]
def P(s):
    n=len(s); tp=sum(x[3]=='TP' for x in s); fp=sum(x[3]=='FP' for x in s)
    return {'n':n,'TP':tp,'FP':fp,'UNCLEAR':n-tp-fp,'strict':round(100*tp/n,1),'strict_ci':w(tp,n),'decided':round(100*tp/max(1,tp+fp),1)}
first=[x for x in items if x[0]==1]; new=[x for x in items if x[0]==2]
main=[x for x in items if x[4]!='FP']; conf=[x for x in items if x[4]=='TP']
fix=[x for x in items if x[2] and x[3]=='TP']
res={'opus_fable_agree':f'{agree}/{len(items)}','confidence_out_of_spec':conf_bad,
 'hit_cases_first':len({x[1] for x in first if x[2]}),'hit_cases_union':len({x[1] for x in items if x[2]}),
 'tp_fix_cases_first':len({x[1] for x in first if x[2] and x[3]=='TP'}),'tp_fix_cases_union':len({x[1] for x in fix}),
 'FIRST_ALL':P(first),'NEW':P(new),'UNION_ALL':P(items),'UNION_MAIN':P(main),'UNION_CONFIRMED':P(conf),'FIRST_MAIN':P([x for x in first if x[4]!='FP']),
 'tp_fix_union':len(fix),'MAIN_keeps_fix':sum(x[4]!='FP' for x in fix),'CONF_keeps_fix':sum(x[4]=='TP' for x in fix),
 'haiku_FP_demoted':len(items)-len(main),'demoted_TP':sum(x[4]=='FP' and x[3]=='TP' for x in items)}
res['B1']=res['hit_cases_union']>=res['hit_cases_first']+3
res['B2']=res['NEW']['strict']>=50
res['B3']=(len(fix)-res['MAIN_keeps_fix'])<=max(1,len(fix)//10) and res['UNION_MAIN']['strict']>=res['FIRST_ALL']['strict']-3
json.dump({'result':res,'final':fin},open(f'{D}/final.json','w'),indent=1); print(json.dumps(res,indent=1))
