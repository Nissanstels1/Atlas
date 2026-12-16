"""On-demand comparison of saved rules and local list snapshots."""
import json,re,time,tempfile,subprocess
from pathlib import Path
import network_policy

def comparison(settings,data,run,binary):
    until=time.monotonic()+3
    view=dict(settings,sections=list(settings.get('sections',[])))
    partial=False
    count=0
    budget=30000
    for item in settings.get('remote_lists',[]):
        if not item.get('enabled'):continue
        if budget<=0 or time.monotonic()>=until:
            partial=True
            break
        label=item.get('name') or item.get('id','')
        policy=item.get('policy')
        route={'block':'Блокировка','dnsblock':'Блокировка DNS','direct':'Напрямую','exclude':'Исключение','proxy':'Прокси','interface':'Интерфейс'}.get(policy,'Список')
        group=next((x for x in settings.get('sections',[]) if x.get('id')==item.get('section')),None)
        if group and not group.get('enabled'):continue
        if group:route+=' · '+group['name']
        row=dict(name=route+' · '+label,domains=[],cidrs=[],enabled=True)
        def take(field,values):
            nonlocal budget,partial
            if isinstance(values,str):values=[values]
            if not isinstance(values,list):
                partial=True
                return
            if len(values)>budget:partial=True
            for value in values[:budget]:
                if isinstance(value,str) and 0<len(value)<=253:
                    row[field].append(value)
                    budget-=1
        def walk(rule,depth=0):
            nonlocal partial
            if not isinstance(rule,dict) or depth>6 or not budget:
                partial=True
                return
            if rule.get('invert'):
                partial=True
                return
            if set(rule)-{'rules','type','mode','domain_suffix','domain','ip_cidr'}:partial=True
            if rule.get('mode')=='and':partial=True
            take('domains',rule.get('domain_suffix',[]))
            take('exact',rule.get('domain',[]))
            take('cidrs',rule.get('ip_cidr',[]))
            for child in rule.get('rules',[]):walk(child,depth+1)
        row['exact']=[]
        try:
            take('domains',item.get('domains',[]))
            take('cidrs',item.get('cidrs',[]))
            if item.get('source_rules'):walk(item['source_rules'])
            elif item.get('format')=='srs':
                ident=item['id']
                if not item.get('srs_cached') or not re.fullmatch('[a-f0-9]{16}',ident):raise ValueError()
                src=data/'rules'/(ident+'.srs')
                if src.stat().st_size>2097152:raise ValueError()
                with tempfile.TemporaryDirectory(dir=run) as tmp:
                    out=Path(tmp)/'rules.json'
                    subprocess.run(['/bin/sh','-c','ulimit -f 4096; exec "$@"','atlas',binary,'rule-set','decompile','--output',str(out),str(src)],timeout=max(.1,until-time.monotonic()),check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    if out.stat().st_size>2097152:raise ValueError()
                    walk(json.loads(out.read_bytes()))
            if not any(row[k] for k in ('domains','cidrs','exact')):
                partial=True
                continue
            view['sections'].append(row)
            count+=1
        except (ValueError,TypeError,KeyError,OSError,RecursionError,subprocess.SubprocessError):partial=True
    return dict(ok=True,issues=network_policy.conflicts(view),count=count,partial=partial)
