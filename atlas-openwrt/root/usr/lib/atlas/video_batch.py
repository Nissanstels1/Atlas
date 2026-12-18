"""On-demand YouTube benchmark. One active transfer, latest results in tmpfs."""
import json,re,time,secrets,subprocess,sys
from urllib.parse import urlencode

SIZES=(128,1024,4096)
TTL=3600

def ranking(samples,ping):
    # Compare media transfer separately from CDN handshake latency.
    rates=[s['received']*8/s['transfer']/1000 for s in samples]
    speed=rates[-1] if len(rates)<3 else .35*rates[-2]+.65*rates[-1]
    consistency=min(rates[-2:])/max(rates[-2:])
    first=round(sum(x['first'] for x in samples)/len(samples))
    score=50*speed/(speed+20)+25*consistency+15*300/(300+first)
    score+=10*100/(100+ping) if ping else 5
    return dict(rate=round(speed,2),first=first,score=round(score,1),tests=len(samples),ping=ping)

def stamp(A):
    return [(v.st_ino,v.st_mtime_ns) for v in (A.STATE.stat(),A.CONFIG.stat())]

def eligible(A,current,live,scope):
    settings=current['settings']
    fav=set(settings.get('favorite_order',[]))|{settings.get('favorite_profile')}
    out={}
    for n in A.selection_nodes(current,validated=True):
        k=n['key']
        if k not in live or not re.fullmatch('[a-f0-9]{32}',k):continue
        history=live[k].get('history') or []
        ping=history[-1]['delay'] if history and A.fresh_auto_sample(history[-1],settings) else None
        if scope=='ping' and not ping:continue
        if scope=='fav' and k not in fav:continue
        if scope.startswith('sub:') and k[:16]!=scope[4:]:continue
        if scope.startswith('cc:') and A.country_for_node(n,settings.get('require_verified_countries',False))!=scope[3:]:continue
        out[k]=ping
    return out

def current(A):
    obj=A.read_json(A.RUN/'yt-batch.json',{})
    age=time.monotonic()-obj.get('at',-TTL)
    if not 0<=age<TTL:return {}
    if obj.get('running') and age>60:return dict(obj,running=False,reason='interrupted')
    return obj

def rpc(A,kind,value):
    path=A.RUN/'yt-batch.json'
    if kind=='yt-status':
        v=current(A)
        if value=='brief':v.pop('rows',None)
        return dict(ok=True,batch=v)
    with A.named_lock('yt-control.lock'):
        prev=current(A)
        if kind=='yt-cancel':
            if prev.get('running') and prev['uid']==value:A.atomic(A.RUN/'yt-cancel.json',value)
            return dict(ok=True)
        if prev.get('running'):raise A.AtlasError('Проверка уже запущена')
        if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_-]{11}\|(all|ping|fav|sub:[a-f0-9]{16}|cc:[A-Z]{2})\|(64|256|1024|4096)',value):
            raise A.AtlasError('Проверьте ссылку и параметры теста')
        vid,scope,limit=value.split('|')
        generation=stamp(A)
        keys=eligible(A,A.state(),A.clash_request().get('proxies',{}),scope)
        if not keys:raise A.AtlasError('Нет подходящих профилей в работающем движке')
        if len(keys)>1024:raise A.AtlasError('Выберите до 1024 профилей через фильтр')
        required=(len(keys)*1152+1023)//1024+4*min(10,len(keys))
        if required>int(limit):raise A.AtlasError('Для полного теста нужно до %d МиБ видео. Увеличьте лимит или выберите меньше профилей.'%required)
        uid=secrets.token_hex(12)
        with A.named_lock('yt-worker.lock'):
            job=dict(uid=uid,video=vid,scope=scope,budget=int(limit),generation=generation,keys=keys)
            A.atomic(A.RUN/'yt-plan.json',job)
            v=dict(uid=uid,at=time.monotonic(),running=True,total=len(keys),step=0,done=0,phase=len(keys),used=0,rows={},budget=int(limit))
            A.atomic(path,v)
        try:
            subprocess.Popen([sys.executable,A.SCRIPT,'yt-batch',uid],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True,close_fds=True)
        except OSError:
            A.atomic(path,prev)
            raise A.AtlasError('Не удалось запустить проверку')
        return dict(ok=True,batch=v)

def run(A,uid):
    with A.named_lock('yt-worker.lock'):
        path=A.RUN/'yt-batch.json'
        job=A.read_json(A.RUN/'yt-plan.json',{})
        v=current(A)
        if not v.get('running') or uid!=job.get('uid') or uid!=v['uid']:return
        def save():
            v['at']=time.monotonic()
            A.atomic(path,v)
        def end():
            if A.read_json(A.RUN/'yt-cancel.json',None)==uid:return 'cancel'
            if [list(x) for x in stamp(A)]!=job['generation']:return 'changed'
            if A.wan_down():return 'wan'
        try:
            def check(key,size):
                try:
                    return A.clash_request('GET','/proxies/'+key+'/youtube?'+urlencode(dict(id=job['video'],kib=size)),timeout=13)
                except A.AtlasError as exc:
                    if 'HTTP 503' in str(exc):return {'error':'busy'}
                    raise
            v['reason']=benchmark(job,v,check,end,save)
        except Exception:
            v['reason']='interrupted'
        finally:
            v.update(running=False,finished=int(time.time()))
            v.pop('key',None)
            save()
            (A.RUN/'yt-plan.json').unlink(missing_ok=True)
            (A.RUN/'yt-cancel.json').unlink(missing_ok=True)

def benchmark(job,v,check,end,save):
    samples={}
    todo=list(job['keys'])
    rows=v['rows']
    for step,size in enumerate(SIZES):
        if not todo:break
        v.update(step=step,done=0,phase=len(todo))
        for key in todo:
            reason=end()
            if reason:return reason
            if v['used']+size*1024>job['budget']*1048576:return 'budget'
            v['key']=key
            save()
            try:r=check(key,size)
            except (TimeoutError,ConnectionError):r={'error':'timeout'}
            v['used']+=min(size*1024,max(0,r.get('received',0)))
            v['metadata']=v.get('metadata',0)+r.get('metadata',0)
            reason=end()
            if reason:return reason
            v['done']+=1
            prev=samples.setdefault(key,[])
            if r.get('error') or r.get('received')!=size*1024 or not all(type(r.get(k))==int and r[k]>0 for k in ('transfer','first','itag')):
                rows[key]=dict(error=r.get('error') or 'partial')
                if r.get('error') in ('limit','busy'):return r['error']
                continue
            if prev and prev[0]['itag']!=r['itag']:
                rows[key]=dict(error='different')
                continue
            prev.append(r)
            rows[key]=ranking(prev,job['keys'][key]) if step else dict(tests=1)
            time.sleep(.2)
        todo=[k for k in todo if not rows[k].get('error')]
        if step==1:todo=sorted(todo,key=lambda k:rows[k]['score'],reverse=True)[:10]
    return 'done'
