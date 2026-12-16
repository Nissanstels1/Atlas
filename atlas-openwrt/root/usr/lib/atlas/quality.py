"""Bounded local throughput estimates. Never record URLs or client addresses."""
import re
from launch_cache import base_tag
TAG=re.compile(r'(?:section_[a-f0-9]{16}_)?[a-f0-9]{32}')
VIDEO=('.googlevideo.com','.nflxvideo.net','.vimeocdn.com','.ttvnw.net','.video.google.com')

class Traffic:
    def __init__(self):
        self.last={}
        self.at=None
        self.rates={}
        self.strikes={}
        self.holds={}

    def observe(self, snapshot, now):
        dt=now-self.at if self.at is not None else 0
        current={}
        totals={}
        playing=set()
        youtube={}
        silent={}
        self.holds={k:t for k,t in self.holds.items() if now<t<=now+120}
        for row in (snapshot.get('connections') or [])[:512]:
            if not isinstance(row,dict):continue
            key=next((base_tag(x) for x in (row.get('chains') or []) if isinstance(x,str) and TAG.fullmatch(base_tag(x))),None)
            ident=row.get('id')
            size=row.get('download')
            if not key or not isinstance(ident,str) or not 1<=len(ident)<=128 or type(size)!=int or size<0:continue
            sent=row.get('upload',0)
            sent=sent if type(sent)==int else 0
            current[ident]=(key,size,sent)
            prev=self.last.get(ident)
            if not prev or prev[0]!=key or not 1<=dt<=30:continue
            delta=max(0,size-prev[1])
            totals[key]=totals.get(key,0)+delta
            host=str((row.get('metadata') or {}).get('host','')).lower().rstrip('.')
            if not size and sent>0 and host and (row.get('metadata') or {}).get('network')=='tcp':
                silent.setdefault(key,set()).add('.'.join(host.rstrip('.').split('.')[-2:]))
            if delta>=65536 and ('.'+host).endswith(VIDEO):playing.add(key)
            if host.endswith('.googlevideo.com') and delta>0:youtube[key]=youtube.get(key,0)+delta
        # Multiple unrelated silent TCP destinations over successive
        # snapshots are evidence of trouble, unlike a single idle socket.
        self.strikes={k:self.strikes.get(k,0)+1 for k,v in silent.items() if len(v)>=3 and not totals.get(k)}
        for k,count in self.strikes.items():
            if count==2 and k not in self.holds:self.holds[k]=now+120
        self.last=current
        self.at=now
        for key,count in totals.items():
            if count<65536:continue
            speed=count*8/dt/1e6
            old=self.rates.get(key,{})
            yt=dict(yt_at=old.get('yt_at',-1000),yt_mbps=old.get('yt_mbps',0))
            if youtube.get(key,0)>=131072:
                yt=dict(yt_at=now,yt_mbps=round(min(1000,max(youtube[key]*8/dt/1e6,yt['yt_mbps']*.75)),2))
            self.rates[key]=dict(**yt,mbps=round(min(1000,max(speed,old.get('mbps',0)*.85)),2),
                                 at=now,video=now if key in playing else old.get('video',-100))
        self.rates={k:v for k,v in list(self.rates.items())[-256:] if 0<=now-v['at']<=180}
        for key in list(self.holds)[:256]:
            if totals.get(key,0)>=65536:
                self.holds.pop(key)
                self.rates.get(key,{}).pop('hold',None)
                continue
            self.rates[key]=dict(self.rates.get(key,{}),at=now,hold=self.holds[key])
        self.rates=dict(list(self.rates.items())[-256:])
        self.holds={k:t for k,t in self.holds.items() if k in self.rates}
        return self.rates

def score(delays, quality, misses):
    # Observed traffic is a lower bound, never penalise an idle link.
    avg=sum(delays)/len(delays)
    jitter=sum(abs(a-b) for a,b in zip(delays,delays[1:]))/max(1,len(delays)-1)
    # Recent performance takes precedence over a remote outlier.
    recent=delays[-5:]
    weighted=sum((i+1)*v for i,v in enumerate(recent))/(len(recent)*(len(recent)+1)/2)
    tail=max(0,max(recent)-weighted)
    penalty=100 if quality.get('hold',0)>__import__('time').monotonic() else 0
    return penalty+(avg+weighted)/2+tail*.25+jitter*1.5+min(3,misses)*75+max(0,3-len(delays))*10-min(40,quality.get('mbps',0)*2)
