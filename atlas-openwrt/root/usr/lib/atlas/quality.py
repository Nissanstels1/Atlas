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

    def observe(self, snapshot, now):
        dt=now-self.at if self.at is not None else 0
        current={}
        totals={}
        playing=set()
        for row in (snapshot.get('connections') or [])[:512]:
            if not isinstance(row,dict):continue
            key=next((base_tag(x) for x in (row.get('chains') or []) if isinstance(x,str) and TAG.fullmatch(base_tag(x))),None)
            ident=row.get('id')
            size=row.get('download')
            if not key or not isinstance(ident,str) or not 1<=len(ident)<=128 or type(size)!=int or size<0:continue
            current[ident]=(key,size)
            prev=self.last.get(ident)
            if not prev or prev[0]!=key or not 1<=dt<=30:continue
            delta=max(0,size-prev[1])
            totals[key]=totals.get(key,0)+delta
            host=str((row.get('metadata') or {}).get('host','')).lower().rstrip('.')
            if delta>=65536 and ('.'+host).endswith(VIDEO):playing.add(key)
        self.last=current
        self.at=now
        for key,count in totals.items():
            if count<65536:continue
            speed=count*8/dt/1e6
            old=self.rates.get(key,{})
            self.rates[key]=dict(mbps=round(min(1000,max(speed,old.get('mbps',0)*.85)),2),
                                 at=now,video=now if key in playing else old.get('video',-100))
        self.rates={k:v for k,v in list(self.rates.items())[-256:] if 0<=now-v['at']<=180}
        return self.rates

def score(delays, quality, misses):
    # Observed traffic is a lower bound, never penalise an idle link.
    avg=sum(delays)/len(delays)
    jitter=sum(abs(a-b) for a,b in zip(delays,delays[1:]))/max(1,len(delays)-1)
    return avg+jitter*1.5+min(3,misses)*75+max(0,3-len(delays))*10-min(40,quality.get('mbps',0)*2)
