from test_32 import atlas,core,ar,quality,unittest,time,datetime,state,Path
import list_review,tempfile
from unittest.mock import patch

class Test35(unittest.TestCase):
 def test_order_and_video(self):
  a,b='a'*32,'b'*32
  nodes=[dict(key=x) for x in (a,b)]
  s=core.defaults()['settings']
  s.update(auto_strategy='smart',auto_tolerance_ms=0)
  t=datetime.datetime.now(datetime.timezone.utc).isoformat()
  live={a:dict(history=[dict(delay=30,time=t)]),b:dict(history=[dict(delay=100,time=t)],quality=dict(yt_at=time.monotonic(),yt_mbps=35))}
  pick=lambda:atlas.auto_choice(nodes,s,live)
  self.assertEqual(pick(),a)
  s.update(youtube_quality=True)
  self.assertEqual(pick(),b)
  s.update(favorite_order=[a,b])
  self.assertEqual(pick(),a)
  s.update(favorite_profile=b)
  self.assertEqual(pick(),b)
  live[b]['history']=[]
  self.assertEqual(pick(),a)
  with self.assertRaises(core.AtlasError):core.validate_settings({'favorite_order':[a,a]})
 def test_metrics(self):
  meter=quality.Traffic()
  k='a'*32
  row=dict(id='example',chains=[k],download=0,metadata={'host':'video.googlevideo.com'})
  meter.observe(dict(connections=[row]),1)
  row['download']=2000000
  self.assertEqual(meter.observe(dict(connections=[row]),3)[k]['yt_mbps'],8)
 def test_video_counts(self):
  key='a'*32
  with patch.object(atlas,'clash_request',return_value={'bytes':{key:500,'section_'+'b'*16+'_'+key:300,'other':12}}):
   self.assertEqual(atlas.dispatch('insights',{'kind':'video'})['totals'],{key:800})
 def test_list(self):
  s=core.defaults()['settings']
  s.update(domains=['cdn.example.org'],remote_lists=[dict(enabled=True,name='Ads',policy='block',source_rules=dict(rules=[dict(domain_suffix=['example.org'])]))])
  result=list_review.comparison(s,None,None,None)
  self.assertTrue(result['issues'])
  s['remote_lists'][0]['source_rules']['rules']=[dict(domain=['example.org'])]
  self.assertFalse(list_review.comparison(s,None,None,None)['issues'])
 def test_backoff(self):
  worker=ar.AdaptiveWorker.__new__(ar.AdaptiveWorker)
  worker.outcomes={}
  worker.policy=ar.AdaptivePolicy(now=lambda:10)
  worker._remember('a.example',False)
  self.assertEqual(worker.outcomes['a.example'],100)
  worker._remember('a.example',False)
  self.assertEqual(worker.outcomes['a.example'],310)
  worker._remember('a.example',True)
  self.assertFalse(worker.outcomes)
 def test_speed(self):
  s=state()
  key=core.all_nodes(s)[0]['key']
  with tempfile.TemporaryDirectory() as d,patch.object(atlas,'RUN',Path(d)),patch.object(atlas,'state',return_value=s),patch.object(atlas,'clash_request',return_value=dict(received=4000000,elapsed_ms=1000)) as api:
   self.assertEqual(atlas.dispatch('insights',dict(kind='speed',key=key))['mbps'],32)
   self.assertIn('speed.cloudflare.com',api.call_args.args[1])
   with self.assertRaises(core.AtlasError):atlas.dispatch('insights',dict(kind='speed',key='c'*32))
