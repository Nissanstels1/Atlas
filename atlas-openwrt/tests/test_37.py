from test_35 import atlas,core,state,patch,unittest,Path,tempfile,datetime
import video_batch as b
class Batch(unittest.TestCase):
 def measure(self,num=14,budget=256,bad=None):
  job=dict(keys={str(i):50 for i in range(num)},budget=budget)
  v=dict(rows={},used=0)
  def check(k,size):
   if k==bad:return {'error':'login'}
   return dict(transfer=size*(num-int(k)),ms=530,first=120,itag=315,received=size*1024)
  with patch.object(b.time,'sleep'):
   reason=b.benchmark(job,v,check,lambda:None,lambda:None)
  return reason,v
 def test_best(self):
  reason,v=self.measure(bad='2')
  self.assertEqual(reason,'done')
  self.assertEqual(len([s for s in v['rows'].values() if s.get('tests')==3]),10)
  self.assertEqual(v['rows']['2'],{'error':'login'})
  self.assertGreater(v['rows']['13']['score'],v['rows']['0']['score'])
 def test_budget(self):
  reason,v=self.measure(budget=4)
  self.assertEqual(reason,'budget')
  self.assertLessEqual(v['used'],4*1048576)
 def test_cancel(self):
  self.assertEqual(b.benchmark(dict(keys={'a':0}),dict(rows={}),None,lambda:'cancel',None),'cancel')
 def test_worker(self):
  s=state()
  key=core.all_nodes(s)[0]['key']
  def api(*args,**kwargs):
   if not args:return {'proxies':{key:{}}}
   size=int(args[1].split('kib=')[1])
   return dict(transfer=size,ms=500,first=80,itag=315,received=size*1024)
  with tempfile.TemporaryDirectory() as d,patch.object(atlas,'RUN',Path(d)),patch.object(atlas,'STATE',Path(d)/'state'),patch.object(atlas,'CONFIG',Path(d)/'config'),patch.object(atlas,'state',return_value=s),patch.object(atlas,'clash_request',side_effect=api),patch.object(b.subprocess,'Popen'),patch.object(atlas,'wan_down',return_value=False),patch.object(b.time,'sleep'):
   atlas.STATE.touch();atlas.CONFIG.touch()
   req=dict(kind='yt-batch',key='aqz-KE-bpKQ|all|256')
   v=atlas.dispatch('insights',req)['batch']
   with self.assertRaises(core.AtlasError):atlas.dispatch('insights',req)
   b.run(atlas,v['uid'])
   out=atlas.dispatch('insights',dict(kind='yt-status',key=''))['batch']
   self.assertEqual(out['reason'],'done')
   self.assertEqual(out['rows'][key]['tests'],3)
   self.assertIn('yt_score',atlas.traffic_quality()[key])
   with self.assertRaises(core.AtlasError):atlas.dispatch('insights',dict(kind='yt-batch',key='https://invalid|all|256'))
 def test_strategy(self):
  a,c='a'*32,'c'*32
  nodes=[dict(key=x) for x in (a,c)]
  s=core.defaults()['settings']
  s.update(auto_strategy='smart',auto_tolerance_ms=0,youtube_quality=True)
  t=datetime.datetime.now(datetime.timezone.utc).isoformat()
  live={a:dict(history=[dict(delay=30,time=t)],quality=dict(yt_score=30)),c:dict(history=[dict(delay=100,time=t)],quality=dict(yt_score=90))}
  self.assertEqual(atlas.auto_choice(nodes,s,live),c)
  s['favorite_profile']=a
  self.assertEqual(atlas.auto_choice(nodes,s,live),a)
