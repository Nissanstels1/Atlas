"""Favorite selection and protection of active profile evidence."""
import json,sys,tempfile,time,unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/lib/atlas'))
import atlas,core
from test_selection import sample

class FavoriteSelection(unittest.TestCase):
 def setup_nodes(self):
  current=sample();nodes=core.all_nodes(current);keys=[x['key'] for x in nodes]
  current['settings'].update(favorite_profile=keys[0],auto_strategy='fastest',auto_tolerance_ms=350)
  current['settings']=core.validate_settings(current['settings'])
  stamp=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
  proxies={keys[0]:{'history':[{'delay':150,'time':stamp}]},keys[1]:{'history':[{'delay':80,'time':stamp}]}}
  return current,nodes,keys,proxies
 def test_favorite_wins_only_when_eligible_and_fresh(self):
  current,nodes,keys,proxies=self.setup_nodes()
  self.assertEqual(atlas.auto_choice(nodes,current['settings'],proxies),keys[0])
  self.assertEqual(atlas.auto_choice(nodes[1:],current['settings'],proxies),keys[1])
  proxies[keys[0]]['history']=[]
  self.assertEqual(atlas.auto_choice(nodes,current['settings'],proxies),keys[1])
  self.assertEqual(current['settings']['selected'],'auto')
 def test_favorite_can_return_after_a_new_success(self):
  current,nodes,keys,proxies=self.setup_nodes()
  old=proxies[keys[0]]['history'];proxies[keys[0]]['history']=[]
  self.assertEqual(atlas.auto_choice(nodes,current['settings'],proxies,previous=keys[1]),keys[1])
  proxies[keys[0]]['history']=old
  self.assertEqual(atlas.auto_choice(nodes,current['settings'],proxies,previous=keys[1]),keys[0])
 def test_favorite_failure_notice_ignores_manual_and_unknown_entries(self):
  current,nodes,keys,proxies=self.setup_nodes()
  proxies['proxy']={'now':keys[0]}
  self.assertFalse(atlas.favorite_failure_observed(current,proxies))
  proxies[keys[0]]['history']=[]
  self.assertTrue(atlas.favorite_failure_observed(current,proxies))
  current['settings']['selected']=keys[0]
  self.assertFalse(atlas.favorite_failure_observed(current,proxies))
  current['settings']['selected']='auto';del proxies[keys[0]]
  self.assertFalse(atlas.favorite_failure_observed(current,proxies))
 def test_favorite_failure_starts_selection_without_full_round(self):
  current,nodes,keys,proxies=self.setup_nodes()
  proxies['proxy']={'now':keys[0]};proxies[keys[0]]['history']=[]
  stop=mock.Mock();stop.wait.side_effect=[False,True]
  with tempfile.TemporaryDirectory() as directory,mock.patch.object(atlas,'RUN',Path(directory)),mock.patch.object(atlas,'STATE',Path(directory)/'state.json'),mock.patch.object(atlas,'state',return_value=current),mock.patch.object(atlas,'clash_request',return_value={'proxies':proxies}),mock.patch.object(atlas,'automatic_select_from_worker') as select:
   atlas.watch_favorite_failure(stop)
  select.assert_called_once_with(stop)
  self.assertEqual(stop.wait.call_args_list,[mock.call(5),mock.call(5)])
 def test_startup_retries_until_measured_profile_is_selected(self):
  current,nodes,keys,proxies=self.setup_nodes()
  stop=mock.Mock();stop.wait.return_value=False
  outcomes=[{'groups':[{'ok':True,'blocked':True}]},{'groups':[{'ok':True,'blocked':False}]}]
  with tempfile.TemporaryDirectory() as directory,mock.patch.object(atlas,'RUN',Path(directory)),mock.patch.object(atlas,'STATE',Path(directory)/'state.json'),mock.patch.object(atlas,'state',return_value=current),mock.patch.object(atlas,'automatic_select_from_worker',side_effect=outcomes) as select:
   atlas.bootstrap_auto_selection(stop)
  self.assertEqual(select.call_count,2)
 def test_active_member_checked_before_any_switch(self):
  for outcome in ('ok','failed','unknown'):
   with self.subTest(outcome=outcome):
    current,nodes,keys,proxies=self.setup_nodes();proxies['proxy']={'now':keys[0]};proxies[keys[0]]['history']=[];calls=[]
    def request(method='GET',path='/proxies',body=None,**kwargs):
     calls.append((method,path))
     if path=='/proxies':return {'proxies':proxies}
     if '/delay?' in path:
      if outcome=='failed':raise atlas.AtlasError('Локальный API вернул HTTP 503')
      if outcome=='unknown':raise OSError('connection lost')
      return {'delay':150}
     return {}
    with tempfile.TemporaryDirectory() as directory,mock.patch.object(atlas,'RUN',Path(directory)),mock.patch.object(atlas,'service_running',return_value=True),mock.patch.object(atlas,'clash_request',side_effect=request):
     result=atlas.automatic_select(current)
    self.assertTrue(any('/delay?' in p for _,p in calls))
    switches=[x for x in calls if x[0]=='PUT']
    self.assertEqual(bool(switches),outcome=='failed')
    if outcome=='failed':self.assertEqual(result['selected'],keys[1])
    else:self.assertEqual(result['selected'],keys[0])
 def test_recovery_deadline_independent_of_full_round(self):
  current,nodes,keys,proxies=self.setup_nodes()
  settings=current['settings']
  settings['auto_interval_seconds']=1800
  proxies['proxy']={'now':keys[1],'all':keys}
  with tempfile.TemporaryDirectory() as d,mock.patch.object(atlas,'RUN',Path(d)),mock.patch.object(atlas,'STATE',Path(d)/'state'),mock.patch.object(atlas,'state',return_value=current),mock.patch.object(atlas,'clash_request',return_value={'proxies':proxies}),mock.patch.object(atlas,'automatic_select_from_worker') as select:
   atlas.save_recovery('proxy',dict(key=keys[0],url=settings['urltest_url'],due=time.monotonic()-1,count=1))
   stop=mock.Mock();stop.wait.side_effect=[False,True]
   atlas.watch_favorite_failure(stop)
   select.assert_called_once_with(stop)

 def test_recovery_streak_and_backoff(self):
  current,nodes,keys,live=self.setup_nodes()
  settings=current['settings']
  with tempfile.TemporaryDirectory() as d,mock.patch.object(atlas,'RUN',Path(d)),mock.patch.object(atlas.time,'monotonic') as clock,mock.patch.object(atlas,'reserve_check',side_effect=[50,False,60,55]) as check:
   clock.return_value=100
   atlas.favorite_failed('proxy',settings,keys[0])
   def allowed(now):
    clock.return_value=now
    return nodes[0] in atlas.recovering_members('proxy',nodes,settings,live,keys[1],{})
   for now in (100,114,115,115,116,129):self.assertFalse(allowed(now))
   self.assertEqual(check.call_count,1)
   for now in (130,159,160,174):self.assertFalse(allowed(now))
   self.assertTrue(allowed(175))
   self.assertEqual(check.call_count,4)
   atlas.favorite_failed('proxy',settings,keys[0])
   self.assertFalse(allowed(204))
   self.assertEqual(check.call_count,4)
   self.assertEqual(atlas.recovering_members('other',nodes,settings,live,keys[1],{}),nodes)
 def test_shared_recovery_probe_and_no_early_return(self):
  current,nodes,keys,live=self.setup_nodes()
  settings=current['settings']
  with tempfile.TemporaryDirectory() as d,mock.patch.object(atlas,'RUN',Path(d)),mock.patch.object(atlas.time,'monotonic') as clock,mock.patch.object(atlas,'reserve_check',return_value=90) as check:
   clock.return_value=100
   for tag in ('proxy','section'):atlas.favorite_failed(tag,settings,keys[0])
   clock.return_value=165
   shared={}
   for tag in ('proxy','section'):
    self.assertNotIn(nodes[0],atlas.recovering_members(tag,nodes,settings,live,keys[1],shared))
   self.assertEqual(check.call_count,1)
 def test_reserve_is_bounded_and_respects_proofs(self):
  current,nodes,keys,live=self.setup_nodes()
  settings=current['settings']
  self.assertEqual(atlas.reserve_choices(nodes,settings,live,keys[0]),[keys[1]])
  for extra in (dict(max_ping_ms=60),dict(site_checks=['example.org']),dict(urltest_download_check='custom')):
   self.assertEqual(atlas.reserve_choices(nodes,dict(settings,**extra),live,keys[0]),[])
  self.assertEqual(atlas.reserve_choices(nodes[:1],settings,live,keys[0]),[])
  live[keys[1]]['history']=[]
  self.assertEqual(atlas.reserve_choices(nodes,settings,live,keys[0]),[])
 def test_reserve_only_on_definite_failure(self):
  current,nodes,keys,live=self.setup_nodes()
  settings=current['settings'];active,second=keys[:2]
  third='f'*32;nodes=nodes+[dict(nodes[1],key=third)]
  live[third]={};live['proxy']={'now':active,'all':[active,second,third]}
  groups={'proxy':(nodes,'auto',settings)}
  plans={'proxy':(active,[second,third])}
  def request(method='GET',path='',body=None,**kwargs):
   if method=='PUT':live['proxy']['now']=body['name']
   return {'proxies':live}
  import threading
  for results,expected in (([None],active),([50],active),([False,False,80],third)):
   live['proxy']['now']=active
   with tempfile.TemporaryDirectory() as d,mock.patch.object(atlas,'RUN',Path(d)),mock.patch.object(atlas,'state',return_value=current),mock.patch.object(atlas,'reserve_check',side_effect=results),mock.patch.object(atlas,'clash_request',side_effect=request):
    self.assertTrue(atlas.try_reserve(current,groups,plans,active,settings['urltest_url'],threading.Event()))
    self.assertEqual(live['proxy']['now'],expected)
 def test_only_profile_errors_wake_watcher(self):
  signal=atlas.ReserveSignal()
  signal.offer(b'connection: open connection to a.com:443 using outbound/direct[direct]: timeout')
  self.assertFalse(signal.take())
  signal.offer(b'connection: open connection to a.com:443 using outbound/vless['+b'a'*32+b']: timeout')
  self.assertEqual(signal.take(),{'a'*32})
 def test_stable_tolerance_uses_latest_latency(self):
  s=core.validate_settings({'auto_strategy':'stable','auto_tolerance_ms':350})
  candidates=[(0,0,100,100,'new'),(0,0,900,200,'current')]
  self.assertEqual(core.rank_auto_candidates(candidates,s,'current'),'current')
 def test_fastest_mode_checks_current_member_before_round(self):
  current,nodes,keys,proxies=self.setup_nodes()
  current['settings']['favorite_profile']=''
  current['settings']['auto_interval_seconds']=1800
  proxies['proxy']={'now':'auto'};proxies['auto']={'now':keys[0]}
  proxies[keys[0]]['history']=[{'delay':150,'time':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(time.time()-1700))}]
  calls=[]
  def request(method='GET',path='/proxies',body=None,**kwargs):
   calls.append((method,path))
   if path=='/proxies':return {'proxies':proxies}
   if '/delay?' in path:return {'delay':150}
   return {}
  with tempfile.TemporaryDirectory() as directory,mock.patch.object(atlas,'RUN',Path(directory)),mock.patch.object(atlas,'service_running',return_value=True),mock.patch.object(atlas,'clash_request',side_effect=request):
   atlas.automatic_select(current)
  self.assertTrue(any('/delay?' in path and keys[0] in path for _,path in calls))
 def test_active_is_scheduled_before_a_large_round(self):
  now=int(time.time());settings=core.validate_settings({'auto_interval_seconds':1800})
  def sample_at(age):return {'delay':100,'time':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(now-age))}
  self.assertFalse(atlas.active_sample_needs_check(sample_at(100),settings,now,pool_size=151))
  self.assertTrue(atlas.active_sample_needs_check(sample_at(1700),settings,now,pool_size=151))
  self.assertTrue(atlas.active_sample_needs_check({},settings,now,pool_size=151))
 def test_stable_history_preserves_failures(self):
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory);config=root/'config.json';config.write_text('{}')
   key='a'*32
   with mock.patch.object(atlas,'RUN',root),mock.patch.object(atlas,'CONFIG',config):
    first={'delay':100,'time':'2026-11-23T12:00:00Z'};second={'delay':120,'time':'2026-11-23T12:01:00Z'}
    atlas.remember_auto_history({key:{'history':[first]}})
    result=atlas.remember_auto_history({key:{'history':[second]}})
    self.assertEqual([x['delay'] for x in result[key]['history']],[100,120])
    failed=atlas.remember_auto_history({key:{'history':[]}})
    self.assertEqual(failed[key]['history'],[])
 def test_long_interval_and_no_forced_connection_reset(self):
  state=sample();state['settings'].update(auto_interval_seconds=7200,auto_strategy='stable',interrupt_connections=False)
  config=core.make_config(state)
  self.assertFalse(next(x for x in config['outbounds'] if x['tag']=='proxy')['interrupt_exist_connections'])
  group=next(x for x in config['outbounds'] if x['tag']=='auto')
  self.assertEqual(group['interval'],'7200s');self.assertEqual(group['idle_timeout'],'7200s')
  state,nodes,keys,_=self.setup_nodes();state['settings']['favorite_profile']=keys[2]
  cfg=core.make_config(state);self.assertEqual(next(x for x in cfg['outbounds'] if x['tag']=='auto')['outbounds'][0],keys[2])
  with self.assertRaises(core.AtlasError):core.validate_settings({'favorite_profile':'invalid'})

if __name__=='__main__':unittest.main()
