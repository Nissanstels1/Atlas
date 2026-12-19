"""Regression tests for live switching and bounded concurrent HTTPS fallback."""
import copy, json, os, sys, tempfile, threading, time, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/lib/atlas'))
import atlas,core,adaptive_routing as routing
from test_selection import sample

class Switch(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        self.current=sample()
        self.keys=[n['key'] for n in core.all_nodes(self.current)]
        self.tag='section_'+'e'*16+'_control'
        self.current['settings'].update(adaptive_proxy_enabled=True,sections=[
            dict(id='e'*16,name='Video',domains=['example.org'],policy='proxy',pools=[],cidrs=[],source_ips=[])])
        self.calls=[]
        self.live={}
        self.delay=111
        for p in (patch.multiple(atlas,STATE=root/'state',RUN=root,CONFIG=root/'config',DATA=root),
                  patch.object(atlas,'service_running',return_value=True),
                  patch.object(atlas,'clash_request',side_effect=self.request),
                  patch.object(atlas,'apply',side_effect=AssertionError('unexpected restart'))):
            p.start();self.addCleanup(p.stop)
        self.load()

    def load(self):
        self.current['settings']=core.validate_settings(self.current['settings'])
        config=core.make_config(self.current)
        atlas.atomic(atlas.CONFIG,atlas.prepare_engine_start(config))
        atlas.atomic(atlas.STATE,self.current)
        atlas.atomic(atlas.DATA/'active.json',config)
        atlas.atomic(atlas.DATA/'last-good.json',config)
        for out in json.loads(atlas.CONFIG.read_text())['outbounds']:
            if out['type']=='selector':
                self.live[out['tag']]={'all':list(map(atlas.base_tag,out['outbounds'])),'now':atlas.base_tag(out['default'])}
        for i,k in enumerate(self.keys):
            self.live[k]={'history':[dict(delay=90+i,time=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()))]}

    def request(self,method='GET',path='/proxies',body=None,**kwargs):
        self.calls.append((method,path))
        if path=='/proxies':return {'proxies':copy.deepcopy(self.live)}
        if '/delay?' in path:return {'delay':self.delay}
        self.assertEqual(method,'PUT')
        tag=path.split('/')[-1]
        self.assertIn(body['name'],self.live[tag]['all'])
        self.live[tag]['now']=body['name']
        if getattr(self,'fail_tag',None)==tag:
            self.fail_tag=None
            raise OSError('reply lost')
        return {}

    def favorite(self,key):
        return atlas.dispatch('save_settings',{'settings':{'quick_favorite':key}})

    def test_manual_recovery(self):
        key=self.keys[1]
        self.favorite(key)
        st=atlas.state()['settings']
        for tag in ('proxy',self.tag):
            atlas.favorite_failed(tag,st,key)
            self.live[tag]['now']=self.keys[0]
        self.assertEqual(len(atlas.favorite_wait(st,self.live)),2)
        self.delay=None
        with self.assertRaises(core.AtlasError):self.favorite(key)
        self.assertEqual(len(atlas.favorite_wait(st,self.live)),2)
        self.delay=111
        self.calls.clear()
        self.favorite(key)
        self.assertEqual(sum('/delay?' in path for _,path in self.calls),1)
        self.assertEqual(atlas.favorite_wait(st,self.live),[])
        for tag in ('proxy',self.tag):
            self.assertEqual(self.live[tag]['now'],key)
            self.assertEqual(atlas.recovery_record(tag,st),{})

    def test_hot_favorite_without_full_probe_or_restart(self):
        before=atlas.CONFIG.read_bytes()
        self.assertEqual(self.favorite(self.keys[1])['changed_groups'],2)
        self.assertEqual([x[0] for x in self.calls],['GET','GET','PUT','PUT','GET'])
        self.assertEqual(self.live['proxy']['now'],self.keys[1])
        self.assertEqual(self.live[self.tag]['now'],self.keys[1])
        self.assertEqual(atlas.state()['settings']['favorite_profile'],self.keys[1])
        self.assertEqual(atlas.CONFIG.read_bytes(),before)
        self.favorite('')
        self.assertEqual(self.live['proxy']['now'],'auto')

    def test_manual_section_preserved_and_auto_restored(self):
        settings=atlas.state()['settings']
        settings.update(section_choices={self.tag:self.keys[2]},apply_selection=True)
        self.assertTrue(atlas.dispatch('save_settings',{'settings':settings})['switched'])
        self.favorite(self.keys[1])
        self.assertEqual(self.live[self.tag]['now'],self.keys[2])
        self.assertEqual(self.live['proxy']['now'],self.keys[1])
        settings=atlas.state()['settings']
        settings.update(section_choices={},apply_selection=True)
        self.assertTrue(atlas.dispatch('save_settings',{'settings':settings})['switched'])
        self.assertEqual(self.live[self.tag]['now'],self.keys[1])
        self.assertEqual(atlas.state()['settings']['section_choices'],{})

    def test_guarded_remove_never_sends_forbidden_auto(self):
        self.current['settings']['favorite_profile']=self.keys[0]
        self.load()
        self.favorite(self.keys[1])
        self.favorite('')
        atlas.automatic_select(atlas.state())
        self.assertIn(self.live['proxy']['now'],self.keys)
        self.assertIn(self.live[self.tag]['now'],self.keys)

    def test_dashboard_returns_to_measured_favorite_without_waiting(self):
        self.current['settings']['favorite_profile']=self.keys[0]
        self.current['settings']['section_choices']={self.tag:self.keys[1]}
        self.load()
        atlas.dispatch('section_select',dict(id='e'*16,group=self.tag,member='section_'+'e'*16+'_auto'))
        self.assertEqual(self.live[self.tag]['now'],self.keys[0])
        self.assertNotIn(self.tag,atlas.state()['settings']['section_choices'])

    def test_failed_persistence_rolls_back_engine_and_config(self):
        original=atlas.atomic
        def fail(path,data):
            if path==atlas.STATE:raise OSError('disk full')
            original(path,data)
        before=copy.deepcopy(self.live)
        files={p:p.read_bytes() for p in (atlas.CONFIG,atlas.DATA/'active.json',atlas.DATA/'last-good.json',atlas.STATE)}
        settings=atlas.state()['settings']
        settings.update(section_choices={self.tag:self.keys[1]},apply_selection=True)
        with patch.object(atlas,'atomic',side_effect=fail),self.assertRaises(core.AtlasError):
            atlas.dispatch('save_settings',{'settings':settings})
        self.assertEqual(self.live,before)
        self.assertTrue(all(path.read_bytes()==body for path,body in files.items()))

    def test_probe_only_missing_candidate(self):
        self.live[self.keys[2]]['history']=[]
        self.favorite(self.keys[2])
        self.assertEqual(len([path for _,path in self.calls if '/delay?' in path]),1)

    def test_failed_probe_keeps_current(self):
        self.delay=None
        self.live[self.keys[1]]['history']=[]
        before=atlas.STATE.read_bytes()
        with self.assertRaises(core.AtlasError):self.favorite(self.keys[1])
        self.assertFalse(any(m=='PUT' for m,_ in self.calls))
        self.assertEqual(before,atlas.STATE.read_bytes())

    def test_compensate_partial_put_including_lost_reply(self):
        self.fail_tag=self.tag
        before=copy.deepcopy(self.live)
        with self.assertRaises(core.AtlasError):self.favorite(self.keys[1])
        self.assertEqual(self.live,before)
        self.assertFalse(atlas.state()['settings']['favorite_profile'])

    def test_prevent_stale_route_or_filter_bypass(self):
        self.current['settings']['excluded_countries']=['EE']
        atlas.atomic(atlas.STATE,self.current)
        for k in (self.keys[0],self.keys[1],'0'*32):
            with self.assertRaises(core.AtlasError):self.favorite(k)
        self.assertFalse(self.calls)

    def test_no_hot_apply_for_unrelated_edits(self):
        settings=atlas.state()['settings']
        settings.update(section_choices={self.tag:self.keys[2]},apply_selection=True,blocked_domains=['ads.example.com'])
        self.assertFalse(atlas.dispatch('save_settings',{'settings':settings}).get('switched'))
        self.assertFalse(self.calls)

class Parallel(unittest.TestCase):
    def test_slow_domain_does_not_hold_other_site_or_bypass_exclusions(self):
        started=threading.Event()
        release=threading.Event()
        calls=[]
        s={'mode':'rules','domains':['proxy.example.com'],'bypass_domains':['bank.example.com'],'blocked_domains':['ads.example.com']}
        def verify(host):
            calls.append(host)
            if host=='slow.example.com':
                started.set()
                release.wait(5)
            return True
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'rules.json'
            w=routing.AdaptiveWorker(path,lambda:s,verify)
            w.start()
            try:
                def offer(host):w.queue.put((host,'1.1.1.1',False))
                offer('slow.example.com')
                self.assertTrue(started.wait(2))
                for h in ('slow.example.com','bank.example.com','ads.example.com','gosuslugi.ru','proxy.example.com','fast.example.com'):offer(h)
                until=time.monotonic()+2
                while time.monotonic()<until and not json.loads(path.read_text())['rules']:time.sleep(.02)
                self.assertEqual(json.loads(path.read_text())['rules'],[{'domain':['fast.example.com']}])
                self.assertEqual(calls,['slow.example.com','fast.example.com'])
                s['bypass_domains'].append('slow.example.com')
                release.set()
                time.sleep(.35)
                self.assertEqual(json.loads(path.read_text())['rules'],[{'domain':['fast.example.com']}])
            finally:
                release.set()
                w.close()

if __name__=='__main__':unittest.main()
