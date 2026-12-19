import threading
import unittest
from unittest.mock import patch
from test_next import atlas,state_with_node

class ReserveTests(unittest.TestCase):
    def test_batch(self):
        signal=atlas.ReserveSignal()
        plans={'main':('x',[]),'video':('y',[])}
        groups={t:([],None,{'urltest_url':'u'}) for t in plans}
        signal.defer({'x','y','old'},plans,groups,{('x','u'):1})
        self.assertTrue(signal.wake.is_set())
        self.assertEqual(signal.take(),{'y'})
        self.assertFalse(signal.wake.is_set())

    def test_overlap_without_false_switch(self):
        s=state_with_node()
        policy=dict(s['settings'],warm_reserve=True)
        started=threading.Event()
        def check(key,url):
            if key=='backup':
                started.set()
                return 45
            self.assertTrue(started.wait(1))
            return 50
        with patch.object(atlas,'wan_down',return_value=False),patch.object(atlas,'reserve_check',side_effect=check),patch.object(atlas,'clash_request') as controller:
            atlas.try_reserve(s,{'proxy':([],None,policy)},{'proxy':('main',['backup'])},'main',policy['urltest_url'],threading.Event())
            controller.assert_not_called()

    def test_two_unique_standbys(self):
        p=dict(state_with_node()['settings'],warm_reserve=True)
        plans={t:('main',['a','b','c']) for t in ('proxy','section')}
        groups={t:([],None,p) for t in plans}
        live={t:{'all':['main','a','b','c']} for t in plans}
        live.update(a={},b={},c={})
        self.assertEqual(atlas.standby_candidates(plans,groups,live),[(k,p['urltest_url']) for k in ('a','b')])

    def test_second_ready_while_first_stalls(self):
        import contextlib
        s=state_with_node()
        policy=dict(s['settings'],warm_reserve=True)
        plans={t:('main',['a','b']) for t in ('proxy','section')}
        groups={t:([{'key':k} for k in ('main','a','b')],None,policy) for t in plans}
        live={t:{'all':['main','a','b'],'now':'main'} for t in plans}
        live.update(a={},b={},main={'history':[{}]})
        ready,release=threading.Event(),threading.Event()
        calls=[]
        def check(key,url):
            calls.append(key)
            if key=='main':
                self.assertTrue(ready.wait(1))
                return False
            if key=='a':
                release.wait(2)
                return False
            ready.set()
            return 50
        def control(method='GET',path='',body=None):
            if method=='PUT':live[path.split('/')[-1]]['now']=body['name']
            return {'proxies':live}
        try:
            with patch.object(atlas,'wan_down',return_value=False),patch.object(atlas,'reserve_check',side_effect=check),patch.object(atlas,'clash_request',side_effect=control),patch.object(atlas,'state',return_value=s),patch.object(atlas,'locked',return_value=contextlib.nullcontext()),patch.object(atlas,'favorite_failed'):
                import time
                start=time.monotonic()
                self.assertTrue(atlas.try_reserve(s,groups,plans,'main',policy['urltest_url'],threading.Event(),live))
                self.assertLess(time.monotonic()-start,1.5)
                self.assertEqual([live[t]['now'] for t in plans],['b','b'])
                self.assertEqual(sorted(calls),['a','b','main'])
        finally:
            release.set()

    def test_no_working_reserve(self):
        s=state_with_node()
        p=dict(s['settings'],warm_reserve=True)
        with patch.object(atlas,'wan_down',return_value=False),patch.object(atlas,'reserve_check',return_value=False),patch.object(atlas,'clash_request') as controller:
            self.assertFalse(atlas.try_reserve(s,{'proxy':([],None,p)},{'proxy':('main',['a','b'])},'main',p['urltest_url'],threading.Event()))
            controller.assert_not_called()

    def test_standby_lease(self):
        import datetime
        p=dict(state_with_node()['settings'],warm_reserve=True)
        sent={}
        plans={'proxy':('a',['b','c'])}
        groups={'proxy':([],None,p)}
        sample={'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'delay':45}
        live={'proxy':{'now':'a','all':['a','b','c']},'b':{'history':[sample]},'c':{'history':[]}}
        with patch.object(atlas,'clash_request') as control:
            atlas.sync_standby(plans,groups,live,sent,1)
            control.assert_not_called()
            live['proxy']['atlas_standby']=True
            atlas.sync_standby(plans,groups,live,sent,2)
            atlas.sync_standby(plans,groups,live,sent,3)
            control.assert_called_once_with('PUT','/proxies/proxy/standby',{'name':'a','standby':['b']},timeout=.4)
            live['c']['history']=[sample]
            atlas.sync_standby(plans,groups,live,sent,4)
            self.assertEqual(control.call_args.args[2]['standby'],['b','c'])
            atlas.sync_standby({},{},live,sent,5)
            self.assertEqual(control.call_args.args[2]['standby'],[])
            self.assertFalse(sent)
