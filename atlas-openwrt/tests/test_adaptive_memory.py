import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/lib/atlas'))
import adaptive_routing as a

class Memory(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'rules.json'
        self.now=100
        self.settings={'mode':'rules'}
        self.host='one.example.com'
        self.w=self.worker()
        self.w.policy.activate(self.host)
        self.w.due[self.host]=self.now+21600

    def worker(self):
        return a.AdaptiveWorker(self.path,lambda:self.settings,lambda h:True,
            policy=a.AdaptivePolicy(now=lambda:self.now,maximum=2),recheck=lambda h:True)

    def test_deadlines(self):
        w=self.w
        self.assertEqual(w.policy.active[self.host],86500)
        self.now+=21600
        w._finish_refresh(self.host,None)
        self.assertEqual(w.policy.active[self.host],86500)
        self.now+=3600
        w._finish_refresh(self.host,True)
        end=self.now+604800
        self.assertEqual(w.policy.active[self.host],end)
        w._save()
        w=self.worker()
        w._restore()
        self.now+=86400
        w._finish_refresh(self.host,True)
        self.assertEqual(w.policy.active[self.host],end)
        self.now=end
        self.assertFalse(w.policy.rules()['rules'])

    def test_direct(self):
        self.w._finish_refresh(self.host,'direct')
        self.assertFalse(self.w.policy.active)

    def test_restore_filters(self):
        self.w._save()
        for change in ({'blocked_domains':['example.com']},{'bypass_domains':[self.host]},
                       {'bypass_cidrs':['10.0.0.0/8']},{'adaptive_proxy_section':'other'}):
            self.settings={'mode':'rules',**change}
            w=self.worker()
            w._restore()
            self.assertFalse(w.policy.active)

    def test_bounded(self):
        self.w.policy.activate('two.example.com')
        self.w.policy.activate('three.example.com')
        self.assertNotIn(self.host,self.w.policy.active)
        self.assertEqual(len(self.w.policy.active),2)

    def test_refresh(self):
        self.now+=21600
        self.w._refresh_one()
        self.assertEqual(self.w.completed.get(timeout=2),(self.host,None,True,'refresh'))

    def test_corrupt(self):
        self.w.memory.write_text('{')
        self.w.memory.chmod(0o600)
        self.w._restore()
        self.assertFalse(self.w.policy.active)

    def test_worker_restart_and_recovery(self):
        import time,json
        def wait_for(predicate):
            limit=time.monotonic()+5
            while not predicate() and time.monotonic()<limit:time.sleep(.05)
            self.assertTrue(predicate())
        w=self.worker()
        w.start()
        try:
            w.queue.put((self.host,'1.1.1.1',False))
            wait_for(lambda:w.memory.exists() and self.host in self.path.read_text())
        finally:w.close()
        w=self.worker()
        w.recheck=lambda h:'direct'
        w.start()
        try:
            wait_for(lambda:self.host in self.path.read_text())
            self.now+=21601
            wait_for(lambda:not w.memory.exists() and not json.loads(self.path.read_text())['rules'])
        finally:w.close()

    def test_thousand(self):
        import time
        from unittest.mock import patch
        w=a.AdaptiveWorker(self.path,lambda:self.settings,lambda h:True,recheck=lambda h:True)
        w.policy.now=lambda:self.now
        for i in range(1001):
            h='host%d.example.com'%i
            w.policy.activate(h)
            w.due[h]=self.now+21600
        self.assertEqual(len(w.policy.active),1000)
        self.assertNotIn('host0.example.com',w.policy.active)
        w._maintain(self.settings,set())
        with patch.object(a,'may_probe',side_effect=AssertionError),patch.object(w,'_save',side_effect=AssertionError):
            start=time.process_time()
            for _ in range(100):
                w._maintain(self.settings,set())
                w.policy.rules()
            print('1000 domains: ms/tick',round((time.process_time()-start)*10,3),'cache bytes',w.memory.stat().st_size)
        self.settings=dict(self.settings,adaptive_domain_limit=20)
        restored=self.worker()
        restored._restore()
        self.assertEqual(list(restored.policy.active),list(w.policy.active)[-20:])
        w._maintain(self.settings,set())
        self.assertEqual(len(w.policy.active),20)
        self.now+=21600
        w._maintain(self.settings,set())
        host,_,result,_=w.completed.get(timeout=2)
        w.pending.clear()
        w._finish_refresh(host,result)
        self.now+=59
        w._maintain(self.settings,set())
        self.assertFalse(w.pending)
        self.now+=1
        w._maintain(self.settings,set())
        self.assertNotEqual(w.completed.get(timeout=2)[0],host)

    def test_changed_block_list(self):
        from unittest.mock import patch
        with patch.object(self.w,'_stamp',side_effect=[['old'],['new']]):
            self.w._maintain(self.settings,set())
            self.w._maintain(self.settings,set())
            self.assertFalse(self.w.policy.active)

    def test_denied_burst_never_checks_tunnel(self):
        from unittest.mock import patch
        with patch.object(self.w,'_allowed',return_value=False) as allowed:
            for i in range(500):self.w._schedule('ad%d.example.com'%i,None,False)
            self.assertLessEqual(allowed.call_count,24)
            self.assertFalse(self.w.pending)
            self.assertFalse(self.w.policy.probes)
