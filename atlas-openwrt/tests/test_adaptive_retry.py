import sys,unittest,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/lib/atlas'))
import adaptive_routing as a
from atlas import EngineLogLimiter

class Retry(unittest.TestCase):
 def test_bursts(self):
    l=EngineLogLimiter()
    for message in (b'dns: lookup failed for a.com: NXDOMAIN',b'dns: lookup a.com IN A: NXDOMAIN',b'connection: open connection to a.com:443 using outbound/direct[direct]: i/o timeout'):
        l=EngineLogLimiter()
        line=b'ERROR '+message
        self.assertEqual(sum(bool(l.filter(line,1)) for _ in range(500)),2)
        self.assertEqual(l.filter(b'panic: failed',2),b'panic: failed')
        self.assertIn(b'498 repeated',l.filter(line,62))
    for i in range(5000):l.filter(b'ERROR dns: lookup %d.com IN A: NXDOMAIN'%i,63)
    self.assertLessEqual(len(l.buckets),256)
 def test_only_confirmed(self):
    called=[]
    settings={'mode':'rules'}
    worker=a.AdaptiveWorker('x',lambda:settings,None,retry_connection=called.append)
    now=time.monotonic()
    worker.published={'a.com':now-2}
    for ident,received,age in [('safe',0,4),('new',0,1),('partial',80,5),('..',0,5)]:
        worker.stalls.pending[ident]=('a.com','1.1.1.1',now-age,True,500,received)
    settings['bypass_domains']=['a.com']
    worker._retry_stalled()
    self.assertEqual(called,[])
    settings['bypass_domains']=[]
    for _ in range(6):worker._retry_stalled()
    self.assertEqual(called,['safe'])
 def test_partial(self):
    now=[0];o=a.StalledConnectionObserver(now=lambda:now[0])
    c=dict(id='conn',metadata=dict(host='a.com',destinationPort=443,network='tcp'),upload=50,download=100,chains=['direct'])
    check=lambda:o.observe({'connections':[c]})
    self.assertFalse(check())
    now[0]=4;c['download']=300
    self.assertFalse(check())
    now[0]=7
    self.assertTrue(check())
    now[0]=8
    self.assertFalse(check())
    now[0]=24
    self.assertTrue(check())
    c['download']=6000
    self.assertFalse(check())
    self.assertFalse(o.pending)
