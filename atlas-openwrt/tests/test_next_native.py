import http.server,os,socketserver,subprocess,tempfile,threading,time,json,unittest
from pathlib import Path

class LargeGroup(unittest.TestCase):
 def test_defer_unhealthy(self):
  engine=os.environ.get('ATLAS_EXTENSION_ENGINE')
  if not engine:self.skipTest('requires Atlas Engine r4')
  events=[]
  class Target(http.server.BaseHTTPRequestHandler):
   def do_GET(self):
    events.append('good')
    self.send_response(204);self.end_headers()
   do_HEAD=do_GET
   def log_message(self,*a):pass
  class Broken(socketserver.BaseRequestHandler):
   def handle(self):
    events.append('bad')
  good=http.server.ThreadingHTTPServer(('127.0.0.1',0),Target)
  bad=socketserver.ThreadingTCPServer(('127.0.0.1',0),Broken)
  for srv in (good,bad):threading.Thread(target=srv.serve_forever,daemon=True).start()
  try:
   members=[dict(type='direct',tag='one'),dict(type='direct',tag='two'),dict(type='http',tag='bad',server='127.0.0.1',server_port=bad.server_address[1])]
   members.extend(dict(type='block',tag='off%d'%i) for i in range(61))
   group=dict(type='urltest',tag='auto',outbounds=[m['tag'] for m in members],background=True,interval='1s',url='http://127.0.0.1:%s/check'%good.server_port)
   config=dict(log=dict(level='error'),outbounds=[group]+members,route=dict(default_domain_resolver='local'),dns=dict(servers=[dict(tag='local',type='local')]))
   with tempfile.TemporaryDirectory() as d:
    p=Path(d)/'check.json';p.write_text(json.dumps(config))
    proc=subprocess.Popen([engine,'run','-c',str(p)],stderr=subprocess.PIPE,stdout=subprocess.DEVNULL)
    try:
     until=time.monotonic()+55
     while time.monotonic()<until and events.count('good')<14 and proc.poll() is None:time.sleep(.2)
     if proc.poll() is not None:self.fail(proc.stderr.read(700).decode())
     print('Large group test',events.count('good'),'successful probes,',events.count('bad'),'failed member probes')
     self.assertGreaterEqual(events.count('good'),14)
     self.assertTrue(1<=events.count('bad')<=5)
    finally:
     proc.terminate();proc.wait(timeout=10);proc.stderr.close()
  finally:
   for srv in (good,bad):srv.shutdown();srv.server_close()
