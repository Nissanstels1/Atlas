import json, socket, subprocess, threading, time, tempfile, http.client, os
from pathlib import Path
from socketserver import ThreadingTCPServer,BaseRequestHandler
class Proxy(BaseRequestHandler):
 def handle(self):
  self.request.settimeout(8)
  req=self.request.recv(4096)
  self.request.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
  if self.request.recv(1024):
   if b'silent.' in req:time.sleep(4)
   self.request.sendall(self.server.letter*65536)
def client(host):
 with socket.create_connection(('10.42.0.1',17336),timeout=7) as c:
  c.sendall(('CONNECT '+host+':443 HTTP/1.1\r\nHost: '+host+':443\r\n\r\n').encode())
  assert b'200' in c.recv(4096)
  c.sendall(b'hello')
  return c.recv(65536)[:1]
def api(action):
 conn=http.client.HTTPConnection('127.0.0.1',17337,timeout=3)
 conn.request('POST','/atlas-trial',json.dumps(dict(id='c'*32,name='b'*32,action=action,source='10.42.0.1')),{'Authorization':'Bearer localtrial'})
 r=conn.getresponse()
 assert r.status==200,r.status
 return json.loads(r.read())
with tempfile.TemporaryDirectory() as d:
 tags=['a'*32,'b'*32]
 outs=[dict(type='selector',tag='proxy',outbounds=tags,default=tags[0])]
 for k in tags:
  server=ThreadingTCPServer(('127.0.0.1',0),Proxy)
  server.letter=k[0].encode()
  threading.Thread(target=server.serve_forever,daemon=True).start()
  outs.append(dict(type='http',tag=k,server='127.0.0.1',server_port=server.server_address[1]))
 cfg=dict(inbounds=[dict(type='mixed',listen='10.42.0.1',listen_port=17336)],outbounds=outs,route=dict(final='proxy'),experimental=dict(clash_api=dict(external_controller='127.0.0.1:17337',secret='localtrial')))
 f=Path(d)/'cfg.json';f.write_text(json.dumps(cfg))
 p=subprocess.Popen([os.environ.get('ATLAS_TEST_ENGINE','/tmp/engine4'),'run','-c',str(f)],stderr=subprocess.PIPE)
 try:
  time.sleep(1)
  assert client('test.googlevideo.com')==b'a'
  assert api('start')['ok']
  assert client('test.googlevideo.com')==b'b'
  assert client('test.googlevideo.com.example.org')==b'a'
  time.sleep(.15)
  v=api('read');print(v);assert v['bytes']==65536
  assert api('stop')['ok']
  assert client('test.googlevideo.com')==b'a'
  assert client('silent.example.org')==b'a'
 finally:
  p.terminate();logs=p.communicate(timeout=6)[1]
  print(logs[-450:])
 assert b'atlas-pending '+b'a'*32 in logs
 print('PASS trial and early warning')