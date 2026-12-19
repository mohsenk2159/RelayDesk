from core import *
import ssl, threading
if DATA.name!="lab": raise SystemExit("Use the installer test environment.")
import core
original=configs
def local_test(d,ids):
    sb,xr=original(d,ids)
    xr['inbounds'][0]['listen']='127.0.0.1'
    sb['route']['rules']=[]
    return sb,xr
core.configs=local_test
k=str(uuid.uuid4())
d=dict(port=16443,users={k:dict(enabled=True,used=0,limit=1000000,until=9999999999)},out=parse('vless://'+k+'@1.1.1.1:2345?type=tcp&security=none',True))
d['out']['server']='127.0.0.1'
save('mock.json',dict(inbounds=[dict(type='vless',listen='127.0.0.1',listen_port=2345,users=[dict(uuid=k)])],outbounds=[dict(type='direct')]))
s=socket.create_server(('127.0.0.1',31235))
p=sp.Popen([SB,'run','-c',str(DATA/'mock.json')])
e=Engine()
def echo():
    c,_=s.accept()
    c.sendall(c.recv(100))
    c.close()
threading.Thread(target=echo,daemon=True).start()
try:
    e.apply(d)
    ctx=ssl.create_default_context(cafile=str(DATA/'fullchain.pem'))
    c=ctx.wrap_socket(socket.create_connection(('127.0.0.1',16443),timeout=4),server_hostname='example.com')
    c.sendall(bytes(1)+uuid.UUID(k).bytes+bytes([0,1])+int(31235).to_bytes(2,'big')+bytes([1,127,0,0,1])+b'hello')
    assert c.read(2)==bytes(2)
    assert c.read(5)==b'hello'
    c.close()
    time.sleep(.2)
    print(sp.check_output([XR,'api','statsquery','-s',API]))
    e.count(d)
    assert d['users'][k]['used']>=10
    print('TLS, VLESS, two hops and accounting OK')
finally:e.stop();p.terminate();p.wait()
