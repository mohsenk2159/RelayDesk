import os,tempfile
with_temp=tempfile.TemporaryDirectory()
os.environ['RELAY_DATA']=with_temp.name
import app as a
a.d=dict(host='example.com',port=16443,users={},out=None)
password='for tests only abc'
a.admin=dict(hash=a.ph.hash(password),seed=a.pyotp.random_base32(),last=0)
a.engine.apply=lambda d:setattr(a.engine,'ids',a.active(d))
client=a.app.test_client()
url='http://127.0.0.1:8787'
def post(op,**kw):
    return client.post('/',base_url=url,headers={'Origin':url},data=dict(op=op,**kw))
def home():return client.get('/',base_url=url)
assert home().status_code==200
assert post('login',password='wrong',otp='111111').status_code==401
otp=a.pyotp.TOTP(a.admin['seed']).now()
assert post('login',password=password,otp=otp).status_code==302
assert post('login',password=password,otp=otp).status_code==401
assert post('settings',csrf='bad').status_code==403
csrf=list(a.sessions.values())[0]['csrf']
uri='vless://'+str(a.uuid.uuid4())+'@1.1.1.1:443?security=none&type=tcp'
assert b'Plain VLESS' in post('settings',csrf=csrf,port=16443,uri=uri).data
assert post('settings',csrf=csrf,port=16443,uri=uri,plain='yes').status_code==302
assert post('edit',csrf=csrf,name='alex',date='2099-12-01',size=10).status_code==302
key=list(a.d['users'])[0]
assert key.encode() in home().data
assert client.get('/qr/'+key,base_url=url).status_code==200
def action(op):assert post(op,csrf=csrf,id=key).status_code==302
action('toggle')
assert b'Paused' in home().data
action('toggle')
c=a.d['users'][key]
c['used']=10**10
assert a.status(c)=='Exhausted'
action('reset')
assert a.d['users'][key]['used']==0
a.d['users'][key]['until']=0
assert a.status(a.d['users'][key])=='Expired'
action('rotate')
assert key not in a.d['users']
key=list(a.d['users'])[0]
action('delete')
assert not a.d['users']
action('logout')
assert not a.sessions
print('Panel tests passed')
