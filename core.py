import os, re, json, time, uuid, secrets, subprocess as sp, socket, ipaddress
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl
ROOT=Path(__file__).resolve().parent
DATA=Path(os.environ.get("RELAY_DATA","/var/lib/relaydesk"))
CERT=Path(os.environ.get("RELAY_CERT","/etc/relaydesk"))
BIN=Path(os.environ.get("RELAY_BIN",ROOT))
XR=str(BIN/"xray")
SB=str(BIN/"sing-box")
API="127.0.0.1:38765"
def require(ok,msg):
    if not ok: raise ValueError(msg)

def domain(s):
    require(len(s)<=253 and re.fullmatch(r'(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',s),"Enter a valid public DNS name.")
    return s.lower()

def parse(link,allow):
    try:
        u=urlsplit(link.strip())
        addr=u.hostname
        port=u.port
        uid=str(uuid.UUID(u.username or ''))
        pairs=parse_qsl(u.query,keep_blank_values=True,strict_parsing=True)
    except Exception: raise ValueError("Invalid VLESS link. Check the UUID, host and port.")
    require(u.scheme=="vless" and addr and port and not u.password and u.path in ('','/'),"Paste one VLESS URI.")
    q=dict(pairs)
    require(len(q)==len(pairs) and not (set(q)-set('security encryption type flow sni fp pbk sid spx path host headerType alpn'.split())),"Unsupported or duplicate link option.")
    sec=q.get('security','none')
    net=q.get('type','tcp')
    flow=q.get('flow','')
    require(net in ('tcp','raw','ws') and sec in ('tls','reality','none') and q.get('encryption','none')=='none' and q.get('headerType','none')=='none',"Requires VLESS TCP or WebSocket, no custom encryption or header.")
    require(not flow or (flow=='xtls-rprx-vision' and net!='ws' and sec!='none'),"Unsupported flow.")
    require(sec!='none' or allow,"Plain VLESS exposes credentials and traffic on the upstream leg. Review the warning.")
    try: ip=ipaddress.ip_address(addr)
    except ValueError:
        domain(addr)
        try: ip=ipaddress.ip_address(socket.getaddrinfo(addr,port,type=socket.SOCK_STREAM)[0][4][0])
        except OSError: raise ValueError("Cannot resolve upstream.")
    require(ip.is_global and not ip.is_multicast and '%' not in str(ip),"Upstream must have a public address.")
    out=dict(type='vless',tag='upstream',server=str(ip),server_port=port,uuid=uid,flow=flow)
    if sec!='none':
        tls=out['tls']=dict(enabled=True,server_name=domain(q.get('sni') or addr))
        if q.get('alpn'): tls['alpn']=q['alpn'].split(',')
        if q.get('fp') or sec=='reality': tls['utls']=dict(enabled=True,fingerprint=q.get('fp') or 'chrome')
        if sec=='reality':
            require(re.fullmatch('[A-Za-z0-9_-]{43}',q.get('pbk','')) and re.fullmatch('(?:[0-9a-fA-F]{2}){0,8}',q.get('sid','')),"Check REALITY public key and short ID.")
            tls['reality']=dict(enabled=True,public_key=q['pbk'],short_id=q.get('sid',''))
    if net=='ws':
        out['transport']=dict(type='ws',path=q.get('path') or '/',headers={'Host':q.get('host') or q.get('sni') or addr})
    return out

def status(c):
    if not c['enabled']: return 'Paused'
    if time.time()>=c['until']: return 'Expired'
    if c['used']>=c['limit']: return 'Exhausted'
    return 'Active'

def active(d):
    return [k for k,c in d['users'].items() if status(c)=='Active']

def configs(d,ids):
    bridge=str(uuid.uuid4())
    local='127.0.0.1'
    sb=dict(log={'disabled':True},inbounds=[dict(type='vless',listen=local,listen_port=38766,users=[dict(uuid=bridge)])],
        outbounds=[d['out']],route={'final':'upstream','rules':[dict(ip_is_private=True,action='reject')]})
    xr=dict(log={'loglevel':'none'},api=dict(tag='api',listen=API,services=['StatsService']),stats={},
        policy={'levels':{'0':dict(statsUserUplink=True,statsUserDownlink=True)}},
        inbounds=[dict(listen='0.0.0.0',port=d['port'],protocol='vless',
            settings=dict(decryption='none',clients=[dict(id=k,email=k+'@relay.local') for k in ids]),
            streamSettings=dict(network='raw',security='tls',tlsSettings=dict(minVersion='1.2',certificates=[
                dict(certificateFile=str(CERT/'fullchain.pem'),keyFile=str(CERT/'privkey.pem'))])))],
        outbounds=[dict(protocol='vless',settings=dict(address=local,port=38766,id=bridge,encryption='none'))])
    return sb,xr

def save(name,d):
    tmp=DATA/(name+'.tmp')
    with tmp.open('w') as f:
        json.dump(d,f)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(DATA/name)

def stats():
    r=sp.check_output([XR,'api','statsquery','-s',API,'-t','1'],stderr=sp.DEVNULL,timeout=3)
    counts={}
    for s in json.loads(r).get('stat',[]):
        m=re.fullmatch(r'user>>>([a-f0-9-]+)@relay.local>>>traffic>>>(up|down)link',s['name'])
        if m:
            k=m[1]
            counts[k]=counts.get(k,0)+int(s.get('value',0))
    return counts

class Engine:
    def __init__(self):
        self.procs=[]
        self.ids=[]
        self.last={}
    def stop(self):
        for p in self.procs[::-1]:
            p.terminate()
            try: p.wait(timeout=2)
            except sp.TimeoutExpired: p.kill();p.wait()
        self.procs=[]
        self.ids=[]
    def count(self,d):
        if not self.procs: return
        if any(p.poll()!=None for p in self.procs): raise RuntimeError()
        current=stats()
        for k,n in current.items():
            if k in d['users']:
                d['users'][k]['used']+=max(0,n-self.last.get(k,0))
        self.last=current
    def apply(self,d):
        ids=active(d)
        if not d.get('out'):
            self.stop()
            return
        sb,xr=configs(d,ids)
        save('sb.json',sb)
        save('xr.json',xr)
        null=dict(stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        a=[SB,'run','-c',str(DATA/'sb.json')]
        b=[XR,'run','-c',str(DATA/'xr.json')]
        sp.run([SB,'check',*a[2:]],check=True,timeout=6,**null)
        sp.run([XR,'run','-test',*b[2:]],check=True,timeout=6,**null)
        self.stop()
        self.last={}
        if not ids: return
        try:
            self.procs.append(sp.Popen(a,**null))
            self.procs.append(sp.Popen(b,**null))
            for _ in range(30):
                time.sleep(.1)
                if any(p.poll()!=None for p in self.procs): raise RuntimeError()
                try: stats();break
                except sp.SubprocessError: continue
            else: raise RuntimeError()
            self.ids=ids
        except Exception:
            self.stop()
            raise
