from core import *
import datetime as dt, threading, copy, hmac, getpass, sys, io, signal
from flask import Flask, request, render_template, redirect, abort, make_response
import pyotp, qrcode, qrcode.image.svg
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from waitress import serve
os.umask(0o077)
app=Flask(__name__)
app.config.update(MAX_CONTENT_LENGTH=8192)
ph=PasswordHasher()
lock=threading.RLock()
engine=Engine()
sessions={}
failures=[]
fault=False
def setup():
    a=getpass.getpass('New admin password (16+ characters): ')
    require(16<=len(a)<=256 and a==getpass.getpass('Repeat password: '),'Passwords must match and be 16–256 characters.')
    seed=pyotp.random_base32()
    qr=qrcode.QRCode(border=2)
    qr.add_data(pyotp.TOTP(seed).provisioning_uri('admin',issuer_name='RelayDesk'))
    qr.print_ascii(invert=True)
    print('Scan with your authenticator or enter this secret manually:',seed)
    require(pyotp.TOTP(seed).verify(input('Current 6-digit code: ').strip()),'Invalid code. Check server and phone clocks.')
    save('admin.json',dict(hash=ph.hash(a),seed=seed,last=0))
def load():
    global d,admin
    admin=json.loads((DATA/'admin.json').read_text())
    d=json.loads((DATA/'state.json').read_text()) if (DATA/'state.json').exists() else dict(port=443,users={},out=None)
    d['host']=domain((DATA/'domain').read_text().strip())
def tick():
    global fault
    with lock:
        try:
            engine.count(d)
            if engine.ids!=active(d) or fault: engine.apply(d)
            if d['users']:save('state.json',d)
            fault=False
        except Exception:
            engine.stop()
            fault=True
            print('Routing stopped. Check local ports, core versions, certificate and disk space.',flush=True)
def monitor():
    while True:
        tick()
        time.sleep(10 if fault else 3)
def day(t):return dt.datetime.fromtimestamp(t,dt.timezone.utc).date()
def link(k):
    return f"vless://{k}@{d['host']}:{d['port']}?encryption=none&security=tls&sni={d['host']}&type=tcp#"+d['users'][k]['name']
def change(form):
    global d,fault
    if not fault: engine.count(d)
    new=copy.deepcopy(d)
    op=form['op']
    if op=='settings':
        port=int(form['port'])
        require(1<=port<=65535 and port not in (22,80,8787,38765,38766),'Choose an available port. 22, 80, 8787, 38765 and 38766 are reserved.')
        if port!=d['port'] or not engine.ids:
            try:
                with socket.create_server(('0.0.0.0',port)):pass
            except OSError: raise ValueError('Port unavailable. Choose a different port.')
        new['port']=port
        if form.get('uri','').strip():new['out']=parse(form['uri'],form.get('plain')=='yes')
        require(new['out'],'Paste your provider link first.')
        require(not (new['out']['server_port']==port and new['out'].get('tls',{}).get('server_name')==d['host']),'Possible routing loop.')
    else:
        require(new['out'],'Configure routing first.')
        users=new['users']
        k=form.get('id','')
        require(k in users or (op=='edit' and not k),'Unknown account.')
        if op=='edit':
            name=form['name'].strip()
            require(re.fullmatch('[a-zA-Z0-9_-]{1,32}',name),'Use letters, numbers, underscores or dashes.')
            require(all(i==k or v['name'].lower()!=name.lower() for i,v in users.items()),'Name already in use.')
            size=int(form['size'])
            require(1<=size<=100000,'Choose 1 to 100000 GB.')
            until=int(dt.datetime.strptime(form['date'],'%Y-%m-%d').replace(tzinfo=dt.timezone.utc).timestamp())+86400
            require(until>time.time(),'Choose today or a later date.')
            c=users.setdefault(k or str(uuid.uuid4()),dict(used=0,enabled=True))
            c.update(name=name,limit=size*10**9,until=until)
        elif op=='toggle': users[k]['enabled']=not users[k]['enabled']
        elif op=='reset': users[k]['used']=0
        elif op=='rotate': users[str(uuid.uuid4())]=users.pop(k)
        elif op=='delete': del users[k]
        else:abort(400)
    try:
        if fault or op=='settings' or active(new)!=engine.ids: engine.apply(new)
        save('state.json',new)
        d=new
        fault=False
    except Exception:
        engine.stop()
        fault=True
        raise RuntimeError()
@app.after_request
def secure(r):
    r.headers.update({'Cache-Control':'no-store','Content-Security-Policy':"default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'",'X-Content-Type-Options':'nosniff','Referrer-Policy':'same-origin'})
    return r
def session():
    now=time.monotonic()
    for k,v in list(sessions.items()):
        if now-v['seen']>900 or now-v['start']>28800:del sessions[k]
    return sessions.get(request.cookies.get('relay'))
@app.get('/qr/<key>')
def qr(key):
    with lock:
        if not session() or key not in d['users']:abort(404)
        b=io.BytesIO()
        qrcode.make(link(key),image_factory=qrcode.image.svg.SvgPathImage).save(b)
        return b.getvalue(),200,{'Content-Type':'image/svg+xml'}
@app.route('/',methods=['GET','POST'])
def home():
    with lock:
        s=session()
        err=None
        if request.method=='POST':
            if request.headers.get('Origin')!=f'{request.scheme}://{request.host}':abort(403)
            f=request.form
            if f.get('op')=='login':
                now=time.monotonic()
                failures[:]=[x for x in failures if now-x<300]
                if len(failures)>=5:return render_template('index.html',error='Too many attempts. Wait five minutes.'),429
                step=int(time.time()/30)
                try:valid=ph.verify(admin['hash'],f.get('password',''))
                except VerifyMismatchError:valid=False
                if valid and step>admin['last'] and pyotp.TOTP(admin['seed']).verify(f.get('otp',''),for_time=step*30):
                    admin['last']=step
                    save('admin.json',admin)
                    failures.clear()
                    sessions.clear()
                    token=secrets.token_urlsafe(32)
                    sessions[token]=dict(csrf=secrets.token_hex(32),start=now,seen=now)
                    r=redirect('/')
                    r.set_cookie('relay',token,httponly=True,samesite='Strict',path='/')
                    return r
                failures.append(now)
                return render_template('index.html',error='Invalid password or code. Use a fresh code.'),401
            if not s or not hmac.compare_digest(s['csrf'],f.get('csrf','')):abort(403)
            if f['op']=='logout':
                sessions.clear()
                r=redirect('/')
                r.delete_cookie('relay')
                return r
            try:
                change(f)
                return redirect('/')
            except ValueError as ex:err=str(ex) if not str(ex).startswith(('invalid','time data')) else 'Check the number and date fields.'
            except Exception:err='Could not apply. Check ports, certificate and core settings. Previous settings retained.'
        if not s:return render_template('index.html')
        s['seen']=time.monotonic()
        return render_template('index.html',d=d,csrf=s['csrf'],error=err,fault=fault,status=status,link=link,day=day,
          count=len(active(d)),today=day(time.time()),default=day(time.time()+29*86400))
if __name__=='__main__':
    if 'setup' in sys.argv:
        try:setup()
        except ValueError as e:sys.exit(str(e))
    else:
        load()
        threading.Thread(target=monitor,daemon=True).start()
        try:serve(app,host='0.0.0.0',port=8787,threads=4,max_request_body_size=8192,channel_timeout=30)
        finally:engine.stop()
