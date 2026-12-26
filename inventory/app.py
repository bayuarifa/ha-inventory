import os,sqlite3,secrets,hashlib,hmac,html,datetime
from pathlib import Path
from fastapi import FastAPI,Request,Form,UploadFile,File,HTTPException
from fastapi.responses import HTMLResponse,RedirectResponse,FileResponse
from starlette.middleware.sessions import SessionMiddleware
P=Path(os.getenv('DATA_DIR','/data'));P.mkdir(parents=True,exist_ok=True);(P/'photos').mkdir(exist_ok=True)
key=P/'key';
if not key.exists():key.write_text(secrets.token_hex(32))
app=FastAPI(docs_url=None,redoc_url=None)
app.add_middleware(SessionMiddleware,secret_key=key.read_text(),same_site='lax',https_only=os.getenv('COOKIE_SECURE','false')=='true')
def db():
 c=sqlite3.connect(P/'inventory.db');c.row_factory=sqlite3.Row;return c
with db() as c:
 c.executescript("""CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE,password TEXT,role TEXT);
 CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY,code TEXT UNIQUE,name TEXT,brand TEXT,spec TEXT,location TEXT,photo TEXT);
 CREATE TABLE IF NOT EXISTS loans(id INTEGER PRIMARY KEY,item_id INTEGER,user_id INTEGER,start TEXT,due TEXT,location TEXT,status TEXT,returned TEXT);
 CREATE UNIQUE INDEX IF NOT EXISTS active_loan ON loans(item_id) WHERE status IN ('pending','approved','return_requested');""")
def e(s):return html.escape(str(s or ''),quote=True)
def go(p='/'):return RedirectResponse(p,303)
def u(r):
 with db() as c:return c.execute('SELECT * FROM users WHERE id=?',(r.session.get('uid',0),)).fetchone()
def auth(r,admin=False):
 x=u(r)
 if not x:raise HTTPException(401,'Login diperlukan')
 if admin and x['role']!='admin':raise HTTPException(403,'Admin saja')
 return x
def token(r,t):
 if not t or not hmac.compare_digest(t,r.session.get('csrf','')):raise HTTPException(403,'Form tidak valid')
def field(n,label,value='',typ='text'):return f'<label>{label}<input name="{n}" type="{typ}" value="{e(value)}" required></label>'
def form(r,path,fields,label='Simpan',upload=False):return f'<form method="post" action="{path}" {"enctype=multipart/form-data" if upload else ""}><input type="hidden" name="csrf" value="{e(r.session.get("csrf"))}">{fields}<button>{label}</button></form>'
def page(r,title,body):
 r.session.setdefault('csrf',secrets.token_urlsafe(24));x=u(r)
 nav='<a href="/">Alat</a> <a href="/loans">Peminjaman</a> '+('<a href="/users">Pengguna</a>' if x and x['role']=='admin' else '')
 if x:nav+=' | '+e(x['username'])+' '+form(r,'/logout','','Keluar')
 css='body{font:15px system-ui;background:#f2f6fa;color:#18304a;margin:0}header{background:#153e69;color:white;padding:20px}main{max-width:1000px;margin:25px auto;padding:15px}.box{background:white;border-radius:12px;padding:18px;margin:12px 0;box-shadow:0 2px 8px #0001}input,textarea{display:block;width:100%;padding:10px;margin:6px 0 15px;box-sizing:border-box}label{display:block}button,.btn{background:#17659d;color:white;border:0;border-radius:7px;padding:10px;cursor:pointer;display:inline-block;text-decoration:none;margin:4px}a{color:#237ab7}header a{color:white}header form{display:inline}img{max-width:220px;max-height:180px}table{width:100%;border-collapse:collapse}td,th{padding:9px;border-bottom:1px solid #ddd;text-align:left}.scroll{overflow:auto}'
 return HTMLResponse(f'<meta name="viewport" content="width=device-width,initial-scale=1"><meta charset="utf-8"><title>{e(title)}</title><style>{css}</style><header><h2>🔧 Inventaris Alat</h2>{nav}</header><main><h1>{e(title)}</h1>{body}</main>')
def hp(p):
 salt=secrets.token_bytes(16)
 return salt.hex()+':'+hashlib.pbkdf2_hmac('sha256',p.encode(),salt,300000).hex()
def check(p,h):
 try:
  salt,digest=h.split(':')
  return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(salt),300000).hex(),digest)
 except (ValueError,TypeError):return False
@app.get('/setup')
def setup(r:Request):
 with db() as c:
  if c.execute('SELECT COUNT(*) FROM users').fetchone()[0]:return go('/login')
 return page(r,'Admin pertama',form(r,'/setup',field('username','Username')+field('password','Password minimal 12 karakter',typ='password'),'Buat admin'))
@app.post('/setup')
def setup_post(r:Request,username:str=Form(...),password:str=Form(...),csrf:str=Form(...)):
 token(r,csrf)
 if len(password)<12:raise HTTPException(400,'Password minimal 12 karakter')
 with db() as c:
  if c.execute('SELECT COUNT(*) FROM users').fetchone()[0]:raise HTTPException(403)
  c.execute('INSERT INTO users(username,password,role) VALUES(?,?,?)',(username,hp(password),'admin'));c.commit()
 return go('/login')
@app.get('/login')
def login(r:Request):return page(r,'Login',form(r,'/login',field('username','Username')+field('password','Password',typ='password'),'Masuk'))
@app.post('/login')
def login_post(r:Request,username:str=Form(...),password:str=Form(...),csrf:str=Form(...)):
 token(r,csrf)
 with db() as c:x=c.execute('SELECT * FROM users WHERE username=?',(username,)).fetchone()
 if not x or not check(password,x['password']):raise HTTPException(401,'Username/password salah')
 r.session.clear();r.session['uid']=x['id'];r.session['csrf']=secrets.token_urlsafe(24);return go()
@app.post('/logout')
def logout(r:Request,csrf:str=Form(...)):
 token(r,csrf);r.session.clear();return go('/login')
@app.get('/')
def home(r:Request):
 with db() as c:
  if not c.execute('SELECT COUNT(*) FROM users').fetchone()[0]:return go('/setup')
 x=u(r)
 if not x:return go('/login')
 with db() as c:rows=c.execute("SELECT i.*,l.status FROM items i LEFT JOIN loans l ON l.item_id=i.id AND l.status IN ('pending','approved','return_requested') ORDER BY i.id DESC").fetchall()
 body='<a class="btn" href="/item/new">Tambah alat</a>' if x['role']=='admin' else ''
 for i in rows:body+=f'<div class="box">{("<img src=/photo/"+str(i["id"])+">") if i["photo"] else ""}<h3>{e(i["name"])} ({e(i["code"])})</h3><p>{e(i["brand"])} | 📍 {e(i["location"])} | {e(i["status"] or "Tersedia")}</p><a class="btn" href="/item/{i["id"]}">Detail</a></div>'
 return page(r,'Daftar alat',body)
@app.get('/item/new')
def new(r:Request):auth(r,True);return editor(r)
def editor(r,i=None):
 v=lambda k:i[k] if i else ''
 fields=''.join(field(k,label,v(k)) for k,label in [('code','Kode'),('name','Nama alat'),('brand','Merek/model'),('location','Lokasi')])+f'<label>Spesifikasi<textarea name="spec">{e(v("spec"))}</textarea></label><label>Foto (maks 2 MB)<input type="file" name="photo" accept="image/png,image/jpeg,image/webp"></label>'
 return page(r,'Form alat',form(r,f'/item/{i["id"]}/save' if i else '/item/save',fields,'Simpan',True))
@app.get('/item/{id}/edit')
def edit(r:Request,id:int):
 auth(r,True)
 with db() as c:i=c.execute('SELECT * FROM items WHERE id=?',(id,)).fetchone()
 if not i:raise HTTPException(404)
 return editor(r,i)
async def save(r,csrf,code,name,brand,location,spec,photo,id=None):
 auth(r,True);token(r,csrf);filename=None
 if photo and photo.filename:
  raw=await photo.read(2097153)
  if len(raw)>2097152:raise HTTPException(413,'Foto terlalu besar')
  if raw.startswith(b'\xff\xd8\xff'):ext='.jpg'
  elif raw.startswith(b'\x89PNG\r\n\x1a\n'):ext='.png'
  elif raw.startswith(b'RIFF') and raw[8:12]==b'WEBP':ext='.webp'
  else:raise HTTPException(400,'Format foto tidak valid')
  filename=secrets.token_hex(16)+ext;(P/'photos'/filename).write_bytes(raw)
 with db() as c:
  try:
   if id:
    c.execute('UPDATE items SET code=?,name=?,brand=?,location=?,spec=? WHERE id=?',(code,name,brand,location,spec,id))
   else:id=c.execute('INSERT INTO items(code,name,brand,location,spec) VALUES(?,?,?,?,?)',(code,name,brand,location,spec)).lastrowid
   if filename:c.execute('UPDATE items SET photo=? WHERE id=?',(filename,id))
   c.commit()
  except sqlite3.IntegrityError:raise HTTPException(409,'Kode sudah ada')
 return go(f'/item/{id}')
@app.post('/item/save')
async def create(r:Request,csrf:str=Form(...),code:str=Form(...),name:str=Form(...),brand:str=Form(...),location:str=Form(...),spec:str=Form(''),photo:UploadFile=File(None)):return await save(r,csrf,code,name,brand,location,spec,photo)
@app.post('/item/{id}/save')
async def update(r:Request,id:int,csrf:str=Form(...),code:str=Form(...),name:str=Form(...),brand:str=Form(...),location:str=Form(...),spec:str=Form(''),photo:UploadFile=File(None)):return await save(r,csrf,code,name,brand,location,spec,photo,id)
@app.get('/photo/{id}')
def photo(r:Request,id:int):
 auth(r)
 with db() as c:i=c.execute('SELECT photo FROM items WHERE id=?',(id,)).fetchone()
 if not i or not i['photo']:raise HTTPException(404)
 return FileResponse(P/'photos'/Path(i['photo']).name)
@app.get('/item/{id}')
def detail(r:Request,id:int):
 x=auth(r)
 with db() as c:
  i=c.execute('SELECT * FROM items WHERE id=?',(id,)).fetchone();ls=c.execute('SELECT l.*,u.username FROM loans l JOIN users u ON u.id=l.user_id WHERE item_id=? ORDER BY l.id DESC',(id,)).fetchall()
 if not i:raise HTTPException(404)
 active=next((l for l in ls if l['status'] in ('pending','approved','return_requested')),None)
 body=f'<div class="box"><h2>{e(i["name"])} ({e(i["code"])})</h2>{("<img src=/photo/"+str(id)+">") if i["photo"] else ""}<p>Merek: {e(i["brand"])}</p><p>Spesifikasi: {e(i["spec"])}</p><p>Lokasi: {e(i["location"])}</p>'
 if x['role']=='admin':body+=f'<a class="btn" href="/item/{id}/edit">Edit</a>'
 if not active:body+=form(r,f'/item/{id}/request',field('start','Tanggal pinjam',datetime.date.today().isoformat(),'date')+field('due','Target kembali',datetime.date.today().isoformat(),'date')+field('location','Lokasi saat dipinjam',i['location']),'Ajukan pinjam')
 elif active['status']=='approved' and (x['role']=='admin' or active['user_id']==x['id']):body+=form(r,f'/loan/{active["id"]}/return-request','','Ajukan kembali')
 body+='</div><h3>Riwayat</h3>'
 for l in ls:body+=f'<div class="box">{e(l["username"])} | {e(l["start"])} → {e(l["due"])} | {e(l["status"])} | {e(l["location"])} | kembali: {e(l["returned"])}</div>'
 return page(r,'Detail alat',body)
@app.post('/item/{id}/request')
def request_loan(r:Request,id:int,start:str=Form(...),due:str=Form(...),location:str=Form(...),csrf:str=Form(...)):
 x=auth(r);token(r,csrf)
 try:
  if datetime.date.fromisoformat(due)<datetime.date.fromisoformat(start):raise ValueError()
 except ValueError:raise HTTPException(400,'Tanggal tidak valid')
 with db() as c:
  try:c.execute('INSERT INTO loans(item_id,user_id,start,due,location,status) VALUES(?,?,?,?,?,?)',(id,x['id'],start,due,location,'pending'));c.commit()
  except sqlite3.IntegrityError:raise HTTPException(409,'Alat sudah diajukan/dipinjam')
 return go(f'/item/{id}')
@app.get('/loans')
def loans(r:Request):
 x=auth(r)
 with db() as c:ls=c.execute('SELECT l.*,i.name,u.username FROM loans l JOIN items i ON i.id=l.item_id JOIN users u ON u.id=l.user_id '+('' if x['role']=='admin' else 'WHERE l.user_id=? ' )+'ORDER BY l.id DESC',() if x['role']=='admin' else (x['id'],)).fetchall()
 body='<div class="scroll"><table><tr><th>Alat</th><th>Peminjam</th><th>Mulai</th><th>Target</th><th>Status</th><th>Aksi</th></tr>'
 for l in ls:
  act=''
  if x['role']=='admin' and l['status']=='pending':
   for a,label in [('approve','Setujui'),('reject','Tolak')]:act+=form(r,f'/loan/{l["id"]}/{a}','',label)
  if x['role']=='admin' and l['status']=='return_requested':act+=form(r,f'/loan/{l["id"]}/confirm',field('location','Lokasi kembali',l['location']),'Konfirmasi')
  body+=f'<tr><td>{e(l["name"])}</td><td>{e(l["username"])}</td><td>{e(l["start"])}</td><td>{e(l["due"])}</td><td>{e(l["status"])}</td><td>{act}</td></tr>'
 return page(r,'Peminjaman',body+'</table></div>')
@app.post('/loan/{id}/{action}')
def loan_action(r:Request,id:int,action:str,csrf:str=Form(...),location:str=Form('')):
 x=auth(r);token(r,csrf)
 with db() as c:
  l=c.execute('SELECT * FROM loans WHERE id=?',(id,)).fetchone()
  if not l:raise HTTPException(404)
  if action=='return-request' and l['status']=='approved' and (x['role']=='admin' or x['id']==l['user_id']):status='return_requested'
  elif x['role']=='admin' and action in ('approve','reject') and l['status']=='pending':status='approved' if action=='approve' else 'rejected'
  elif x['role']=='admin' and action=='confirm' and l['status']=='return_requested' and location.strip():status='returned'
  else:raise HTTPException(403,'Transisi tidak diizinkan')
  c.execute('UPDATE loans SET status=?,returned=? WHERE id=?',(status,datetime.date.today().isoformat() if status=='returned' else '',id))
  if status=='approved':c.execute('UPDATE items SET location=? WHERE id=?',(l['location'],l['item_id']))
  if status=='returned':c.execute('UPDATE items SET location=? WHERE id=?',(location,l['item_id']))
  c.commit()
 return go('/loans')
@app.get('/users')
def users(r:Request):
 auth(r,True)
 with db() as c:ls=c.execute('SELECT username,role FROM users').fetchall()
 fields=field('username','Username')+field('password','Password minimal 12 karakter',typ='password')+'<label>Role<select name="role"><option value="borrower">Peminjam</option><option value="admin">Admin</option></select></label>'
 return page(r,'Pengguna',form(r,'/users',fields,'Tambah')+''.join(f'<div class="box">{e(x["username"])} ({e(x["role"])})</div>' for x in ls))
@app.post('/users')
def adduser(r:Request,username:str=Form(...),password:str=Form(...),role:str=Form(...),csrf:str=Form(...)):
 auth(r,True);token(r,csrf)
 if len(password)<12 or role not in ('admin','borrower'):raise HTTPException(400)
 with db() as c:
  try:c.execute('INSERT INTO users(username,password,role) VALUES(?,?,?)',(username,hp(password),role));c.commit()
  except sqlite3.IntegrityError:raise HTTPException(409,'Username sudah ada')
 return go('/users')
