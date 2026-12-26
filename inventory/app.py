import os, sqlite3, secrets, hashlib, hmac, html, datetime
import re as _re
from pathlib import Path
from contextlib import contextmanager
from fastapi import FastAPI, Request, Form, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import Response as _Response

# ZLINK INVENTORY - app.py lengkap (dengan dukungan Home Assistant Ingress)

DATA = Path(os.getenv('DATA_DIR', '/data'))
DATA.mkdir(parents=True, exist_ok=True)
(DATA / 'photos').mkdir(exist_ok=True)
KEY = DATA / 'session.key'
if not KEY.exists():
    KEY.write_text(secrets.token_hex(32))
    KEY.chmod(0o600)

app = FastAPI(title='ZLINK Inventory', docs_url=None, redoc_url=None)
app.add_middleware(SessionMiddleware, secret_key=KEY.read_text().strip(), same_site='lax',
                   https_only=os.getenv('COOKIE_SECURE', 'false').lower() == 'true')


@contextmanager
def db():
    conn = sqlite3.connect(DATA / 'inventory.db', timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys=ON')
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


with db() as c:
    c.executescript('''
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL, brand TEXT, spec TEXT, location TEXT, photo TEXT);
    CREATE TABLE IF NOT EXISTS loans(id INTEGER PRIMARY KEY, item_id INTEGER NOT NULL REFERENCES items(id), user_id INTEGER NOT NULL REFERENCES users(id), start TEXT, due TEXT, location TEXT, status TEXT, returned TEXT);
    CREATE UNIQUE INDEX IF NOT EXISTS active_loan ON loans(item_id) WHERE status IN ('pending','approved','return_requested');
    ''')


def esc(v):
    return html.escape(str(v if v is not None else ''), quote=True)


def go(url='/'):
    return RedirectResponse(url, status_code=303)


def hash_password(p):
    salt = secrets.token_bytes(16)
    return salt.hex() + ':' + hashlib.pbkdf2_hmac('sha256', p.encode(), salt, 300000).hex()


def verify_password(p, saved):
    try:
        salt, digest = saved.split(':')
        test = hashlib.pbkdf2_hmac('sha256', p.encode(), bytes.fromhex(salt), 300000)
        return hmac.compare_digest(test.hex(), digest)
    except (ValueError, TypeError):
        return False


def current_user(r):
    uid = r.session.get('uid')
    if not uid:
        return None
    with db() as c:
        return c.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()


def require(r, admin=False):
    u = current_user(r)
    if not u:
        raise HTTPException(401, 'Login diperlukan')
    if admin and u['role'] != 'admin':
        raise HTTPException(403, 'Khusus admin')
    return u


def csrf(r):
    return r.session.setdefault('csrf', secrets.token_urlsafe(24))


def check_csrf(r, value):
    if not value or not hmac.compare_digest(str(value), str(r.session.get('csrf', ''))):
        raise HTTPException(403, 'Token formulir tidak valid')


def field(name, label, value='', kind='text'):
    return f'<label>{esc(label)}<input name="{esc(name)}" type="{esc(kind)}" value="{esc(value)}" required></label>'


def form(r, path, fields, button='Simpan', upload=False):
    enctype = 'enctype="multipart/form-data"' if upload else ''
    return (f'<form method="post" action="{esc(path)}" {enctype}>'
            f'<input type="hidden" name="csrf" value="{esc(csrf(r))}">'
            f'{fields}<button type="submit">{esc(button)}</button></form>')


CSS = '''body{font:15px system-ui;background:#f1f5f9;color:#17304c;margin:0}header{background:#153e69;color:white;padding:18px}header a{color:white;margin-right:12px}main{max-width:950px;margin:20px auto;padding:15px}.card{background:white;border-radius:12px;padding:18px;margin:12px 0;box-shadow:0 2px 10px #0001}input,textarea,select{display:block;width:100%;box-sizing:border-box;padding:10px;margin:6px 0 14px;border:1px solid #ccd5df;border-radius:7px}button,.btn{background:#17659d;color:white;border:0;padding:10px 14px;border-radius:7px;cursor:pointer;display:inline-block;text-decoration:none;margin:4px}label{display:block;font-weight:600}a{color:#17659d}img{max-width:250px;max-height:200px;object-fit:contain}table{width:100%;border-collapse:collapse}td,th{padding:10px;border-bottom:1px solid #ddd;text-align:left}.scroll{overflow:auto}nav form{display:inline}'''


def page(r, title, content):
    u = current_user(r)
    nav = '<a href="/">Inventaris</a><a href="/loans">Peminjaman</a>'
    if u:
        if u['role'] == 'admin':
            nav += '<a href="/users">Pengguna</a>'
        nav += ' ' + esc(u['username']) + form(r, '/logout', '', 'Keluar')
    return HTMLResponse('<!doctype html><html lang="id"><head><meta charset="utf-8">'
                        '<meta name="viewport" content="width=device-width,initial-scale=1">'
                        f'<title>{esc(title)} - ZLINK</title><style>{CSS}</style></head><body>'
                        f'<header><h2>ZLINK INVENTORY</h2><nav>{nav}</nav></header>'
                        f'<main><h1>{esc(title)}</h1>{content}</main></body></html>')


@app.get('/setup')
def setup(r: Request):
    with db() as c:
        count = c.execute('SELECT COUNT(*) FROM users').fetchone()[0]
    if count:
        return go('/login')
    fields = field('username', 'Username admin', 'admin') + field('password', 'Password minimal 8 karakter', kind='password')
    return page(r, 'Buat Admin Pertama', form(r, '/setup', fields, 'Buat Admin'))


@app.post('/setup')
def setup_post(r: Request, username: str = Form(...), password: str = Form(...), csrf_value: str = Form(..., alias='csrf')):
    check_csrf(r, csrf_value)
    if len(username.strip()) < 3 or len(password) < 8:
        raise HTTPException(400, 'Username minimal 3 dan password minimal 8 karakter')
    with db() as c:
        if c.execute('SELECT COUNT(*) FROM users').fetchone()[0] != 0:
            raise HTTPException(403, 'Admin sudah dibuat')
        c.execute('INSERT INTO users(username,password,role) VALUES(?,?,?)', (username.strip(), hash_password(password), 'admin'))
    return go('/login')


@app.get('/login')
def login(r: Request):
    return page(r, 'Login', form(r, '/login', field('username', 'Username') + field('password', 'Password', kind='password'), 'Masuk'))


@app.post('/login')
def login_post(r: Request, username: str = Form(...), password: str = Form(...), csrf_value: str = Form(..., alias='csrf')):
    check_csrf(r, csrf_value)
    with db() as c:
        u = c.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
    if not u or not verify_password(password, u['password']):
        raise HTTPException(401, 'Username atau password salah')
    r.session.clear()
    r.session['uid'] = u['id']
    csrf(r)
    return go('/')


@app.post('/logout')
def logout(r: Request, csrf_value: str = Form(..., alias='csrf')):
    check_csrf(r, csrf_value)
    r.session.clear()
    return go('/login')


@app.get('/')
def home(r: Request):
    with db() as c:
        count = c.execute('SELECT COUNT(*) FROM users').fetchone()[0]
    if not count:
        return go('/setup')
    u = current_user(r)
    if not u:
        return go('/login')
    with db() as c:
        rows = c.execute("SELECT i.*,l.status FROM items i LEFT JOIN loans l ON l.item_id=i.id AND l.status IN ('pending','approved','return_requested') ORDER BY i.id DESC").fetchall()
    content = '<a class="btn" href="/item/new">+ Tambah Alat</a>' if u['role'] == 'admin' else ''
    for i in rows:
        iid = i['id']
        image = f'<img src="/photo/{iid}">' if i['photo'] else ''
        content += ('<div class="card">' + image + f'<h3>{esc(i["name"])} ({esc(i["code"])})</h3>'
                    f'<p>Merek: {esc(i["brand"])}</p><p>Lokasi: {esc(i["location"])}</p>'
                    f'<p>Status: {esc(i["status"] or "Tersedia")}</p>'
                    f'<a class="btn" href="/item/{iid}">Detail</a></div>')
    return page(r, 'Daftar Inventaris', content or '<div class="card">Belum ada alat.</div>')


def editor(r, i=None):
    value = lambda k: i[k] if i else ''
    fields = ''.join(field(k, label, value(k)) for k, label in [('code', 'Kode alat'), ('name', 'Nama alat'), ('brand', 'Merek/model'), ('location', 'Lokasi')])
    fields += f'<label>Spesifikasi<textarea name="spec">{esc(value("spec"))}</textarea></label>'
    fields += '<label>Foto (maks 2 MB)<input type="file" name="photo" accept="image/jpeg,image/png,image/webp"></label>'
    action = f'/item/{i["id"]}/save' if i else '/item/save'
    return page(r, 'Form Alat', form(r, action, fields, 'Simpan', True))


@app.get('/item/new')
def new_item(r: Request):
    require(r, True)
    return editor(r)


@app.get('/item/{item_id}/edit')
def edit_item(r: Request, item_id: int):
    require(r, True)
    with db() as c:
        i = c.execute('SELECT * FROM items WHERE id=?', (item_id,)).fetchone()
    if not i:
        raise HTTPException(404)
    return editor(r, i)


async def save_item(r, csrf_value, code, name, brand, location, spec, photo, iid=None):
    require(r, True)
    check_csrf(r, csrf_value)
    filename = None
    if photo and photo.filename:
        raw = await photo.read(2097153)
        if len(raw) > 2097152:
            raise HTTPException(413, 'Foto maksimal 2 MB')
        if raw.startswith(b'\xff\xd8\xff'):
            ext = '.jpg'
        elif raw.startswith(b'\x89PNG\r\n\x1a\n'):
            ext = '.png'
        elif raw.startswith(b'RIFF') and raw[8:12] == b'WEBP':
            ext = '.webp'
        else:
            raise HTTPException(400, 'Format foto tidak didukung')
        filename = secrets.token_hex(16) + ext
        (DATA / 'photos' / filename).write_bytes(raw)
    with db() as c:
        try:
            if iid is not None:
                if not c.execute('SELECT id FROM items WHERE id=?', (iid,)).fetchone():
                    raise HTTPException(404)
                c.execute('UPDATE items SET code=?,name=?,brand=?,location=?,spec=? WHERE id=?', (code, name, brand, location, spec, iid))
            else:
                iid = c.execute('INSERT INTO items(code,name,brand,location,spec) VALUES(?,?,?,?,?)', (code, name, brand, location, spec)).lastrowid
            if filename:
                c.execute('UPDATE items SET photo=? WHERE id=?', (filename, iid))
        except sqlite3.IntegrityError:
            raise HTTPException(409, 'Kode alat sudah digunakan')
    return go(f'/item/{iid}')


@app.post('/item/save')
async def create_item(r: Request, csrf_value: str = Form(..., alias='csrf'), code: str = Form(...), name: str = Form(...), brand: str = Form(...), location: str = Form(...), spec: str = Form(''), photo: UploadFile = File(None)):
    return await save_item(r, csrf_value, code, name, brand, location, spec, photo)


@app.post('/item/{item_id}/save')
async def update_item(r: Request, item_id: int, csrf_value: str = Form(..., alias='csrf'), code: str = Form(...), name: str = Form(...), brand: str = Form(...), location: str = Form(...), spec: str = Form(''), photo: UploadFile = File(None)):
    return await save_item(r, csrf_value, code, name, brand, location, spec, photo, item_id)


@app.get('/photo/{item_id}')
def photo(r: Request, item_id: int):
    require(r)
    with db() as c:
        i = c.execute('SELECT photo FROM items WHERE id=?', (item_id,)).fetchone()
    if not i or not i['photo']:
        raise HTTPException(404)
    path = DATA / 'photos' / Path(i['photo']).name
    if not path.exists():
        raise HTTPException(404)
    return FileResponse(path)


@app.get('/item/{item_id}')
def detail(r: Request, item_id: int):
    u = require(r)
    with db() as c:
        i = c.execute('SELECT * FROM items WHERE id=?', (item_id,)).fetchone()
        history = c.execute('SELECT l.*,u.username FROM loans l JOIN users u ON u.id=l.user_id WHERE l.item_id=? ORDER BY l.id DESC', (item_id,)).fetchall()
    if not i:
        raise HTTPException(404)
    active = next((l for l in history if l['status'] in ('pending', 'approved', 'return_requested')), None)
    image = f'<img src="/photo/{item_id}">' if i['photo'] else ''
    content = ('<div class="card">' + image + f'<h2>{esc(i["name"])} ({esc(i["code"])})</h2>'
               f'<p>Merek: {esc(i["brand"])}</p><p>Spesifikasi: {esc(i["spec"])}</p><p>Lokasi: {esc(i["location"])}</p>')
    if u['role'] == 'admin':
        content += f'<a class="btn" href="/item/{item_id}/edit">Edit</a>'
    if not active:
        today = datetime.date.today().isoformat()
        fields = field('start', 'Tanggal pinjam', today, 'date') + field('due', 'Target kembali', today, 'date') + field('location', 'Lokasi penggunaan', i['location'])
        content += form(r, f'/item/{item_id}/request', fields, 'Ajukan pinjam')
    elif active['status'] == 'approved' and (u['role'] == 'admin' or active['user_id'] == u['id']):
        content += form(r, f'/loan/{active["id"]}/return-request', '', 'Ajukan kembali')
    content += '</div><h3>Riwayat</h3>'
    for l in history:
        content += f'<div class="card">{esc(l["username"])} | {esc(l["start"])} \u2192 {esc(l["due"])} | {esc(l["status"])} | Kembali: {esc(l["returned"])}</div>'
    return page(r, 'Detail Alat', content)


@app.post('/item/{item_id}/request')
def request_loan(r: Request, item_id: int, start: str = Form(...), due: str = Form(...), location: str = Form(...), csrf_value: str = Form(..., alias='csrf')):
    u = require(r)
    check_csrf(r, csrf_value)
    try:
        if datetime.date.fromisoformat(due) < datetime.date.fromisoformat(start):
            raise ValueError()
    except ValueError:
        raise HTTPException(400, 'Tanggal tidak valid')
    with db() as c:
        if not c.execute('SELECT id FROM items WHERE id=?', (item_id,)).fetchone():
            raise HTTPException(404)
        try:
            c.execute('INSERT INTO loans(item_id,user_id,start,due,location,status) VALUES(?,?,?,?,?,?)', (item_id, u['id'], start, due, location, 'pending'))
        except sqlite3.IntegrityError:
            raise HTTPException(409, 'Alat sudah diajukan atau dipinjam')
    return go(f'/item/{item_id}')


@app.get('/loans')
def loans(r: Request):
    u = require(r)
    sql = 'SELECT l.*,i.name,u.username FROM loans l JOIN items i ON i.id=l.item_id JOIN users u ON u.id=l.user_id '
    params = ()
    if u['role'] != 'admin':
        sql += 'WHERE l.user_id=? '
        params = (u['id'],)
    sql += 'ORDER BY l.id DESC'
    with db() as c:
        rows = c.execute(sql, params).fetchall()
    content = '<div class="scroll"><table><tr><th>Alat</th><th>Peminjam</th><th>Mulai</th><th>Target</th><th>Status</th><th>Aksi</th></tr>'
    for l in rows:
        actions = ''
        if u['role'] == 'admin' and l['status'] == 'pending':
            actions += form(r, f'/loan/{l["id"]}/approve', '', 'Setujui')
            actions += form(r, f'/loan/{l["id"]}/reject', '', 'Tolak')
        if u['role'] == 'admin' and l['status'] == 'return_requested':
            actions += form(r, f'/loan/{l["id"]}/confirm', field('location', 'Lokasi kembali', l['location']), 'Konfirmasi')
        content += (f'<tr><td>{esc(l["name"])}</td><td>{esc(l["username"])}</td><td>{esc(l["start"])}</td>'
                    f'<td>{esc(l["due"])}</td><td>{esc(l["status"])}</td><td>{actions}</td></tr>')
    return page(r, 'Peminjaman', content + '</table></div>')


@app.post('/loan/{loan_id}/{action}')
def loan_action(r: Request, loan_id: int, action: str, csrf_value: str = Form(..., alias='csrf'), location: str = Form('')):
    u = require(r)
    check_csrf(r, csrf_value)
    with db() as c:
        l = c.execute('SELECT * FROM loans WHERE id=?', (loan_id,)).fetchone()
        if not l:
            raise HTTPException(404)
        if action == 'return-request' and l['status'] == 'approved' and (u['role'] == 'admin' or l['user_id'] == u['id']):
            status = 'return_requested'
        elif u['role'] == 'admin' and action in ('approve', 'reject') and l['status'] == 'pending':
            status = 'approved' if action == 'approve' else 'rejected'
        elif u['role'] == 'admin' and action == 'confirm' and l['status'] == 'return_requested' and location.strip():
            status = 'returned'
        else:
            raise HTTPException(403, 'Aksi tidak diizinkan')
        returned = datetime.date.today().isoformat() if status == 'returned' else ''
        c.execute('UPDATE loans SET status=?,returned=? WHERE id=?', (status, returned, loan_id))
        if status == 'approved':
            c.execute('UPDATE items SET location=? WHERE id=?', (l['location'], l['item_id']))
        if status == 'returned':
            c.execute('UPDATE items SET location=? WHERE id=?', (location.strip(), l['item_id']))
    return go('/loans')


@app.get('/users')
def users(r: Request):
    require(r, True)
    with db() as c:
        rows = c.execute('SELECT username,role FROM users ORDER BY id').fetchall()
    fields = field('username', 'Username baru') + field('password', 'Password minimal 8 karakter', kind='password')
    fields += '<label>Hak akses<select name="role"><option value="borrower">Warga</option><option value="admin">Admin</option></select></label>'
    content = form(r, '/users', fields, 'Tambah pengguna')
    for x in rows:
        content += f'<div class="card">{esc(x["username"])} ({esc(x["role"])})</div>'
    return page(r, 'Pengguna', content)


@app.post('/users')
def add_user(r: Request, username: str = Form(...), password: str = Form(...), role: str = Form(...), csrf_value: str = Form(..., alias='csrf')):
    require(r, True)
    check_csrf(r, csrf_value)
    if len(username.strip()) < 3 or len(password) < 8 or role not in ('admin', 'borrower'):
        raise HTTPException(400, 'Data pengguna tidak valid')
    with db() as c:
        try:
            c.execute('INSERT INTO users(username,password,role) VALUES(?,?,?)', (username.strip(), hash_password(password), role))
        except sqlite3.IntegrityError:
            raise HTTPException(409, 'Username sudah digunakan')
    return go('/users')


# ===== ZLINK - Home Assistant Ingress compatibility =====
_INGRESS_RE = _re.compile(r"/api/hassio_ingress/[A-Za-z0-9_-]+")
_ATTR_RE = _re.compile(r'(href|src|action)="/(?!/)')


@app.middleware("http")
async def ingress_path_fix(request, call_next):
    response = await call_next(request)

    prefix = (request.headers.get("x-ingress-path") or "").rstrip("/")
    if not _INGRESS_RE.fullmatch(prefix):
        return response

    headers = dict(response.headers)
    raw_cookies = response.headers.getlist("set-cookie")

    loc = headers.get("location", "")
    if loc.startswith("/") and not loc.startswith("//"):
        headers["location"] = prefix + loc

    if "text/html" in headers.get("content-type", ""):
        body = b""
        async for chunk in response.body_iterator:
            body += chunk
        text = body.decode("utf-8")
        text = _ATTR_RE.sub(lambda m: f'{m.group(1)}="{prefix}/', text)
        body = text.encode("utf-8")
        for k in ("content-length", "set-cookie"):
            headers.pop(k, None)
        new = _Response(content=body, status_code=response.status_code,
                        headers=headers, media_type=None)
        for ck in raw_cookies:
            new.headers.append("set-cookie", ck)
        return new

    if "location" in headers:
        response.headers["location"] = headers["location"]
    return response
# ===== END ZLINK INGRESS =====
