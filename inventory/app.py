import os, sqlite3, secrets, hashlib, hmac, html, datetime
import re as _re
from pathlib import Path
from contextlib import contextmanager
from fastapi import FastAPI, Request, Form, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import Response as _Response

# ZLINK INVENTORY v0.3.1
# Peran   : admin (owner), tim (tim internal), borrower (warga)
# Barang  : Inventory ZLINK atau Inventory Gang, dengan jumlah (qty)
# Pinjaman: diajukan warga/tim, atau dicatat langsung oleh admin

DATA = Path(os.getenv('DATA_DIR', '/data'))
DATA.mkdir(parents=True, exist_ok=True)
(DATA / 'photos').mkdir(exist_ok=True)
KEY = DATA / 'session.key'
if not KEY.exists():
    KEY.write_text(secrets.token_hex(32))
    KEY.chmod(0o600)

ROLES = {'admin': 'Admin', 'tim': 'Tim Internal', 'borrower': 'Warga'}
OWNERS = {'pribadi': 'Inventory ZLINK', 'gang': 'Inventory Gang'}
STATUS = {
    'pending': 'Menunggu persetujuan',
    'approved': 'Dipinjam',
    'return_requested': 'Menunggu konfirmasi kembali',
    'returned': 'Sudah kembali',
    'rejected': 'Ditolak',
    'cancelled': 'Dibatalkan',
}
ACTIVE = ('pending', 'approved', 'return_requested')
ACTIVE_SQL = "('pending','approved','return_requested')"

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
    CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL, brand TEXT, spec TEXT, location TEXT, photo TEXT, owner_type TEXT NOT NULL DEFAULT 'pribadi', qty INTEGER NOT NULL DEFAULT 1);
    CREATE TABLE IF NOT EXISTS loans(id INTEGER PRIMARY KEY, item_id INTEGER NOT NULL REFERENCES items(id), user_id INTEGER NOT NULL REFERENCES users(id), start TEXT, due TEXT, location TEXT, status TEXT, returned TEXT, borrower TEXT, qty INTEGER NOT NULL DEFAULT 1, note TEXT, lost INTEGER NOT NULL DEFAULT 0);
    DROP INDEX IF EXISTS active_loan;
    ''')
    # migrasi aman untuk database versi lama (hanya menambah kolom)
    have = {row[1] for row in c.execute('PRAGMA table_info(items)')}
    if 'owner_type' not in have:
        c.execute("ALTER TABLE items ADD COLUMN owner_type TEXT NOT NULL DEFAULT 'pribadi'")
    if 'qty' not in have:
        c.execute('ALTER TABLE items ADD COLUMN qty INTEGER NOT NULL DEFAULT 1')
    have = {row[1] for row in c.execute('PRAGMA table_info(loans)')}
    for col, ddl in (('borrower', 'TEXT'), ('qty', 'INTEGER NOT NULL DEFAULT 1'), ('note', 'TEXT'), ('lost', 'INTEGER NOT NULL DEFAULT 0')):
        if col not in have:
            c.execute('ALTER TABLE loans ADD COLUMN ' + col + ' ' + ddl)


# ---------------------------------------------------------------- util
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


def is_staff(u):
    return bool(u) and u['role'] in ('admin', 'tim')


def require(r, admin=False, staff=False):
    u = current_user(r)
    if not u:
        raise HTTPException(401, 'Login diperlukan')
    if admin and u['role'] != 'admin':
        raise HTTPException(403, 'Khusus admin')
    if staff and not is_staff(u):
        raise HTTPException(403, 'Khusus admin atau tim internal')
    return u


def csrf(r):
    return r.session.setdefault('csrf', secrets.token_urlsafe(24))


def check_csrf(r, value):
    if not value or not hmac.compare_digest(str(value), str(r.session.get('csrf', ''))):
        raise HTTPException(403, 'Token formulir tidak valid')


def parse_int(v, lo, hi, label):
    try:
        n = int(str(v).strip())
    except ValueError:
        raise HTTPException(400, label + ' tidak valid')
    if n < lo or n > hi:
        raise HTTPException(400, label + ' harus antara ' + str(lo) + ' dan ' + str(hi))
    return n


def parse_dates(start, due):
    try:
        a = datetime.date.fromisoformat(start)
        b = datetime.date.fromisoformat(due)
    except ValueError:
        raise HTTPException(400, 'Tanggal tidak valid')
    if b < a:
        raise HTTPException(400, 'Target kembali tidak boleh sebelum tanggal pinjam')
    return a.isoformat(), b.isoformat()


def clean(v, limit=120):
    return (v or '').strip()[:limit]


# ---------------------------------------------------------------- html
def field(name, label, value='', kind='text', required=True):
    req = ' required' if required else ''
    return ('<label>' + esc(label) + '<input name="' + esc(name) + '" type="' + esc(kind)
            + '" value="' + esc(value) + '"' + req + '></label>')


def num_field(name, label, value, lo, hi):
    return ('<label>' + esc(label) + '<input name="' + esc(name) + '" type="number" min="' + str(lo)
            + '" max="' + str(hi) + '" value="' + esc(value) + '" required></label>')


def select_field(name, label, options, selected):
    opts = ''
    for k, v in options.items():
        sel = ' selected' if k == selected else ''
        opts += '<option value="' + esc(k) + '"' + sel + '>' + esc(v) + '</option>'
    return '<label>' + esc(label) + '<select name="' + esc(name) + '">' + opts + '</select></label>'


def form(r, path, fields, button='Simpan', upload=False):
    enctype = ' enctype="multipart/form-data"' if upload else ''
    return ('<form method="post" action="' + esc(path) + '"' + enctype + '>'
            '<input type="hidden" name="csrf" value="' + esc(csrf(r)) + '">'
            + fields + '<button type="submit">' + esc(button) + '</button></form>')


CSS = '''body{font:15px system-ui;background:#f1f5f9;color:#17304c;margin:0}header{background:#153e69;color:white;padding:18px}header a{color:white;margin-right:12px}main{max-width:950px;margin:20px auto;padding:15px}.card{background:white;border-radius:12px;padding:18px;margin:12px 0;box-shadow:0 2px 10px #0001}input,textarea,select{display:block;width:100%;box-sizing:border-box;padding:10px;margin:6px 0 14px;border:1px solid #ccd5df;border-radius:7px}button,.btn{background:#17659d;color:white;border:0;padding:10px 14px;border-radius:7px;cursor:pointer;display:inline-block;text-decoration:none;margin:4px}.btn.alt{background:#6b8097}label{display:block;font-weight:600}a{color:#17659d}img{max-width:250px;max-height:200px;object-fit:contain}table{width:100%;border-collapse:collapse}td,th{padding:10px;border-bottom:1px solid #ddd;text-align:left;vertical-align:top}.scroll{overflow:auto}nav form{display:inline}.tag{display:inline-block;background:#e3edf7;border-radius:20px;padding:2px 10px;font-size:13px}.late{display:inline-block;background:#fde2e2;color:#a11;border-radius:20px;padding:2px 10px;font-size:13px;font-weight:700}.muted{color:#566b82;margin:4px 0}details{margin-top:12px}summary{cursor:pointer;font-weight:600}'''


def page(r, title, content):
    u = current_user(r)
    nav = '<a href="/">Inventaris</a><a href="/loans">Peminjaman</a>'
    if u:
        if u['role'] == 'admin':
            nav += '<a href="/users">Pengguna</a>'
        nav += (' ' + esc(u['username']) + ' <span class="tag">' + esc(ROLES.get(u['role'], u['role']))
                + '</span> ' + form(r, '/logout', '', 'Keluar'))
    return HTMLResponse('<!doctype html><html lang="id"><head><meta charset="utf-8">'
                        '<meta name="viewport" content="width=device-width,initial-scale=1">'
                        '<title>' + esc(title) + ' - ZLINK</title><style>' + CSS + '</style></head><body>'
                        '<header><h2>ZLINK INVENTORY</h2><nav>' + nav + '</nav></header>'
                        '<main><h1>' + esc(title) + '</h1>' + content + '</main></body></html>')


# ---------------------------------------------------------------- login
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


# ---------------------------------------------------------------- daftar barang
def is_late(status, due, today):
    return status in ('approved', 'return_requested') and bool(due) and due < today


@app.get('/')
def home(r: Request, jenis: str = '', q: str = ''):
    with db() as c:
        count = c.execute('SELECT COUNT(*) FROM users').fetchone()[0]
    if not count:
        return go('/setup')
    u = current_user(r)
    if not u:
        return go('/login')
    today = datetime.date.today().isoformat()
    sql = ('SELECT i.*, COALESCE((SELECT SUM(l.qty) FROM loans l WHERE l.item_id=i.id AND l.status IN '
           + ACTIVE_SQL + '),0) AS held FROM items i WHERE 1=1')
    params = []
    if jenis in OWNERS:
        sql += ' AND i.owner_type=?'
        params.append(jenis)
    q = clean(q, 80)
    if q:
        sql += ' AND (i.name LIKE ? OR i.code LIKE ? OR i.location LIKE ? OR i.brand LIKE ?)'
        params += ['%' + q + '%'] * 4
    sql += ' ORDER BY i.id DESC'
    holders = {}
    with db() as c:
        rows = c.execute(sql, params).fetchall()
        if is_staff(u):
            for h in c.execute('SELECT l.item_id,l.qty,l.status,l.due,l.location,COALESCE(l.borrower,u.username) AS who '
                               'FROM loans l JOIN users u ON u.id=l.user_id WHERE l.status IN ' + ACTIVE_SQL + ' ORDER BY l.id'):
                holders.setdefault(h['item_id'], []).append(h)
    tabs = ('<p><a class="btn' + '' + '" href="/">Semua</a>'
            '<a class="btn alt" href="/?jenis=pribadi">Inventory ZLINK</a>'
            '<a class="btn alt" href="/?jenis=gang">Inventory Gang</a></p>')
    search = ('<form method="get" action="/"><input name="q" placeholder="Cari nama, kode, lokasi" value="' + esc(q) + '">'
              '<input type="hidden" name="jenis" value="' + esc(jenis if jenis in OWNERS else '') + '">'
              '<button type="submit">Cari</button></form>')
    content = ('<a class="btn" href="/item/new">+ Tambah Barang</a>' if is_staff(u) else '') + tabs + search
    for i in rows:
        iid = i['id']
        avail = i['qty'] - i['held']
        image = '<img src="/photo/' + str(iid) + '">' if i['photo'] else ''
        brand = '<p class="muted">Merek: ' + esc(i['brand']) + '</p>' if i['brand'] else ''
        hold_html = ''
        for h in holders.get(iid, []):
            line = (esc(h['who']) + ' - ' + esc(h['location']) + ' x' + str(h['qty'])
                    + ' (' + esc(STATUS.get(h['status'], h['status'])) + ', batas ' + esc(h['due']) + ')')
            if is_late(h['status'], h['due'], today):
                line += ' <span class="late">TERLAMBAT</span>'
            hold_html += '<p class="muted">&#8627; ' + line + '</p>'
        content += ('<div class="card">' + image
                    + '<h3>' + esc(i['name']) + ' (' + esc(i['code']) + ') <span class="tag">'
                    + esc(OWNERS.get(i['owner_type'], i['owner_type'])) + '</span></h3>'
                    + brand
                    + '<p class="muted">Disimpan di: ' + esc(i['location']) + '</p>'
                    + '<p><b>Tersedia: ' + str(avail) + ' dari ' + str(i['qty']) + '</b></p>'
                    + hold_html
                    + '<a class="btn" href="/item/' + str(iid) + '">Detail</a></div>')
    if not rows:
        content += '<div class="card">Belum ada barang yang cocok.</div>'
    return page(r, 'Daftar Inventaris', content)


def editor(r, i=None):
    def val(k, default=''):
        return i[k] if i and i[k] is not None else default
    fields = (field('code', 'Kode barang', val('code')) + field('name', 'Nama barang', val('name'))
              + select_field('owner_type', 'Masuk ke inventory', OWNERS, val('owner_type', 'pribadi'))
              + num_field('qty', 'Jumlah total', val('qty', 1), 1, 100000)
              + field('brand', 'Merek/model (boleh kosong)', val('brand'), required=False)
              + field('location', 'Lokasi simpan', val('location'))
              + '<label>Spesifikasi<textarea name="spec">' + esc(val('spec')) + '</textarea></label>'
              + '<label>Foto (maks 2 MB)<input type="file" name="photo" accept="image/jpeg,image/png,image/webp"></label>')
    action = '/item/' + str(i['id']) + '/save' if i else '/item/save'
    return page(r, 'Form Barang', form(r, action, fields, 'Simpan', True))


@app.get('/item/new')
def new_item(r: Request):
    require(r, staff=True)
    return editor(r)


@app.get('/item/{item_id}/edit')
def edit_item(r: Request, item_id: int):
    require(r, staff=True)
    with db() as c:
        i = c.execute('SELECT * FROM items WHERE id=?', (item_id,)).fetchone()
    if not i:
        raise HTTPException(404)
    return editor(r, i)


async def save_item(r, csrf_value, code, name, brand, location, spec, photo, owner_type, qty, iid=None):
    require(r, staff=True)
    check_csrf(r, csrf_value)
    code, name, location = clean(code, 60), clean(name), clean(location)
    if not code or not name or not location:
        raise HTTPException(400, 'Kode, nama, dan lokasi wajib diisi')
    if owner_type not in OWNERS:
        raise HTTPException(400, 'Pilihan inventory tidak valid')
    qty = parse_int(qty, 1, 100000, 'Jumlah')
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
                held = c.execute('SELECT COALESCE(SUM(qty),0) FROM loans WHERE item_id=? AND status IN ' + ACTIVE_SQL, (iid,)).fetchone()[0]
                if qty < held:
                    raise HTTPException(409, 'Jumlah total tidak boleh di bawah jumlah yang sedang dipinjam (' + str(held) + ')')
                c.execute('UPDATE items SET code=?,name=?,brand=?,location=?,spec=?,owner_type=?,qty=? WHERE id=?',
                          (code, name, clean(brand), location, spec, owner_type, qty, iid))
            else:
                iid = c.execute('INSERT INTO items(code,name,brand,location,spec,owner_type,qty) VALUES(?,?,?,?,?,?,?)',
                                (code, name, clean(brand), location, spec, owner_type, qty)).lastrowid
            if filename:
                c.execute('UPDATE items SET photo=? WHERE id=?', (filename, iid))
        except sqlite3.IntegrityError:
            raise HTTPException(409, 'Kode barang sudah digunakan')
    return go('/item/' + str(iid))


@app.post('/item/save')
async def create_item(r: Request, csrf_value: str = Form(..., alias='csrf'), code: str = Form(...), name: str = Form(...),
                      brand: str = Form(''), location: str = Form(...), spec: str = Form(''),
                      owner_type: str = Form('pribadi'), qty: str = Form('1'), photo: UploadFile = File(None)):
    return await save_item(r, csrf_value, code, name, brand, location, spec, photo, owner_type, qty)


@app.post('/item/{item_id}/save')
async def update_item(r: Request, item_id: int, csrf_value: str = Form(..., alias='csrf'), code: str = Form(...), name: str = Form(...),
                      brand: str = Form(''), location: str = Form(...), spec: str = Form(''),
                      owner_type: str = Form('pribadi'), qty: str = Form('1'), photo: UploadFile = File(None)):
    return await save_item(r, csrf_value, code, name, brand, location, spec, photo, owner_type, qty, item_id)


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


# ---------------------------------------------------------------- pinjaman
def confirm_form(r, l, label):
    fields = (num_field('lost', 'Jumlah hilang/rusak (0 jika utuh)', 0, 0, l['qty'])
              + field('note', 'Catatan kondisi (boleh kosong)', '', required=False))
    return form(r, '/loan/' + str(l['id']) + '/confirm', fields, label)


def loan_actions(r, u, l):
    own = l['user_id'] == u['id']
    can_process = is_staff(u) and (u['role'] == 'admin' or not own)
    st = l['status']
    lid = str(l['id'])
    out = ''
    if st == 'pending':
        if can_process:
            out += form(r, '/loan/' + lid + '/approve', '', 'Setujui') + form(r, '/loan/' + lid + '/reject', '', 'Tolak')
        if own:
            out += form(r, '/loan/' + lid + '/cancel', '', 'Batalkan')
    elif st == 'approved':
        if can_process:
            out += confirm_form(r, l, 'Catat kembali')
        elif own:
            out += form(r, '/loan/' + lid + '/return-request', '', 'Ajukan pengembalian')
    elif st == 'return_requested':
        if can_process:
            out += confirm_form(r, l, 'Konfirmasi kembali')
    return out


def create_loan(c, item_id, user_id, borrower, location, qty, start, due, note, status):
    c.execute('BEGIN IMMEDIATE')
    item = c.execute('SELECT * FROM items WHERE id=?', (item_id,)).fetchone()
    if not item:
        raise HTTPException(404)
    held = c.execute('SELECT COALESCE(SUM(qty),0) FROM loans WHERE item_id=? AND status IN ' + ACTIVE_SQL, (item_id,)).fetchone()[0]
    avail = item['qty'] - held
    if qty > avail:
        raise HTTPException(409, 'Stok tersedia hanya ' + str(avail))
    c.execute('INSERT INTO loans(item_id,user_id,borrower,location,qty,start,due,note,status,returned,lost) VALUES(?,?,?,?,?,?,?,?,?,?,0)',
              (item_id, user_id, borrower, location, qty, start, due, note, status, ''))


@app.get('/item/{item_id}')
def detail(r: Request, item_id: int):
    u = require(r)
    today = datetime.date.today().isoformat()
    with db() as c:
        i = c.execute('SELECT * FROM items WHERE id=?', (item_id,)).fetchone()
        rows = c.execute('SELECT l.*,COALESCE(l.borrower,u.username) AS who FROM loans l JOIN users u ON u.id=l.user_id '
                         'WHERE l.item_id=? ORDER BY l.id DESC', (item_id,)).fetchall()
    if not i:
        raise HTTPException(404)
    held = sum(l['qty'] for l in rows if l['status'] in ACTIVE)
    avail = i['qty'] - held
    image = '<img src="/photo/' + str(item_id) + '">' if i['photo'] else ''
    content = ('<div class="card">' + image + '<h2>' + esc(i['name']) + ' (' + esc(i['code']) + ') <span class="tag">'
               + esc(OWNERS.get(i['owner_type'], i['owner_type'])) + '</span></h2>'
               + '<p>Merek: ' + esc(i['brand']) + '</p><p>Spesifikasi: ' + esc(i['spec']) + '</p>'
               + '<p>Disimpan di: ' + esc(i['location']) + '</p>'
               + '<p><b>Tersedia: ' + str(avail) + ' dari ' + str(i['qty']) + '</b></p>')
    if is_staff(u):
        content += '<a class="btn" href="/item/' + str(item_id) + '/edit">Edit barang</a>'
    if avail > 0:
        td = datetime.date.today().isoformat()
        req_fields = (num_field('qty', 'Jumlah dipinjam', 1, 1, avail)
                      + field('location', 'Rumah / lokasi penggunaan (contoh: A12)')
                      + field('start', 'Tanggal pinjam', td, 'date') + field('due', 'Target kembali', td, 'date')
                      + field('note', 'Keperluan (boleh kosong)', '', required=False))
        content += '<details open><summary>Ajukan peminjaman</summary>' + form(r, '/item/' + str(item_id) + '/request', req_fields, 'Ajukan pinjam') + '</details>'
        if u['role'] == 'admin':
            rec_fields = (field('borrower', 'Nama peminjam') + num_field('qty', 'Jumlah dipinjam', 1, 1, avail)
                          + field('location', 'Rumah / lokasi barang saat ini')
                          + field('start', 'Tanggal pinjam', td, 'date') + field('due', 'Target kembali', td, 'date')
                          + field('note', 'Catatan (boleh kosong)', '', required=False))
            content += ('<details><summary>Catat pinjaman langsung (admin)</summary>'
                        + form(r, '/item/' + str(item_id) + '/record', rec_fields, 'Catat sebagai sedang dipinjam') + '</details>')
    else:
        content += '<p class="muted">Semua stok sedang dipinjam.</p>'
    content += '</div>'
    visible = rows if is_staff(u) else [l for l in rows if l['user_id'] == u['id']]
    content += '<h3>' + ('Riwayat dan posisi barang' if is_staff(u) else 'Pinjaman Anda untuk barang ini') + '</h3>'
    if not visible:
        content += '<div class="card muted">Belum ada riwayat.</div>'
    for l in visible:
        line = (esc(l['who']) + ' - ' + esc(l['location']) + ' x' + str(l['qty']) + ' | ' + esc(l['start']) + ' &rarr; ' + esc(l['due'])
                + ' | ' + esc(STATUS.get(l['status'], l['status'])))
        if is_late(l['status'], l['due'], today):
            line += ' <span class="late">TERLAMBAT</span>'
        if l['returned']:
            line += ' | kembali ' + esc(l['returned'])
        if l['lost']:
            line += ' | hilang/rusak ' + str(l['lost'])
        if l['note']:
            line += '<br><span class="muted">' + esc(l['note']) + '</span>'
        content += '<div class="card">' + line + loan_actions(r, u, l) + '</div>'
    return page(r, 'Detail Barang', content)


@app.post('/item/{item_id}/request')
def request_loan(r: Request, item_id: int, start: str = Form(...), due: str = Form(...), location: str = Form(...),
                 qty: str = Form('1'), note: str = Form(''), csrf_value: str = Form(..., alias='csrf')):
    u = require(r)
    check_csrf(r, csrf_value)
    start, due = parse_dates(start, due)
    qty = parse_int(qty, 1, 100000, 'Jumlah')
    location = clean(location)
    if not location:
        raise HTTPException(400, 'Rumah / lokasi wajib diisi')
    with db() as c:
        create_loan(c, item_id, u['id'], u['username'], location, qty, start, due, clean(note, 300), 'pending')
    return go('/item/' + str(item_id))


@app.post('/item/{item_id}/record')
def record_loan(r: Request, item_id: int, borrower: str = Form(...), start: str = Form(...), due: str = Form(...),
                location: str = Form(...), qty: str = Form('1'), note: str = Form(''), csrf_value: str = Form(..., alias='csrf')):
    u = require(r, admin=True)
    check_csrf(r, csrf_value)
    start, due = parse_dates(start, due)
    qty = parse_int(qty, 1, 100000, 'Jumlah')
    borrower, location = clean(borrower), clean(location)
    if not borrower or not location:
        raise HTTPException(400, 'Nama peminjam dan lokasi wajib diisi')
    with db() as c:
        create_loan(c, item_id, u['id'], borrower, location, qty, start, due, clean(note, 300), 'approved')
    return go('/item/' + str(item_id))


@app.get('/loans')
def loans(r: Request):
    u = require(r)
    today = datetime.date.today().isoformat()
    sql = ('SELECT l.*,i.name,i.code,COALESCE(l.borrower,u.username) AS who FROM loans l '
           'JOIN items i ON i.id=l.item_id JOIN users u ON u.id=l.user_id ')
    params = ()
    if not is_staff(u):
        sql += 'WHERE l.user_id=? '
        params = (u['id'],)
    sql += 'ORDER BY l.id DESC'
    with db() as c:
        rows = c.execute(sql, params).fetchall()
    active = [l for l in rows if l['status'] in ACTIVE]
    active.sort(key=lambda l: (not is_late(l['status'], l['due'], today), l['due'] or ''))
    history = [l for l in rows if l['status'] not in ACTIVE]

    def table(items):
        out = ('<div class="scroll"><table><tr><th>Barang</th><th>Peminjam</th><th>Lokasi</th><th>Jml</th>'
               '<th>Mulai</th><th>Target</th><th>Status</th><th>Aksi</th></tr>')
        for l in items:
            st = esc(STATUS.get(l['status'], l['status']))
            if is_late(l['status'], l['due'], today):
                st += ' <span class="late">TERLAMBAT</span>'
            if l['lost']:
                st += ' (hilang/rusak ' + str(l['lost']) + ')'
            out += ('<tr><td><a href="/item/' + str(l['item_id']) + '">' + esc(l['name']) + '</a></td><td>' + esc(l['who'])
                    + '</td><td>' + esc(l['location']) + '</td><td>' + str(l['qty']) + '</td><td>' + esc(l['start'])
                    + '</td><td>' + esc(l['due']) + '</td><td>' + st + '</td><td>' + loan_actions(r, u, l) + '</td></tr>')
        return out + '</table></div>'
    content = '<h3>Sedang dipinjam / menunggu</h3>' + (table(active) if active else '<div class="card muted">Tidak ada.</div>')
    content += '<h3>Riwayat selesai</h3>' + (table(history) if history else '<div class="card muted">Belum ada.</div>')
    return page(r, 'Peminjaman', content)


@app.post('/loan/{loan_id}/{action}')
def loan_action(r: Request, loan_id: int, action: str, csrf_value: str = Form(..., alias='csrf'),
                lost: str = Form('0'), note: str = Form('')):
    u = require(r)
    check_csrf(r, csrf_value)
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        l = c.execute('SELECT * FROM loans WHERE id=?', (loan_id,)).fetchone()
        if not l:
            raise HTTPException(404)
        own = l['user_id'] == u['id']
        can_process = is_staff(u) and (u['role'] == 'admin' or not own)
        st = l['status']
        n_lost = 0
        if action == 'cancel' and st == 'pending' and own:
            new = 'cancelled'
        elif action == 'return-request' and st == 'approved' and (own or is_staff(u)):
            new = 'return_requested'
        elif can_process and action in ('approve', 'reject') and st == 'pending':
            new = 'approved' if action == 'approve' else 'rejected'
        elif can_process and action == 'confirm' and st in ('approved', 'return_requested'):
            n_lost = parse_int(lost, 0, l['qty'], 'Jumlah hilang/rusak')
            new = 'returned'
        else:
            raise HTTPException(403, 'Aksi tidak diizinkan')
        if new == 'returned':
            extra = clean(note, 200)
            merged = (l['note'] + ' | ' if l['note'] else '') + 'Kembali: ' + extra if extra else l['note']
            c.execute('UPDATE loans SET status=?,returned=?,lost=?,note=? WHERE id=?',
                      (new, datetime.date.today().isoformat(), n_lost, merged, loan_id))
            if n_lost:
                c.execute('UPDATE items SET qty=qty-? WHERE id=?', (n_lost, l['item_id']))
        else:
            c.execute('UPDATE loans SET status=? WHERE id=?', (new, loan_id))
    return go('/loans')


# ---------------------------------------------------------------- pengguna
@app.get('/users')
def users(r: Request):
    me = require(r, admin=True)
    with db() as c:
        rows = c.execute('SELECT id,username,role FROM users ORDER BY id').fetchall()
    fields = (field('username', 'Username baru') + field('password', 'Password minimal 8 karakter', kind='password')
              + select_field('role', 'Hak akses', ROLES, 'borrower'))
    content = '<div class="card"><h3>Tambah pengguna</h3>' + form(r, '/users', fields, 'Tambah pengguna') + '</div><h3>Daftar pengguna</h3>'
    for x in rows:
        tag = '<span class="tag">' + esc(ROLES.get(x['role'], x['role'])) + '</span>'
        if x['id'] == me['id']:
            content += '<div class="card">' + esc(x['username']) + ' ' + tag + ' (akun Anda)</div>'
        else:
            content += ('<div class="card">' + esc(x['username']) + ' ' + tag
                        + form(r, '/users/' + str(x['id']) + '/role', select_field('role', 'Hak akses', ROLES, x['role']), 'Ubah hak akses') + '</div>')
    return page(r, 'Pengguna', content)


@app.post('/users')
def add_user(r: Request, username: str = Form(...), password: str = Form(...), role: str = Form(...), csrf_value: str = Form(..., alias='csrf')):
    require(r, admin=True)
    check_csrf(r, csrf_value)
    if len(username.strip()) < 3 or len(password) < 8 or role not in ROLES:
        raise HTTPException(400, 'Data pengguna tidak valid')
    with db() as c:
        try:
            c.execute('INSERT INTO users(username,password,role) VALUES(?,?,?)', (username.strip(), hash_password(password), role))
        except sqlite3.IntegrityError:
            raise HTTPException(409, 'Username sudah digunakan')
    return go('/users')


@app.post('/users/{user_id}/role')
def change_role(r: Request, user_id: int, role: str = Form(...), csrf_value: str = Form(..., alias='csrf')):
    me = require(r, admin=True)
    check_csrf(r, csrf_value)
    if role not in ROLES:
        raise HTTPException(400, 'Hak akses tidak valid')
    if user_id == me['id']:
        raise HTTPException(400, 'Hak akses akun sendiri tidak bisa diubah')
    with db() as c:
        if not c.execute('SELECT id FROM users WHERE id=?', (user_id,)).fetchone():
            raise HTTPException(404)
        c.execute('UPDATE users SET role=? WHERE id=?', (role, user_id))
    return go('/users')


# ===== ZLINK - Home Assistant Ingress compatibility =====
_INGRESS_RE = _re.compile(r"/api/hassio_ingress/[A-Za-z0-9_-]+")
_ATTR_RE = _re.compile(r'(href|src|action)="/(?!/)')


@app.middleware("http")
async def ingress_path_fix(request, call_next):
    response = await call_next(request)

    # HA 2026.12+ mengirim X-Forwarded-Prefix; X-Ingress-Path (lama) cukup sebagai cadangan.
    prefix = (request.headers.get("x-forwarded-prefix") or request.headers.get("x-ingress-path") or "").rstrip("/")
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
        text = _ATTR_RE.sub(lambda m: m.group(1) + '="' + prefix + '/', text)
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
