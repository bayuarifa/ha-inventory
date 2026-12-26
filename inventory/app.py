import os
import sqlite3
import secrets
import hashlib
import hmac
import html
import datetime
from pathlib import Path

from fastapi import FastAPI, Request, Form, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse
from starlette.middleware.sessions import SessionMiddleware

# ZLINK INVENTORY V0.1.2

DATA = Path(os.getenv("DATA_DIR", "/data"))
DATA.mkdir(parents=True, exist_ok=True)
PHOTOS = DATA / "photos"
PHOTOS.mkdir(exist_ok=True)

KEY = DATA / "session.key"
if not KEY.exists():
    KEY.write_text(secrets.token_hex(32))
    os.chmod(KEY, 0o600)

app = FastAPI(docs_url=None, redoc_url=None)
app.add_middleware(
    SessionMiddleware,
    secret_key=KEY.read_text().strip(),
    same_site="lax",
    https_only=os.getenv("COOKIE_SECURE", "false") == "true"
)

def db():
    c = sqlite3.connect(DATA / "inventory.db", timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE,
        password TEXT,
        role TEXT
    );
    CREATE TABLE IF NOT EXISTS items(
        id INTEGER PRIMARY KEY,
        code TEXT UNIQUE,
        name TEXT,
        brand TEXT,
        spec TEXT,
        location TEXT,
        photo TEXT
    );
    CREATE TABLE IF NOT EXISTS loans(
        id INTEGER PRIMARY KEY,
        item_id INTEGER,
        user_id INTEGER,
        start TEXT,
        due TEXT,
        location TEXT,
        status TEXT,
        returned TEXT
    );
    CREATE UNIQUE INDEX IF NOT EXISTS active_loan
    ON loans(item_id)
    WHERE status IN ('pending','approved','return_requested');
    """)

def esc(x):
    return html.escape(str(x if x is not None else ""), quote=True)

def go(path="/"):
    return RedirectResponse(path, status_code=303)

def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt, 300000
    )
    return salt.hex() + ":" + digest.hex()

def verify_password(password, stored):
    try:
        salt, digest = stored.split(":")
        result = hashlib.pbkdf2_hmac(
            "sha256", password.encode(),
            bytes.fromhex(salt), 300000
        )
        return hmac.compare_digest(result.hex(), digest)
    except (ValueError, TypeError):
        return False

def user(request):
    uid = request.session.get("uid")
    if not uid:
        return None
    with db() as c:
        return c.execute(
            "SELECT * FROM users WHERE id=?", (uid,)
        ).fetchone()

def require(request, admin=False):
    u = user(request)
    if not u:
        raise HTTPException(401, "Silakan login")
    if admin and u["role"] != "admin":
        raise HTTPException(403, "Hanya admin")
    return u

def token(request):
    return request.session.setdefault(
        "csrf", secrets.token_urlsafe(24)
    )

def check_token(request, value):
    if not value or not hmac.compare_digest(
        value, request.session.get("csrf", "")
    ):
        raise HTTPException(403, "Form tidak valid")

def field(name, label, value="", kind="text"):
    return (
        f'<label>{esc(label)}'
        f'<input name="{esc(name)}" type="{kind}" '
        f'value="{esc(value)}" required></label>'
    )

def form(request, action, fields, button="Simpan", upload=False):
    enctype = 'enctype="multipart/form-data"' if upload else ""
    return (
        f'<form method="post" action="{esc(action)}" {enctype}>'
        f'<input type="hidden" name="csrf" value="{token(request)}">'
        f'{fields}<button>{esc(button)}</button></form>'
    )

CSS = """
body{font:15px system-ui;background:#f1f5f9;color:#17304c;margin:0}
header{background:#153e69;color:white;padding:18px}
header a{color:white;margin-right:12px}
main{max-width:950px;margin:20px auto;padding:15px}
.card{background:white;border-radius:12px;padding:18px;margin:12px 0;
box-shadow:0 2px 10px #0001}
input,textarea,select{display:block;width:100%;box-sizing:border-box;
padding:10px;margin:6px 0 14px;border:1px solid #ccd5df;border-radius:7px}
button,.btn{background:#17659d;color:white;border:0;padding:10px 14px;
border-radius:7px;cursor:pointer;display:inline-block;text-decoration:none;
margin:4px}
label{display:block;font-weight:600}
a{color:#17659d}
img{max-width:250px;max-height:200px;object-fit:contain}
table{width:100%;border-collapse:collapse}
td,th{padding:10px;border-bottom:1px solid #ddd;text-align:left}
.scroll{overflow:auto}
nav form{display:inline}
"""

def page(request, title, content):
    token(request)
    u = user(request)
    nav = '<a href="/">Inventaris</a><a href="/loans">Peminjaman</a>'
    if u:
        if u["role"] == "admin":
            nav += '<a href="/users">Pengguna</a>'
        nav += f' {esc(u["username"])} '
        nav += form(request, "/logout", "", "Keluar")
    return HTMLResponse(
        '<!doctype html><html lang="id"><head>'
        '<meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{esc(title)} - ZLINK</title><style>{CSS}</style>'
        '</head><body><header><h2>🔧 ZLINK INVENTORY</h2>'
        f'<nav>{nav}</nav></header><main>'
        f'<h1>{esc(title)}</h1>{content}</main></body></html>'
    )

@app.get("/setup")
def setup(request: Request):
    with db() as c:
        count = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count:
        return go("/login")
    fields = (
        field("username", "Username Admin", "admin")
        + field("password", "Password minimal 8 karakter", kind="password")
    )
    return page(
        request, "Buat Admin Pertama",
        form(request, "/setup", fields, "Buat Admin")
    )

@app.post("/setup")
def setup_post(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf: str = Form(...)
):
    check_token(request, csrf)
    if len(username.strip()) < 3 or len(password) < 8:
        raise HTTPException(400, "Username minimal 3 dan password minimal 8 karakter")
    with db() as c:
        if c.execute("SELECT COUNT(*) FROM users").fetchone()raise HTTPException(403)
        c.execute(
            "INSERT INTO users(username,password,role) VALUES(?,?,?)",
            (username.strip(), hash_password(password), "admin")
        )
        c.commit()
    return go("/login")

@app.get("/login")
def login(request: Request):
    fields = (
        field("username", "Username")
        + field("password", "Password", kind="password")
    )
    return page(request, "Login", form(request, "/login", fields, "Masuk"))

@app.post("/login")
def login_post(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf: str = Form(...)
):
    check_token(request, csrf)
    with db() as c:
        u = c.execute(
            "SELECT * FROM users WHERE username=?", (username,)
        ).fetchone()
    if not u or not verify_password(password, u["password"]):
        raise HTTPException(401, "Username atau password salah")
    request.session.clear()
    request.session["uid"] = u["id"]
    token(request)
    return go("/")

@app.post("/logout")
def logout(request: Request, csrf: str = Form(...)):
    check_token(request, csrf)
    request.session.clear()
    return go("/login")

@app.get("/")
def home(request: Request):
    with db() as c:
        count = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if not count:
        return go("/setup")
    u = user(request)
    if not u:
        return go("/login")
    with db() as c:
        rows = c.execute("""
            SELECT i.*,l.status FROM items i
            LEFT JOIN loans l ON l.item_id=i.id
            AND l.status IN ('pending','approved','return_requested')
            ORDER BY i.id DESC
        """).fetchall()
    content = (
        '<a class="btn" href="/item/new">+ Tambah Alat</a>'
        if u["role"] == "admin" else ""
    )
    for i in rows:
        iid = i["id"]
        image = f'<img src="/photo/{iid}">' if i["photo"] else ""
        content += (
            '<div class="card">'
            f'{image}<h3>{esc(i["name"])} ({esc(i["code"])})</h3>'
            f'<p>Merek: {esc(i["brand"])}</p>'
            f'<p>Lokasi: {esc(i["location"])}</p>'
            f'<p>Status: {esc(i["status"] or "Tersedia")}</p>'
            f'<a class="btn" href="/item/{iid}">Detail</a></div>'
        )
    if not rows:
        content += '<div class="card">Belum ada alat.</div>'
    return page(request, "Daftar Inventaris", content)

def editor(request, item=None):
    def val(k):
        return item[k] if item else ""
    fields = (
        field("code", "Kode Alat", val("code"))
        + field("name", "Nama Alat", val("name"))
        + field("brand", "Merek / Model", val("brand"))
        + field("location", "Lokasi", val("location"))
        + f'<label>Spesifikasi<textarea name="spec">{esc(val("spec"))}</textarea></label>'
        + '<label>Foto (maks 2 MB)'
        + '<input type="file" name="photo" accept="image/png,image/jpeg,image/webp">'
        + '</label>'
    )
    action = f'/item/{item["id"]}/save' if item else "/item/save"
    return page(request, "Form Alat", form(request, action, fields, "Simpan", True))

@app.get("/item/new")
def new_item(request: Request):
    require(request, True)
    return editor(request)

@app.get("/item/{item_id}/edit")
def edit_item(request: Request, item_id: int):
    require(request, True)
    with db() as c:
        i = c.execute("SELECT * FROM items WHERE id=?", (item_id,)).fetchone()
    if not i:
        raise HTTPException(404)
    return editor(request, i)

async def save_item(request, csrf, code, name, brand, location, spec, photo, iid=None):
    require(request, True)
    check_token(request, csrf)
    filename = None
    if photo and photo.filename:
        raw = await photo.read(2097153)
        if len(raw) > 2097152:
            raise HTTPException(413, "Foto maksimal 2 MB")
        if raw.startswith(b"\xff\xd8\xff"):
            ext = ".jpg"
        elif raw.startswith(b"\x89PNG\r\n\x1a\n"):
            ext = ".png"
        elif raw.startswith(b"RIFF") and raw[8:12] == b"WEBP":
            ext = ".webp"
        else:
            raise HTTPException(400, "Format foto tidak didukung")
        filename = secrets.token_hex(16) + ext
        (PHOTOS / filename).write_bytes(raw)
    with db() as c:
        try:
            if iid:
                c.execute(
                    "UPDATE items SET code=?,name=?,brand=?,location=?,spec=? WHERE id=?",
                    (code, name, brand, location, spec, iid)
                )
            else:
                iid = c.execute(
                    "INSERT INTO items(code,name,brand,location,spec) VALUES(?,?,?,?,?)",
                    (code, name, brand, location, spec)
                ).lastrowid
            if filename:
                c.execute("UPDATE items SET photo=? WHERE id=?", (filename, iid))
            c.commit()
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Kode alat sudah digunakan")
    return go(f"/item/{iid}")

@app.post("/item/save")
async def create_item(
    request: Request, csrf: str = Form(...),
    code: str = Form(...), name: str = Form(...),
    brand: str = Form(...), location: str = Form(...),
    spec: str = Form(""), photo: UploadFile = File(None)
):
    return await save_item(request, csrf, code, name, brand, location, spec, photo)

@app.post("/item/{item_id}/save")
async def update_item(
    request: Request, item_id: int, csrf: str = Form(...),
    code: str = Form(...), name: str = Form(...),
    brand: str = Form(...), location: str = Form(...),
    spec: str = Form(""), photo: UploadFile = File(None)
):
    return await save_item(
        request, csrf, code, name, brand, location, spec, photo, item_id
    )

@app.get("/photo/{item_id}")
def photo(request: Request, item_id: int):
    require(request)
    with db() as c:
        i = c.execute("SELECT photo FROM items WHERE id=?", (item_id,)).fetchone()
    if not i or not i["photo"]:
        raise HTTPException(404)
    p = PHOTOS / Path(i["photo"]).name
    if not p.exists():
        raise HTTPException(404)
    return FileResponse(p)

@app.get("/item/{item_id}")
def detail(request: Request, item_id: int):
    u = require(request)
    with db() as c:
        i = c.execute("SELECT * FROM items WHERE id=?", (item_id,)).fetchone()
        history = c.execute("""
            SELECT l.*,u.username FROM loans l
            JOIN users u ON u.id=l.user_id
            WHERE l.item_id=? ORDER BY l.id DESC
        """, (item_id,)).fetchall()
    if not i:
        raise HTTPException(404)
    active = next(
        (l for l in history if l["status"] in
         ("pending", "approved", "return_requested")), None
    )
    image = f'<img src="/photo/{item_id}">' if i["photo"] else ""
    content = (
        '<div class="card">'
        f'<h2>{esc(i["name"])} ({esc(i["code"])})</h2>{image}'
        f'<p>Merek: {esc(i["brand"])}</p>'
        f'<p>Spesifikasi: {esc(i["spec"])}</p>'
        f'<p>Lokasi: {esc(i["location"])}</p>'
    )
    if u["role"] == "admin":
        content += f'<a class="btn" href="/item/{item_id}/edit">Edit Alat</a>'
    if not active:
        today = datetime.date.today().isoformat()
        fields = (
            field("start", "Tanggal Pinjam", today, "date")
            + field("due", "Target Kembali", today, "date")
            + field("location", "Lokasi Penggunaan", i["location"])
        )
        content += form(
            request, f"/item/{item_id}/request", fields, "Ajukan Pinjam"
        )
    elif active["status"] == "approved" and (
        u["role"] == "admin" or active["user_id"] == u["id"]
    ):
        content += form(
            request, f'/loan/{active["id"]}/return-request',
            "", "Ajukan Pengembalian"
        )
    content += '</div><h3>Riwayat</h3>'
    for l in history:
        content += (
            '<div class="card">'
            f'{esc(l["username"])} | {esc(l["start"])} → {esc(l["due"])} | '
            f'{esc(l["status"])} | Kembali: {esc(l["returned"])}'
            '</div>'
        )
    return page(request, "Detail Alat", content)

@app.post("/item/{item_id}/request")
def request_loan(
    request: Request, item_id: int,
    start: str = Form(...), due: str = Form(...),
    location: str = Form(...), csrf: str = Form(...)
):
    u = require(request)
    check_token(request, csrf)
    try:
        if datetime.date.fromisoformat(due) < datetime.date.fromisoformat(start):
            raise ValueError()
    except ValueError:
        raise HTTPException(400, "Tanggal tidak valid")
    with db() as c:
        try:
            c.execute(
                "INSERT INTO loans(item_id,user_id,start,due,location,status) "
                "VALUES(?,?,?,?,?,?)",
                (item_id, u["id"], start, due, location, "pending")
            )
            c.commit()
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Alat sudah diajukan atau dipinjam")
    return go(f"/item/{item_id}")

@app.get("/loans")
def loans(request: Request):
    u = require(request)
    sql = (
        "SELECT l.*,i.name,u.username FROM loans l "
        "JOIN items i ON i.id=l.item_id "
        "JOIN users u ON u.id=l.user_id "
    )
    params = ()
    if u["role"] != "admin":
        sql += "WHERE l.user_id=? "
        params = (u["id"],)
    sql += "ORDER BY l.id DESC"
    with db() as c:
        rows = c.execute(sql, params).fetchall()
    content = (
        '<div class="scroll"><table><tr>'
        '<th>Alat</th><th>Peminjam</th><th>Mulai</th>'
        '<th>Target</th><th>Status</th><th>Aksi</th></tr>'
    )
    for l in rows:
        actions = ""
        if u["role"] == "admin":
            if l["status"] == "pending":
                actions += form(
                    request, f'/loan/{l["id"]}/approve', "", "Setujui"
                )
                actions += form(
                    request, f'/loan/{l["id"]}/reject', "", "Tolak"
                )
            elif l["status"] == "return_requested":
                actions += form(
                    request, f'/loan/{l["id"]}/confirm',
                    field("location", "Lokasi Kembali", l["location"]),
                    "Konfirmasi"
                )
        content += (
            '<tr>'
            f'<td>{esc(l["name"])}</td>'
            f'<td>{esc(l["username"])}</td>'
            f'<td>{esc(l["start"])}</td>'
            f'<td>{esc(l["due"])}</td>'
            f'<td>{esc(l["status"])}</td>'
            f'<td>{actions}</td></tr>'
        )
    return page(request, "Peminjaman", content + "</table></div>")

@app.post("/loan/{loan_id}/{action}")
def loan_action(
    request: Request, loan_id: int, action: str,
    csrf: str = Form(...), location: str = Form("")
):
    u = require(request)
    check_token(request, csrf)
    with db() as c:
        l = c.execute("SELECT * FROM loans WHERE id=?", (loan_id,)).fetchone()
        if not l:
            raise HTTPException(404)
        status = None
        if action == "return-request" and l["status"] == "approved" and (
            u["role"] == "admin" or l["user_id"] == u["id"]
        ):
            status = "return_requested"
        elif u["role"] == "admin" and action in ("approve", "reject") and (
            l["status"] == "pending"
        ):
            status = "approved" if action == "approve" else "rejected"
        elif u["role"] == "admin" and action == "confirm" and (
            l["status"] == "return_requested" and location.strip()
        ):
            status = "returned"
        if not status:
            raise HTTPException(403, "Aksi tidak diizinkan")
        returned = (
            datetime.date.today().isoformat()
            if status == "returned" else ""
        )
        c.execute(
            "UPDATE loans SET status=?,returned=? WHERE id=?",
            (status, returned, loan_id)
        )
        if status == "approved":
            c.execute(
                "UPDATE items SET location=? WHERE id=?",
                (l["location"], l["item_id"])
            )
        if status == "returned":
            c.execute(
                "UPDATE items SET location=? WHERE id=?",
                (location.strip(), l["item_id"])
            )
        c.commit()
    return go("/loans")

@app.get("/users")
def users(request: Request):
    require(request, True)
    with db() as c:
        rows = c.execute(
            "SELECT username,role FROM users ORDER BY id"
        ).fetchall()
    fields = (
        field("username", "Username Baru")
        + field("password", "Password minimal 8 karakter", kind="password")
        + '<label>Hak Akses<select name="role">'
        '<option value="borrower">Warga</option>'
        '<option value="admin">Admin</option>'
        '</select></label>'
    )
    content = form(request, "/users", fields, "Tambah Pengguna")
    for u in rows:
        content += (
            f'<div class="card">{esc(u["username"])} '
            f'({esc(u["role"])})</div>'
        )
    return page(request, "Pengguna", content)

@app.post("/users")
def add_user(
    request: Request, username: str = Form(...),
    password: str = Form(...), role: str = Form(...),
    csrf: str = Form(...)
):
    require(request, True)
    check_token(request, csrf)
    if len(username.strip()) < 3 or len(password) < 8:
        raise HTTPException(400, "Username atau password terlalu pendek")
    if role not in ("admin", "borrower"):
        raise HTTPException(400, "Role tidak valid")
    with db() as c:
        try:
            c.execute(
                "INSERT INTO users(username,password,role) VALUES(?,?,?)",
                (username.strip(), hash_password(password), role)
            )
            c.commit()
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Username sudah dipakai")
    return go("/users")
