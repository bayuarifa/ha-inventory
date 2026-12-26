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

# ==========================================
# ZLINK INVENTORY V0.1.1
# ==========================================

DATA = Path(os.getenv("DATA_DIR", "/data"))
DATA.mkdir(parents=True, exist_ok=True)

PHOTOS = DATA / "photos"
PHOTOS.mkdir(exist_ok=True)

DATABASE = DATA / "inventory.db"
KEYFILE = DATA / "session.key"

if not KEYFILE.exists():
    KEYFILE.write_text(secrets.token_hex(32))
    os.chmod(KEYFILE, 0o600)

app = FastAPI(
    title="ZLINK Inventory",
    docs_url=None,
    redoc_url=None
)

app.add_middleware(
    SessionMiddleware,
    secret_key=KEYFILE.read_text().strip(),
    same_site="lax",
    https_only=os.getenv("COOKIE_SECURE", "false") == "true"
)


# ==========================================
# DATABASE
# ==========================================

def db():
    conn = sqlite3.connect(DATABASE, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


with db() as conn:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS items (
        id INTEGER PRIMARY KEY,
        code TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        brand TEXT,
        spec TEXT,
        location TEXT,
        photo TEXT
    );

    CREATE TABLE IF NOT EXISTS loans (
        id INTEGER PRIMARY KEY,
        item_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        start TEXT,
        due TEXT,
        location TEXT,
        status TEXT,
        returned TEXT,
        FOREIGN KEY(item_id) REFERENCES items(id),
        FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE UNIQUE INDEX IF NOT EXISTS active_loan
    ON loans(item_id)
    WHERE status IN (
        'pending',
        'approved',
        'return_requested'
    );
    """)


# ==========================================
# HELPERS
# ==========================================

def esc(value):
    return html.escape(
        str(value if value is not None else ""),
        quote=True
    )


def redirect(path="/"):
    return RedirectResponse(path, status_code=303)


def password_hash(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        300000
    )
    return salt.hex() + ":" + digest.hex()


def verify_password(password, stored):
    try:
        salt, digest = stored.split(":")
        calculated = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            bytes.fromhex(salt),
            300000
        )
        return hmac.compare_digest(
            calculated.hex(),
            digest
        )
    except (ValueError, TypeError):
        return False


def current_user(request):
    uid = request.session.get("uid")

    if not uid:
        return None

    with db() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE id=?",
            (uid,)
        ).fetchone()


def require_login(request, admin=False):
    user = current_user(request)

    if not user:
        raise HTTPException(401, "Silakan login")

    if admin and user["role"] != "admin":
        raise HTTPException(403, "Hanya admin")

    return user


def csrf_token(request):
    return request.session.setdefault(
        "csrf",
        secrets.token_urlsafe(24)
    )


def check_csrf(request, value):
    expected = request.session.get("csrf", "")

    if not value or not hmac.compare_digest(
        str(value), str(expected)
    ):
        raise HTTPException(403, "Form tidak valid")


def field(name, label, value="", input_type="text"):
    return (
        f'<label>{esc(label)}'
        f'<input name="{esc(name)}" '
        f'type="{esc(input_type)}" '
        f'value="{esc(value)}" required>'
        f'</label>'
    )


def form(request, action, fields, button="Simpan", upload=False):
    token = csrf_token(request)

    enctype = (
        'enctype="multipart/form-data"'
        if upload else ""
    )

    return (
        f'<form method="post" action="{esc(action)}" {enctype}>'
        f'<input type="hidden" name="csrf" value="{esc(token)}">'
        f'{fields}'
        f'<button type="submit">{esc(button)}</button>'
        f'</form>'
    )


# ==========================================
# HTML
# ==========================================

CSS = """
body {
    margin: 0;
    background: #f1f5f9;
    color: #172b4d;
    font: 15px system-ui, sans-serif;
}

header {
    background: #153e69;
    color: white;
    padding: 18px;
}

header a {
    color: white;
    margin-right: 12px;
}

main {
    max-width: 1050px;
    margin: 20px auto;
    padding: 15px;
}

.card {
    background: white;
    padding: 18px;
    margin: 12px 0;
    border-radius: 12px;
    box-shadow: 0 2px 10px #0001;
}

input, textarea, select {
    display: block;
    width: 100%;
    box-sizing: border-box;
    padding: 10px;
    margin: 6px 0 15px;
    border: 1px solid #ccd5df;
    border-radius: 7px;
}

label {
    display: block;
    font-weight: 600;
}

button, .btn {
    background: #17659d;
    color: white;
    border: 0;
    padding: 10px 14px;
    border-radius: 7px;
    cursor: pointer;
    text-decoration: none;
    display: inline-block;
    margin: 4px;
}

a {
    color: #17659d;
}

img {
    max-width: 250px;
    max-height: 200px;
    object-fit: contain;
}

table {
    width: 100%;
    border-collapse: collapse;
}

td, th {
    padding: 10px;
    border-bottom: 1px solid #ddd;
    text-align: left;
}

.scroll {
    overflow-x: auto;
}

nav form {
    display: inline-block;
}

nav button {
    background: #456b8e;
}
"""


def page(request, title, content):
    csrf_token(request)
    user = current_user(request)

    nav = (
        '<a href="/">Inventaris</a>'
        '<a href="/loans">Peminjaman</a>'
    )

    if user:
        if user["role"] == "admin":
            nav += '<a href="/users">Pengguna</a>'

        nav += f'<span>{esc(user["username"])}</span>'

        nav += form(
            request,
            "/logout",
            "",
            "Keluar"
        )

    return HTMLResponse(
        '<!DOCTYPE html>'
        '<html lang="id">'
        '<head>'
        '<meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>{esc(title)} - ZLINK</title>'
        f'<style>{CSS}</style>'
        '</head>'
        '<body>'
        '<header>'
        '<h2>🔧 ZLINK INVENTORY</h2>'
        f'<nav>{nav}</nav>'
        '</header>'
        '<main>'
        f'<h1>{esc(title)}</h1>'
        f'{content}'
        '</main>'
        '</body>'
        '</html>'
    )


# ==========================================
# SETUP ADMIN
# ==========================================

@app.get("/setup")
def setup(request: Request):
    with db() as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

    if count:
        return redirect("/login")

    fields = (
        field("username", "Username Admin")
        + field("password", "Password minimal 12 karakter", input_type="password")
    )

    return page(
        request,
        "Buat Admin Pertama",
        form(request, "/setup", fields, "Buat Admin")
    )


@app.post("/setup")
def setup_post(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf: str = Form(...)
):
    check_csrf(request, csrf)

    if len(password) < 12 or len(username.strip()) < 3:
        raise HTTPException(400, "Username atau password terlalu pendek")

    with db() as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        if count:
            raise HTTPException(403)

        conn.execute(
            "INSERT INTO users(username,password,role) VALUES(?,?,?)",
            (username.strip(), password_hash(password), "admin")
        )
        conn.commit()

    return redirect("/login")


# ==========================================
# LOGIN
# ==========================================

@app.get("/login")
def login(request: Request):
    fields = (
        field("username", "Username")
        + field("password", "Password", input_type="password")
    )

    return page(
        request,
        "Login",
        form(request, "/login", fields, "Masuk")
    )


@app.post("/login")
def login_post(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf: str = Form(...)
):
    check_csrf(request, csrf)

    with db() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        ).fetchone()

    if not user or not verify_password(password, user["password"]):
        raise HTTPException(401, "Username atau password salah")

    request.session.clear()
    request.session["uid"] = user["id"]
    csrf_token(request)

    return redirect("/")


@app.post("/logout")
def logout(
    request: Request,
    csrf: str = Form(...)
):
    check_csrf(request, csrf)
    request.session.clear()
    return redirect("/login")


# ==========================================
# INVENTARIS
# ==========================================

@app.get("/")
def home(request: Request):
    with db() as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

    if not count:
        return redirect("/setup")

    user = current_user(request)

    if not user:
        return redirect("/login")

    with db() as conn:
        items = conn.execute("""
            SELECT i.*, l.status
            FROM items i
            LEFT JOIN loans l
            ON l.item_id=i.id
            AND l.status IN (
                'pending',
                'approved',
                'return_requested'
            )
            ORDER BY i.id DESC
        """).fetchall()

    content = ""

    if user["role"] == "admin":
        content += (
            '<a class="btn" href="/item/new">'
            '+ Tambah Alat</a>'
        )

    for item in items:
        item_id = item["id"]

        image = (
            f'<img src="/photo/{item_id}">'
            if item["photo"] else ""
        )

        content += (
            '<div class="card">'
            f'{image}'
            f'<h3>{esc(item["name"])} ({esc(item["code"])})</h3>'
            f'<p>Merek: {esc(item["brand"])}</p>'
            f'<p>Lokasi: {esc(item["location"])}</p>'
            f'<p>Status: {esc(item["status"] or "Tersedia")}</p>'
            f'<a class="btn" href="/item/{item_id}">Detail</a>'
            '</div>'
        )

    if not items:
        content += '<div class="card">Belum ada alat.</div>'

    return page(request, "Daftar Inventaris", content)


def item_editor(request, item=None):
    def value(key):
        return item[key] if item else ""

    fields = (
        field("code", "Kode Alat", value("code"))
        + field("name", "Nama Alat", value("name"))
        + field("brand", "Merek / Model", value("brand"))
        + field("location", "Lokasi", value("location"))
    )

    fields += (
        '<label>Spesifikasi'
        f'<textarea name="spec">{esc(value("spec"))}</textarea>'
        '</label>'
        '<label>Foto (maksimal 2 MB)'
        '<input type="file" name="photo" '
        'accept="image/jpeg,image/png,image/webp">'
        '</label>'
    )

    action = (
        f'/item/{item["id"]}/save'
        if item else "/item/save"
    )

    return page(
        request,
        "Form Alat",
        form(request, action, fields, "Simpan", upload=True)
    )


@app.get("/item/new")
def new_item(request: Request):
    require_login(request, admin=True)
    return item_editor(request)


@app.get("/item/{item_id}/edit")
def edit_item(request: Request, item_id: int):
    require_login(request, admin=True)

    with db() as conn:
        item = conn.execute(
            "SELECT * FROM items WHERE id=?",
            (item_id,)
        ).fetchone()

    if not item:
        raise HTTPException(404)

    return item_editor(request, item)


async def save_item(
    request, csrf, code, name, brand,
    location, spec, photo, item_id=None
):
    require_login(request, admin=True)
    check_csrf(request, csrf)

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

    with db() as conn:
        try:
            if item_id:
                conn.execute("""
                    UPDATE items
                    SET code=?,name=?,brand=?,location=?,spec=?
                    WHERE id=?
                """, (
                    code, name, brand, location, spec, item_id
                ))
            else:
                cursor = conn.execute("""
                    INSERT INTO items(code,name,brand,location,spec)
                    VALUES(?,?,?,?,?)
                """, (
                    code, name, brand, location, spec
                ))
                item_id = cursor.lastrowid

            if filename:
                conn.execute(
                    "UPDATE items SET photo=? WHERE id=?",
                    (filename, item_id)
                )

            conn.commit()

        except sqlite3.IntegrityError:
            raise HTTPException(409, "Kode alat sudah digunakan")

    return redirect(f"/item/{item_id}")


@app.post("/item/save")
async def create_item(
    request: Request,
    csrf: str = Form(...),
    code: str = Form(...),
    name: str = Form(...),
    brand: str = Form(...),
    location: str = Form(...),
    spec: str = Form(""),
    photo: UploadFile = File(None)
):
    return await save_item(
        request, csrf, code, name,
        brand, location, spec, photo
    )


@app.post("/item/{item_id}/save")
async def update_item(
    request: Request,
    item_id: int,
    csrf: str = Form(...),
    code: str = Form(...),
    name: str = Form(...),
    brand: str = Form(...),
    location: str = Form(...),
    spec: str = Form(""),
    photo: UploadFile = File(None)
):
    return await save_item(
        request, csrf, code, name,
        brand, location, spec, photo, item_id
    )


@app.get("/photo/{item_id}")
def get_photo(request: Request, item_id: int):
    require_login(request)

    with db() as conn:
        item = conn.execute(
            "SELECT photo FROM items WHERE id=?",
            (item_id,)
        ).fetchone()

    if not item or not item["photo"]:
        raise HTTPException(404)

    path = PHOTOS / Path(item["photo"]).name

    if not path.exists():
        raise HTTPException(404)

    return FileResponse(path)


# ==========================================
# DETAIL ALAT
# ==========================================

@app.get("/item/{item_id}")
def item_detail(request: Request, item_id: int):
    user = require_login(request)

    with db() as conn:
        item = conn.execute(
            "SELECT * FROM items WHERE id=?",
            (item_id,)
        ).fetchone()

        history = conn.execute("""
            SELECT l.*,u.username
            FROM loans l
            JOIN users u ON u.id=l.user_id
            WHERE l.item_id=?
            ORDER BY l.id DESC
        """, (item_id,)).fetchall()

    if not item:
        raise HTTPException(404)

    active = next(
        (
            loan for loan in history
            if loan["status"] in (
                "pending", "approved", "return_requested"
            )
        ),
        None
    )

    image = (
        f'<img src="/photo/{item_id}">'
        if item["photo"] else ""
    )

    content = (
        '<div class="card">'
        f'<h2>{esc(item["name"])} ({esc(item["code"])})</h2>'
        f'{image}'
        f'<p>Merek: {esc(item["brand"])}</p>'
        f'<p>Spesifikasi: {esc(item["spec"])}</p>'
        f'<p>Lokasi: {esc(item["location"])}</p>'
    )

    if user["role"] == "admin":
        content += (
            f'<a class="btn" href="/item/{item_id}/edit">'
            'Edit Alat</a>'
        )

    if not active:
        today = datetime.date.today().isoformat()

        fields = (
            field("start", "Tanggal Pinjam", today, "date")
            + field("due", "Target Kembali", today, "date")
            + field("location", "Lokasi Penggunaan", item["location"])
        )

        content += form(
            request,
            f"/item/{item_id}/request",
            fields,
            "Ajukan Peminjaman"
        )

    elif (
        active["status"] == "approved"
        and (
            user["role"] == "admin"
            or active["user_id"] == user["id"]
        )
    ):
        content += form(
            request,
            f'/loan/{active["id"]}/return-request',
            "",
            "Ajukan Pengembalian"
        )

    content += '</div><h3>Riwayat Peminjaman</h3>'

    for loan in history:
        content += (
            '<div class="card">'
            f'{esc(loan["username"])} | '
            f'{esc(loan["start"])} → {esc(loan["due"])} | '
            f'{esc(loan["status"])} | '
            f'Kembali: {esc(loan["returned"])}'
            '</div>'
        )

    return page(request, "Detail Alat", content)


# ==========================================
# PENGAJUAN PEMINJAMAN
# ==========================================

@app.post("/item/{item_id}/request")
def request_loan(
    request: Request,
    item_id: int,
    start: str = Form(...),
    due: str = Form(...),
    location: str = Form(...),
    csrf: str = Form(...)
):
    user = require_login(request)
    check_csrf(request, csrf)

    try:
        start_date = datetime.date.fromisoformat(start)
        due_date = datetime.date.fromisoformat(due)

        if due_date < start_date:
            raise ValueError()
    except ValueError:
        raise HTTPException(400, "Tanggal tidak valid")

    with db() as conn:
        try:
            conn.execute("""
                INSERT INTO loans(
                    item_id,user_id,start,due,location,status
                )
                VALUES(?,?,?,?,?,?)
            """, (
                item_id, user["id"], start, due,
                location, "pending"
            ))
            conn.commit()
        except sqlite3.IntegrityError:
            raise HTTPException(
                409, "Alat sudah diajukan atau dipinjam"
            )

    return redirect(f"/item/{item_id}")


# ==========================================
# DAFTAR PEMINJAMAN
# ==========================================

@app.get("/loans")
def loan_list(request: Request):
    user = require_login(request)

    sql = """
        SELECT l.*,i.name,u.username
        FROM loans l
        JOIN items i ON i.id=l.item_id
        JOIN users u ON u.id=l.user_id
    """

    params = ()

    if user["role"] != "admin":
        sql += " WHERE l.user_id=?"
        params = (user["id"],)

    sql += " ORDER BY l.id DESC"

    with db() as conn:
        loans = conn.execute(sql, params).fetchall()

    content = (
        '<div class="scroll"><table>'
        '<tr>'
        '<th>Alat</th><th>Peminjam</th>'
        '<th>Mulai</th><th>Target</th>'
        '<th>Status</th><th>Aksi</th>'
        '</tr>'
    )

    for loan in loans:
        actions = ""

        if user["role"] == "admin":
            if loan["status"] == "pending":
                actions += form(
                    request,
                    f'/loan/{loan["id"]}/approve',
                    "",
                    "Setujui"
                )
                actions += form(
                    request,
                    f'/loan/{loan["id"]}/reject',
                    "",
                    "Tolak"
                )

            elif loan["status"] == "return_requested":
                fields = field(
                    "location",
                    "Lokasi Pengembalian",
                    loan["location"]
                )

                actions += form(
                    request,
                    f'/loan/{loan["id"]}/confirm',
                    fields,
                    "Konfirmasi Kembali"
                )

        content += (
            '<tr>'
            f'<td>{esc(loan["name"])}</td>'
            f'<td>{esc(loan["username"])}</td>'
            f'<td>{esc(loan["start"])}</td>'
            f'<td>{esc(loan["due"])}</td>'
            f'<td>{esc(loan["status"])}</td>'
            f'<td>{actions}</td>'
            '</tr>'
        )

    content += '</table></div>'

    return page(request, "Peminjaman", content)


# ==========================================
# PERSETUJUAN DAN PENGEMBALIAN
# ==========================================

@app.post("/loan/{loan_id}/{action}")
def loan_action(
    request: Request,
    loan_id: int,
    action: str,
    csrf: str = Form(...),
    location: str = Form("")
):
    user = require_login(request)
    check_csrf(request, csrf)

    with db() as conn:
        loan = conn.execute(
            "SELECT * FROM loans WHERE id=?",
            (loan_id,)
        ).fetchone()

        if not loan:
            raise HTTPException(404)

        status = None

        if (
            action == "return-request"
            and loan["status"] == "approved"
            and (
                user["role"] == "admin"
                or loan["user_id"] == user["id"]
            )
        ):
            status = "return_requested"

        elif (
            user["role"] == "admin"
            and action in ("approve", "reject")
            and loan["status"] == "pending"
        ):
            status = (
                "approved"
                if action == "approve"
                else "rejected"
            )

        elif (
            user["role"] == "admin"
            and action == "confirm"
            and loan["status"] == "return_requested"
            and location.strip()
        ):
            status = "returned"

        if status is None:
            raise HTTPException(403, "Aksi tidak diizinkan")

        returned = (
            datetime.date.today().isoformat()
            if status == "returned" else ""
        )

        conn.execute(
            "UPDATE loans SET status=?,returned=? WHERE id=?",
            (status, returned, loan_id)
        )

        if status == "approved":
            conn.execute(
                "UPDATE items SET location=? WHERE id=?",
                (loan["location"], loan["item_id"])
            )

        if status == "returned":
            conn.execute(
                "UPDATE items SET location=? WHERE id=?",
                (location.strip(), loan["item_id"])
            )

        conn.commit()

    return redirect("/loans")


# ==========================================
# MANAJEMEN PENGGUNA
# ==========================================

@app.get("/users")
def users(request: Request):
    require_login(request, admin=True)

    with db() as conn:
        users = conn.execute(
            "SELECT username,role FROM users ORDER BY id"
        ).fetchall()

    fields = (
        field("username", "Username Baru")
        + field(
            "password",
            "Password minimal 12 karakter",
            input_type="password"
        )
        + '<label>Hak Akses'
        + '<select name="role">'
        + '<option value="borrower">Warga / Peminjam</option>'
        + '<option value="admin">Admin</option>'
        + '</select></label>'
    )

    content = form(
        request,
        "/users",
        fields,
        "Tambah Pengguna"
    )

    for user in users:
        content += (
            '<div class="card">'
            f'{esc(user["username"])} ({esc(user["role"])})'
            '</div>'
        )

    return page(request, "Manajemen Pengguna", content)


@app.post("/users")
def add_user(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    role: str = Form(...),
    csrf: str = Form(...)
):
    require_login(request, admin=True)
    check_csrf(request, csrf)

    if (
        len(username.strip()) < 3
        or len(password) < 12
        or role not in ("admin", "borrower")
    ):
        raise HTTPException(400, "Data pengguna tidak valid")

    with db() as conn:
        try:
            conn.execute("""
                INSERT INTO users(username,password,role)
                VALUES(?,?,?)
            """, (
                username.strip(),
                password_hash(password),
                role
            ))
            conn.commit()
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Username sudah digunakan")

    return redirect("/users")
