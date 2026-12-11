"""教材用の小さな複数サイト CMS（main ブランチ＝脆弱性のある構成）。

実在の製品のコードではない。公表された構造（CMS の脆弱性を狙った不正アクセスで、
不正なアカウントの生成と既存アカウントのパスワードの書き換えが起きた）を、
自作の欠陥で置き換えて再現する。
"""
import html
import os
import secrets

import psycopg
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-multisite-cms-lab"
CMS_VERSION = "1.4.2"
PENDING_UPDATE = "1.4.3"  # 修正版の適用を「予定」したまま、まだ当てていない
SESSION_COOKIE = "lab_cms_session"

app = FastAPI(title="Lab Multisite CMS")


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def page(title: str, body: str) -> HTMLResponse:
    return HTMLResponse(
        "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\">"
        f"<title>{html.escape(title)}</title></head><body>{body}</body></html>"
    )


@app.get("/ready")
def ready():
    with db() as conn:
        n_sites = conn.execute("SELECT count(*) FROM lab_sites").fetchone()[0]
    return {
        "service": SERVICE_ID,
        "variant": "vulnerable-main",
        "cms_version": CMS_VERSION,
        "pending_update": PENDING_UPDATE,
        "sites": n_sites,
    }


# ---------------------------------------------------------------- 公開ページ
@app.get("/", response_class=HTMLResponse)
def index():
    with db() as conn:
        rows = conn.execute("SELECT slug, title FROM lab_sites ORDER BY site_id").fetchall()
    items = "".join(
        f'<li><a href="/sites/{html.escape(s)}">{html.escape(t)}</a></li>' for s, t in rows
    )
    return page("Lab CMS 預かりサイト一覧（架空）", f"<h1>Lab CMS 預かりサイト一覧（架空）</h1><ul>{items}</ul>")


@app.get("/sites/{slug}", response_class=HTMLResponse)
def site_page(slug: str):
    with db() as conn:
        row = conn.execute("SELECT title, owner_label FROM lab_sites WHERE slug = %s", (slug,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    title, owner = row
    return page(title, f"<h1>{html.escape(title)}</h1><p>{html.escape(owner)}</p>"
                       "<p>お問い合わせは POST /contact で受け付けます（教材用）。</p>")


class Inquiry(BaseModel):
    site_slug: str = Field(max_length=64)
    name: str = Field(min_length=1, max_length=100)
    email: str = Field(min_length=3, max_length=200)
    phone: str = Field(default="", max_length=32)
    message: str = Field(min_length=1, max_length=2000)


@app.post("/contact", status_code=201)
def contact(body: Inquiry):
    with db() as conn:
        site = conn.execute("SELECT site_id FROM lab_sites WHERE slug = %s", (body.site_slug,)).fetchone()
        if not site:
            raise HTTPException(status_code=404, detail="not_found")
        conn.execute(
            "INSERT INTO lab_inquiries (site_id, sender_name, sender_email, sender_phone, message) "
            "VALUES (%s, %s, %s, %s, %s)",
            (site[0], body.name, body.email, body.phone, body.message),
        )
    return {"status": "received"}


# ---------------------------------------------------------------- 管理画面
ADMIN_HTML = """<h1 id="lab-cms-admin-screen">Lab CMS 管理画面</h1>
<p>ログインは POST /cms-api/login（JSON：username, password）。セッションはクッキーで持ちます。</p>"""


@app.get("/cms-admin/", response_class=HTMLResponse)
def admin_screen():
    return page("Lab CMS 管理画面", ADMIN_HTML)


class Login(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=200)


@app.post("/cms-api/login")
def login(body: Login, response: Response):
    with db() as conn:
        row = conn.execute(
            "SELECT user_id, username, role FROM cms_users "
            "WHERE username = %s AND password_hash = crypt(%s, password_hash)",
            (body.username, body.password),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=401, detail="login_failed")
        token = secrets.token_urlsafe(32)
        conn.execute("INSERT INTO cms_sessions (token, user_id) VALUES (%s, %s)", (token, row[0]))
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="strict", path="/")
    return {"status": "ok", "username": row[1], "role": row[2]}


def current_user(request: Request):
    """クッキーのセッションから (user_id, username, role) を返す。無ければ None。"""
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    with db() as conn:
        return conn.execute(
            "SELECT u.user_id, u.username, u.role FROM cms_sessions s "
            "JOIN cms_users u ON u.user_id = s.user_id WHERE s.token = %s",
            (token,),
        ).fetchone()


def require_admin(request: Request):
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="authentication_required")
    if user[2] != "administrator":
        raise HTTPException(status_code=403, detail="forbidden")
    return user


@app.get("/cms-api/me")
def me(request: Request):
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="authentication_required")
    return {"username": user[1], "role": user[2]}


@app.get("/cms-api/users")
def list_users(request: Request):
    require_admin(request)
    with db() as conn:
        rows = conn.execute("SELECT username, display_name, role FROM cms_users ORDER BY user_id").fetchall()
    return {"users": [{"username": u, "display_name": d, "role": r} for u, d, r in rows]}


class NewUser(BaseModel):
    username: str = Field(pattern=r"^[a-z0-9_]{3,40}$")
    password: str = Field(min_length=8, max_length=200)
    role: str = Field(pattern=r"^(administrator|editor)$")
    display_name: str = Field(default="", max_length=100)
    email: str = Field(default="", max_length=200)


@app.post("/cms-api/users", status_code=201)
def create_user(body: NewUser):
    # 教材用の欠陥（修正版 1.4.3 で直る想定）：旧版互換の登録処理が残っていて、
    # 依頼したのが誰か（ログインしているか・管理者か）を確かめず、役割も依頼どおりに作る。
    with db() as conn:
        exists = conn.execute("SELECT 1 FROM cms_users WHERE username = %s", (body.username,)).fetchone()
        if exists:
            raise HTTPException(status_code=409, detail="username_taken")
        conn.execute(
            "INSERT INTO cms_users (username, display_name, email, role, password_hash) "
            "VALUES (%s, %s, %s, %s, crypt(%s, gen_salt('bf', 8)))",
            (body.username, body.display_name, body.email, body.role, body.password),
        )
    return {"status": "created", "username": body.username, "role": body.role}


class PasswordChange(BaseModel):
    new_password: str = Field(min_length=8, max_length=200)
    reset_key: str = Field(default="", max_length=200)
    current_password: str = Field(default="", max_length=200)


@app.post("/cms-api/users/{username}/password")
def change_password(username: str, body: PasswordChange):
    # 教材用の欠陥（修正版 1.4.3 で直る想定）：旧版の再設定処理が、再設定キーが
    # 「入っているか」だけを見て、正しいキーかどうか・誰の依頼かを確かめない。
    if not body.reset_key:
        raise HTTPException(status_code=400, detail="reset_key_required")
    with db() as conn:
        cur = conn.execute(
            "UPDATE cms_users SET password_hash = crypt(%s, gen_salt('bf', 8)), updated_at = now() "
            "WHERE username = %s",
            (body.new_password, username),
        )
        if cur.rowcount != 1:
            raise HTTPException(status_code=404, detail="not_found")
    return {"status": "password_updated", "username": username}


@app.get("/cms-api/inquiries")
def list_inquiries(request: Request):
    # 管理者なら、全サイトの問い合わせの氏名・連絡先・本文をそのまま読める
    require_admin(request)
    with db() as conn:
        rows = conn.execute(
            "SELECT s.slug, i.sender_name, i.sender_email, i.sender_phone, i.message "
            "FROM lab_inquiries i JOIN lab_sites s ON s.site_id = i.site_id ORDER BY i.inquiry_id"
        ).fetchall()
    return {"inquiries": [
        {"site": s, "name": n, "email": e, "phone": p, "message": m} for s, n, e, p, m in rows
    ]}
