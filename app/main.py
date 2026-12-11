"""教材用の小さな複数サイト CMS（solution ブランチ＝多層修正済み）。

実在の製品のコードではない。main の自作の欠陥（ログインなしのアカウント作成・
再設定キーを確かめないパスワード書き換え）を直した「修正版 1.4.3」に当たる。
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
CMS_VERSION = "1.4.3"
SESSION_COOKIE = "lab_cms_session"

# 使わない API 文書の画面は出さない
app = FastAPI(title="Lab Multisite CMS", docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def page(title: str, body: str) -> HTMLResponse:
    return HTMLResponse(
        "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\">"
        f"<title>{html.escape(title)}</title></head><body>{body}</body></html>"
    )


def audit(conn, actor, event_kind: str, target, outcome: str) -> None:
    """アカウント操作を記録する。パスワード・セッション・再設定キーの値は渡さない。

    記録に失敗したら例外のまま処理を止める（記録の残らない操作を通さない）。
    """
    conn.execute(
        "INSERT INTO cms_audit_logs (actor_username, event_kind, target_username, outcome) "
        "VALUES (%s, %s, %s, %s)",
        (actor, event_kind, target, outcome),
    )


@app.get("/ready")
def ready():
    with db() as conn:
        n_sites = conn.execute("SELECT count(*) FROM lab_sites").fetchone()[0]
    return {
        "service": SERVICE_ID,
        "variant": "hardened-solution",
        "cms_version": CMS_VERSION,
        "pending_update": None,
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
            # 実在するアカウント名のときだけ対象として残す（打ち間違えたパスワードなどを記録しない）
            known = conn.execute("SELECT 1 FROM cms_users WHERE username = %s", (body.username,)).fetchone()
            audit(conn, None, "login", body.username if known else None, "denied_bad_credentials")
            raise HTTPException(status_code=401, detail="login_failed")
        token = secrets.token_urlsafe(32)
        conn.execute("INSERT INTO cms_sessions (token, user_id) VALUES (%s, %s)", (token, row[0]))
        audit(conn, row[1], "login", row[1], "allowed")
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


def account_actor(request: Request):
    """アカウントを作る・変える操作の依頼者。セッションが無ければ None（未ログイン）。"""
    return current_user(request)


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
def create_user(body: NewUser, request: Request):
    # 修正：アカウントを作れるのは管理者のセッションだけ
    actor = account_actor(request)
    with db() as conn:
        if not actor:
            audit(conn, None, "user_create", body.username, "denied_unauthenticated")
            raise HTTPException(status_code=401, detail="authentication_required")
        if actor[2] != "administrator":
            audit(conn, actor[1], "user_create", body.username, "denied_forbidden")
            raise HTTPException(status_code=403, detail="forbidden")
        exists = conn.execute("SELECT 1 FROM cms_users WHERE username = %s", (body.username,)).fetchone()
        if exists:
            audit(conn, actor[1], "user_create", body.username, "denied_conflict")
            raise HTTPException(status_code=409, detail="username_taken")
        conn.execute(
            "INSERT INTO cms_users (username, display_name, email, role, password_hash) "
            "VALUES (%s, %s, %s, %s, crypt(%s, gen_salt('bf', 8)))",
            (body.username, body.display_name, body.email, body.role, body.password),
        )
        audit(conn, actor[1], "user_create", body.username, "allowed")
    return {"status": "created", "username": body.username, "role": body.role}


class PasswordChange(BaseModel):
    # 修正：再設定キー（reset_key）は受け付けない。送られても使わない
    new_password: str = Field(min_length=8, max_length=200)
    current_password: str = Field(default="", max_length=200)


@app.post("/cms-api/users/{username}/password")
def change_password(username: str, body: PasswordChange, request: Request):
    # 修正：本人（現在のパスワードを添える）か、管理者のセッションだけが変えられる
    actor = account_actor(request)
    my_token = request.cookies.get(SESSION_COOKIE)
    with db() as conn:
        target = conn.execute("SELECT user_id FROM cms_users WHERE username = %s", (username,)).fetchone()
        target_name = username if target else None
        if not actor:
            audit(conn, None, "password_change", target_name, "denied_unauthenticated")
            raise HTTPException(status_code=401, detail="authentication_required")
        if actor[1] == username:
            ok = conn.execute(
                "SELECT 1 FROM cms_users WHERE user_id = %s AND password_hash = crypt(%s, password_hash)",
                (actor[0], body.current_password),
            ).fetchone()
            if not ok:
                audit(conn, actor[1], "password_change", username, "denied_bad_current_password")
                raise HTTPException(status_code=403, detail="forbidden")
        elif actor[2] != "administrator":
            audit(conn, actor[1], "password_change", target_name, "denied_forbidden")
            raise HTTPException(status_code=403, detail="forbidden")
        if not target:
            audit(conn, actor[1], "password_change", None, "denied_not_found")
            raise HTTPException(status_code=404, detail="not_found")
        conn.execute(
            "UPDATE cms_users SET password_hash = crypt(%s, gen_salt('bf', 8)), updated_at = now() "
            "WHERE user_id = %s",
            (body.new_password, target[0]),
        )
        # パスワードを変えたら、対象アカウントの他のセッションを失効させる（依頼者自身の今のセッションは残す）
        conn.execute(
            "DELETE FROM cms_sessions WHERE user_id = %s AND token IS DISTINCT FROM %s",
            (target[0], my_token),
        )
        audit(conn, actor[1], "password_change", username, "allowed")
    return {"status": "password_updated", "username": username}


@app.get("/cms-api/inquiries")
def list_inquiries(request: Request):
    # 修正：CMS からは問い合わせの件数だけを返す（氏名・連絡先・本文は CMS の権限では読めない）
    require_admin(request)
    with db() as conn:
        rows = conn.execute(
            "SELECT s.slug, count(i.inquiry_id) FROM lab_sites s "
            "LEFT JOIN lab_inquiries i ON i.site_id = s.site_id GROUP BY s.site_id, s.slug ORDER BY s.site_id"
        ).fetchall()
    return {"sites": [{"site": s, "inquiries": n} for s, n in rows]}
