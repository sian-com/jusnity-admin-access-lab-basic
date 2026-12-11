"""教材用の小さなサイト管理コンソール。

公式発表で公表された構造を学ぶために創作した最小構成で、実在のサービスの実装を写したものではない。
データはすべて架空。
"""
import hashlib
import hmac
import os
import secrets
import struct
import time
from html import escape
from typing import Optional

import psycopg
from psycopg import errors as pg_errors
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

SERVICE = "jusnity-lab-site-console"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
CHALLENGE_TTL_SECONDS = 300

app = FastAPI(title="Lab Site Console")


def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


# --- 2段階認証（時刻ベースの6桁コード。教材用に seed を UTF-8 のまま鍵にする） ---
def totp(seed: str, counter: int) -> str:
    digest = hmac.new(seed.encode("utf-8"), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def totp_ok(seed: str, code: str) -> bool:
    if not isinstance(code, str) or len(code) != 6 or not code.isdigit():
        return False
    step = int(time.time()) // 30
    return any(hmac.compare_digest(totp(seed, step + d), code) for d in (-1, 0, 1))


def bearer(authorization: Optional[str]) -> Optional[str]:
    if authorization and authorization.startswith("Bearer "):
        token = authorization[len("Bearer "):].strip()
        return token or None
    return None


def current_user(authorization: Optional[str]) -> dict:
    token = bearer(authorization)
    if not token:
        raise HTTPException(status_code=401, detail="authentication_required")
    with db() as conn:
        row = conn.execute(
            "SELECT u.user_id, u.tenant_id, u.email, u.display_name "
            "FROM lab_sessions s JOIN lab_users u ON u.user_id = s.user_id WHERE s.token = %s",
            (token,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="authentication_required")
    return row


def current_operator(authorization: Optional[str]) -> dict:
    token = bearer(authorization)
    if not token:
        raise HTTPException(status_code=401, detail="operator_authentication_required")
    with db() as conn:
        row = conn.execute(
            "SELECT operator_id, email, display_name FROM lab_operators WHERE api_token = %s",
            (token,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="operator_authentication_required")
    return row


def issue_session(conn, user_id: int) -> dict:
    token = "sess_" + secrets.token_urlsafe(24)
    conn.execute("INSERT INTO lab_sessions (token, user_id) VALUES (%s, %s)", (token, user_id))
    return {"status": "ok", "session_token": token}


def issue_challenge(conn, user_id: int) -> dict:
    challenge_id = "chl_" + secrets.token_urlsafe(18)
    conn.execute(
        "INSERT INTO lab_login_challenges (challenge_id, user_id, expires_at) "
        "VALUES (%s, %s, now() + make_interval(secs => %s))",
        (challenge_id, user_id, CHALLENGE_TTL_SECONDS),
    )
    return {"status": "mfa_required", "challenge_id": challenge_id}


@app.get("/ready")
def ready():
    with db() as conn:
        tenants = conn.execute("SELECT count(*) AS n FROM lab_tenants").fetchone()["n"]
        pages = conn.execute("SELECT count(*) AS n FROM lab_pages").fetchone()["n"]
    return {"service": SERVICE, "variant": VARIANT, "tenants": tenants, "pages": pages}


@app.get("/", response_class=HTMLResponse)
def index():
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>Lab Site Console</title></head>"
        "<body><h1>Lab Site Console（教材用・架空データ）</h1>"
        "<p>公開ページ: <a href='/s/site-a/about'>/s/site-a/about</a></p></body></html>"
    )


# --- 利用者のログイン ---
class LoginIn(BaseModel):
    email: str
    password: str


class MfaIn(BaseModel):
    challenge_id: str
    code: str


@app.post("/api/login")
def login(body: LoginIn):
    with db() as conn:
        user = conn.execute(
            "SELECT user_id, mfa_enabled, (password_hash = crypt(%s, password_hash)) AS pw_ok "
            "FROM lab_users WHERE email = %s",
            (body.password, body.email),
        ).fetchone()
        if not user or not user["pw_ok"]:
            raise HTTPException(status_code=401, detail="invalid_credentials")
        if user["mfa_enabled"]:
            return issue_challenge(conn, user["user_id"])
        return issue_session(conn, user["user_id"])


@app.post("/api/login/mfa")
def login_mfa(body: MfaIn):
    with db() as conn:
        ch = conn.execute(
            "SELECT c.challenge_id, c.user_id, u.mfa_seed FROM lab_login_challenges c "
            "JOIN lab_users u ON u.user_id = c.user_id "
            "WHERE c.challenge_id = %s AND NOT c.used AND c.expires_at > now()",
            (body.challenge_id,),
        ).fetchone()
        if not ch or not totp_ok(ch["mfa_seed"], body.code):
            raise HTTPException(status_code=401, detail="invalid_mfa")
        cur = conn.execute(
            "UPDATE lab_login_challenges SET used = TRUE WHERE challenge_id = %s AND NOT used",
            (ch["challenge_id"],),
        )
        if cur.rowcount != 1:
            raise HTTPException(status_code=401, detail="invalid_mfa")
        return issue_session(conn, ch["user_id"])


@app.get("/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    user = current_user(authorization)
    return {"user_id": user["user_id"], "tenant_id": user["tenant_id"], "email": user["email"],
            "display_name": user["display_name"]}


# --- ログイン後：自分のサイトに届いた問い合わせ ---
INQUIRY_COLS = ("inquiry_id, tenant_id, contact_name, contact_email, contact_phone, message, "
                "received_at::text AS received_at")


@app.get("/api/inquiries")
def list_inquiries(tenant_id: Optional[int] = None, authorization: Optional[str] = Header(default=None)):
    user = current_user(authorization)
    target = tenant_id if tenant_id is not None else user["tenant_id"]
    with db() as conn:
        rows = conn.execute(
            f"SELECT {INQUIRY_COLS} FROM lab_inquiries WHERE tenant_id = %s ORDER BY inquiry_id",
            (target,),
        ).fetchall()
    return {"tenant_id": target, "count": len(rows), "items": rows}


@app.get("/api/inquiries/{inquiry_id}")
def get_inquiry(inquiry_id: int, authorization: Optional[str] = Header(default=None)):
    current_user(authorization)
    with db() as conn:
        row = conn.execute(
            f"SELECT {INQUIRY_COLS} FROM lab_inquiries WHERE inquiry_id = %s",
            (inquiry_id,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return row


# --- ページ：所有者向けの編集画面用 API と、訪問者向けの配信 ---
PAGE_COLS = "p.page_id, t.site_code, p.slug, p.title, p.status, p.body"


@app.get("/api/pages/{page_id}")
def get_own_page(page_id: int, authorization: Optional[str] = Header(default=None)):
    user = current_user(authorization)
    with db() as conn:
        row = conn.execute(
            f"SELECT {PAGE_COLS} FROM lab_pages p JOIN lab_tenants t ON t.tenant_id = p.tenant_id "
            "WHERE p.page_id = %s AND p.tenant_id = %s",
            (page_id, user["tenant_id"]),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return row


@app.get("/api/public/pages/{page_id}")
def public_page(page_id: int):
    with db() as conn:
        row = conn.execute(
            f"SELECT {PAGE_COLS} FROM lab_pages p JOIN lab_tenants t ON t.tenant_id = p.tenant_id "
            "WHERE p.page_id = %s",
            (page_id,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return row


@app.get("/api/public/sites/{site_code}/pages")
def public_site_pages(site_code: str):
    with db() as conn:
        rows = conn.execute(
            f"SELECT {PAGE_COLS} FROM lab_pages p JOIN lab_tenants t ON t.tenant_id = p.tenant_id "
            "WHERE t.site_code = %s ORDER BY p.page_id",
            (site_code,),
        ).fetchall()
    return {"site_code": site_code, "count": len(rows), "items": rows}


@app.get("/s/{site_code}/{slug}", response_class=HTMLResponse)
def render_page(site_code: str, slug: str, preview: Optional[str] = None):
    with db() as conn:
        row = conn.execute(
            f"SELECT {PAGE_COLS} FROM lab_pages p JOIN lab_tenants t ON t.tenant_id = p.tenant_id "
            "WHERE t.site_code = %s AND p.slug = %s",
            (site_code, slug),
        ).fetchone()
    show = row is not None and (row["status"] == "published" or preview in ("1", "true"))
    if not show:
        raise HTTPException(status_code=404, detail="not_found")
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'>"
        f"<title>{escape(row['title'])}</title></head><body>"
        f"<h1>{escape(row['title'])}</h1><main>{escape(row['body'])}</main></body></html>"
    )


# --- 社内向けのバッチ処理管理画面 ---
class OperatorIn(BaseModel):
    email: str
    display_name: str = "運用担当"


@app.post("/internal/batch-admin/operators", status_code=201)
def create_operator(body: OperatorIn, authorization: Optional[str] = Header(default=None)):
    token = "opk_" + secrets.token_hex(16)
    with db() as conn:
        try:
            row = conn.execute(
                "INSERT INTO lab_operators (email, display_name, api_token, created_via) "
                "VALUES (%s, %s, %s, 'self_signup') RETURNING operator_id",
                (body.email, body.display_name, token),
            ).fetchone()
        except pg_errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="already_exists")
    return {"operator_id": row["operator_id"], "email": body.email, "api_token": token}


@app.get("/internal/batch-admin/jobs")
def batch_jobs(authorization: Optional[str] = Header(default=None)):
    current_operator(authorization)
    with db() as conn:
        rows = conn.execute(
            "SELECT job_id, job_name, schedule, last_status FROM lab_batch_jobs ORDER BY job_id"
        ).fetchall()
    return {"count": len(rows), "items": rows}


@app.get("/internal/batch-admin/accounts")
def batch_accounts(authorization: Optional[str] = Header(default=None)):
    current_operator(authorization)
    with db() as conn:
        rows = conn.execute(
            "SELECT u.email AS login_email, t.site_name FROM lab_users u "
            "JOIN lab_tenants t ON t.tenant_id = u.tenant_id ORDER BY u.user_id"
        ).fetchall()
    return {"count": len(rows), "items": rows}
