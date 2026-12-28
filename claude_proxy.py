import os
import time
from urllib.parse import urlparse, parse_qs, unquote
from fastapi import FastAPI, Request, Response, HTTPException
from curl_cffi import requests as cffi_requests

CLAUDE_ORIGIN = "https://claude.ai"
IMPERSONATE = os.getenv("IMPERSONATE", "chrome")
PROXY_SECRET = os.getenv("PROXY_SECRET", "").strip()

app = FastAPI()
LOGIN_SESSIONS = {}


def check_auth(request: Request):
    if PROXY_SECRET and request.headers.get("x-proxy-key", "").strip() != PROXY_SECRET:
        raise HTTPException(status_code=401, detail="Invalid X-Proxy-Key")


def new_session():
    return cffi_requests.Session(impersonate=IMPERSONATE, timeout=25)


def base_headers(referer: str = "https://claude.ai/settings/account"):
    return {
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
        "Origin": CLAUDE_ORIGIN,
        "Referer": referer,
        "anthropic-client-platform": "web_claude_ai",
    }


def parse_session_key(raw: str) -> str:
    s = (raw or "").strip()
    for part in s.split(";"):
        part = part.strip()
        if part.startswith("sessionKey="):
            return part.split("=", 1)[1].strip()
    return s


def extract_magic_token(magic_link: str) -> str:
    parsed = urlparse(magic_link)
    qtok = (parse_qs(parsed.query).get("token") or [""])[0]
    if qtok:
        return unquote(qtok).strip()
    frag = (parsed.fragment or "").strip()
    if frag:
        ftok = (parse_qs(frag).get("token") or [""])[0]
        if ftok:
            return unquote(ftok).strip()
        return unquote(frag.split(":", 1)[0]).strip()
    if "/magic-link/" in parsed.path:
        return unquote(parsed.path.split("/magic-link/", 1)[1].strip("/")).strip()
    return ""


def do_logout_all(sess) -> tuple[bool, int, str]:
    for path in ("/api/auth/logout_all_devices", "/api/auth/revoke_all_sessions"):
        r = sess.post(
            CLAUDE_ORIGIN + path,
            headers={**base_headers(), "Content-Type": "application/json"},
            json={},
        )
        if r.status_code in (200, 204):
            return True, r.status_code, path
        if r.status_code != 404:
            return False, r.status_code, f"{path} -> HTTP {r.status_code}: {r.text[:140]}"
    return False, 404, "logout_all_devices endpoint returned 404"


@app.get("/")
async def root():
    return {"status": "ok"}


@app.get("/_health")
async def health(request: Request):
    check_auth(request)
    return {"ok": True, "impersonate": IMPERSONATE}


@app.post("/_kick")
async def kick_by_session(request: Request):
    check_auth(request)
    data = await request.json()
    sk = parse_session_key(data.get("session_key", ""))
    if not sk:
        return {"ok": False, "kicked": False, "detail": "Empty session_key"}
    sess = new_session()
    sess.cookies.set("sessionKey", sk, domain="claude.ai")
    ok, status, detail = do_logout_all(sess)
    return {"ok": ok, "kicked": ok, "method": "session_key", "status": status, "detail": detail}


@app.post("/_send_login")
async def send_login(request: Request):
    check_auth(request)
    data = await request.json()
    email = (data.get("email") or "").strip()
    if not email:
        return {"ok": False, "detail": "Empty email"}

    now = time.time()
    for k in [k for k, (ts, _) in LOGIN_SESSIONS.items() if now - ts > 300]:
        LOGIN_SESSIONS.pop(k, None)

    sess = new_session()
    sess.get(CLAUDE_ORIGIN + "/login")
    r = sess.post(
        CLAUDE_ORIGIN + "/api/auth/send_magic_link",
        headers={**base_headers("https://claude.ai/login"), "Content-Type": "application/json"},
        json={"email_address": email, "utc_offset": 0, "source": "claude"},
    )
    if r.status_code == 400 and "string" in r.text.lower():
        r = sess.post(
            CLAUDE_ORIGIN + "/api/auth/send_magic_link",
            headers={**base_headers("https://claude.ai/login"), "Content-Type": "application/json"},
            json={"email_address": email, "utc_offset": "+00:00", "source": "claude"},
        )
    if r.status_code in (200, 201, 204):
        LOGIN_SESSIONS[email.lower()] = (now, sess)
        return {"ok": True, "status": r.status_code}
    return {"ok": False, "status": r.status_code, "detail": f"HTTP {r.status_code}: {r.text[:220]}"}


@app.post("/_complete_and_kick")
async def complete_and_kick(request: Request):
    check_auth(request)
    data = await request.json()
    email = (data.get("email") or "").strip()
    magic_link = (data.get("magic_link") or "").strip()
    code = (data.get("code") or "").strip()

    saved = LOGIN_SESSIONS.pop(email.lower(), None)
    if saved and time.time() - saved[0] < 300:
        sess = saved[1]
    else:
        sess = new_session()
        sess.get(CLAUDE_ORIGIN + "/login")

    last_debug = ""
    if magic_link:
        tok = extract_magic_token(magic_link)
        if tok:
            r = sess.post(
                CLAUDE_ORIGIN + "/api/auth/verify_magic_link",
                headers={**base_headers("https://claude.ai/login"), "Content-Type": "application/json"},
                json={"token": tok, "email_address": email},
            )
            last_debug = f"verify_magic_link -> HTTP {r.status_code}: {r.text[:160]}"
        if not sess.cookies.get("sessionKey"):
            sess.get(magic_link, allow_redirects=True)

    if not sess.cookies.get("sessionKey") and code and email:
        for ep in ("/api/auth/verify_magic_link", "/api/auth/verify_code"):
            r = sess.post(
                CLAUDE_ORIGIN + ep,
                headers={**base_headers("https://claude.ai/login"), "Content-Type": "application/json"},
                json={"email_address": email, "code": code},
            )
            last_debug = f"{ep} -> HTTP {r.status_code}: {r.text[:160]}"
            if sess.cookies.get("sessionKey") or r.status_code in (200, 204):
                break

    if not sess.cookies.get("sessionKey"):
        return {
            "ok": False,
            "kicked": False,
            "detail": f"Не удалось получить sessionKey ({last_debug or 'нет cookie'})",
        }

    ok, status, detail = do_logout_all(sess)
    return {"ok": ok, "kicked": ok, "method": "email_reauth_kick", "status": status, "detail": detail}


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def proxy_claude(path: str, request: Request):
    check_auth(request)
    url = f"{CLAUDE_ORIGIN}/{path}"
    if request.url.query:
        url += "?" + request.url.query
    fwd_headers = {}
    for h in ("cookie", "content-type", "accept", "accept-language", "origin", "referer", "anthropic-client-platform"):
        val = request.headers.get(h)
        if val:
            fwd_headers[h] = val
    body = await request.body()
    sess = new_session()
    r = sess.request(
        method=request.method,
        url=url,
        headers=fwd_headers,
        data=body if body else None,
    )
    return Response(
        content=r.content,
        status_code=r.status_code,
        media_type=r.headers.get("content-type", "application/json"),
    )
