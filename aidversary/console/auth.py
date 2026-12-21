"""Operator-console authentication (stdlib only).

Session model: a successful login returns a signed, expiring cookie
(``aidv_session``). Every request carries it; the server verifies the HMAC and
expiry before routing. Disabled unless a user + password are configured, so local
development stays frictionless — but a console reachable on a network MUST set
credentials (see docs/saas-architecture.md, the top security gap).

The signing secret is ``AIDVERSARY_CONSOLE_SECRET`` or, failing that, the scope
signing key. Passwords are compared as sha256 with a constant-time check.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import time

from ..config import Config


def enabled(config: Config) -> bool:
    return config.console.enabled


def _secret(config: Config) -> str:
    return config.console.secret or "aidv-insecure-dev-secret"


def _hash(password: str) -> str:
    return hashlib.sha256((password or "").encode("utf-8")).hexdigest()


def password_ok(config: Config, user: str, password: str) -> bool:
    rec = config.console.user(user)
    if rec is None:
        return False
    return hmac.compare_digest(_hash(password), rec.password_sha256 or "")


def credentials_ok(config: Config, user: str, password: str) -> bool:
    return bool(user) and password_ok(config, user, password)


def tenant_of(config: Config, user: str | None) -> str | None:
    """The tenant a logged-in user is scoped to ('*' = admin), or None if unknown."""
    rec = config.console.user(user) if user else None
    return rec.tenant if rec else None


def is_admin(config: Config, user: str | None) -> bool:
    """Admin = auth disabled (single operator) or a user whose tenant is '*'."""
    if not enabled(config):
        return True
    return tenant_of(config, user) == "*"


def make_token(config: Config, user: str, now: float | None = None) -> str:
    now = time.time() if now is None else now
    exp = int(now + config.console.session_hours * 3600)
    payload = f"{user}|{exp}"
    sig = hmac.new(_secret(config).encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{payload}|{sig}".encode("utf-8")).decode("ascii")


def verify_token(config: Config, token: str, now: float | None = None) -> str | None:
    """Return the user if the token is valid and unexpired, else None."""
    now = time.time() if now is None else now
    try:
        raw = base64.urlsafe_b64decode((token or "").encode("ascii")).decode("utf-8")
        user, exp, sig = raw.rsplit("|", 2)
        expected = hmac.new(_secret(config).encode("utf-8"),
                            f"{user}|{exp}".encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        if int(exp) < now:
            return None
        return user
    except Exception:
        return None


def runner_tenant(config: Config, authorization_header: str | None) -> str | None:
    """Tenant for a runner's bearer token (from the Authorization header), or None."""
    hdr = (authorization_header or "").strip()
    token = hdr[7:].strip() if hdr.lower().startswith("bearer ") else hdr
    return config.console.tenant_for_token(token)


def user_from_cookie(config: Config, cookie_header: str | None) -> str | None:
    for part in (cookie_header or "").split(";"):
        key, _, value = part.strip().partition("=")
        if key == "aidv_session":
            return verify_token(config, value)
    return None


_LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AIDversary - Sign in</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%2327d3ff'/%3E%3Ctext x='16' y='23' font-family='sans-serif' font-size='20' font-weight='700' text-anchor='middle' fill='%23031019'%3EA%3C/text%3E%3C/svg%3E">
<style>
  :root{--bg:#080b12;--panel:#0f1626;--panel2:#131c30;--border:#27375a;--text:#e7eef7;
    --dim:#8b9bb4;--accent:#27d3ff;--accent2:#7c5cff;--ink:#031019;--bad:#ff5d6c}
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);
    color:var(--text);font-family:Inter,system-ui,"Segoe UI",Roboto,sans-serif}
  .card{width:340px;max-width:92vw;background:var(--panel);border:1px solid var(--border);
    border-radius:12px;padding:26px 24px;box-shadow:0 10px 30px rgba(0,0,0,.45)}
  .brand{display:flex;align-items:center;gap:10px;margin-bottom:18px}
  .logo{width:34px;height:34px;border-radius:8px;display:grid;place-items:center;font-weight:800;
    color:var(--ink);background:linear-gradient(135deg,var(--accent),var(--accent2))}
  h1{font-size:16px;margin:0}.sub{color:var(--dim);font-size:12px;margin:2px 0 0}
  label{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.8px;color:var(--dim);
    font-weight:700;margin:14px 0 5px}
  input{width:100%;padding:10px 12px;border-radius:7px;border:1px solid var(--border);
    background:var(--panel2);color:var(--text);font-size:14px}
  input:focus{outline:none;border-color:var(--accent)}
  button{width:100%;margin-top:18px;padding:11px;border:none;border-radius:8px;cursor:pointer;
    font-weight:700;color:var(--ink);background:linear-gradient(135deg,var(--accent),var(--accent2))}
  .err{color:var(--bad);font-size:12.5px;margin-top:12px;min-height:16px}
</style></head>
<body>
  <form class="card" id="f" onsubmit="return false">
    <div class="brand"><div class="logo">A</div>
      <div><h1>AIDversary</h1><p class="sub">operator console &mdash; sign in</p></div></div>
    <label for="u">User</label><input id="u" autocomplete="username" autofocus>
    <label for="p">Password</label><input id="p" type="password" autocomplete="current-password">
    <button id="b">Sign in</button>
    <div class="err" id="e"></div>
  </form>
  <script>
    const f=document.getElementById("f");
    f.addEventListener("submit",async()=>{
      const e=document.getElementById("e");e.textContent="";
      const r=await fetch("/login",{method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({user:document.getElementById("u").value,password:document.getElementById("p").value})});
      if(r.ok){location.href="/";}else{e.textContent="Invalid credentials.";}
    });
    document.getElementById("p").addEventListener("keydown",ev=>{if(ev.key==="Enter")f.requestSubmit();});
  </script>
</body></html>"""


def login_page() -> bytes:
    return _LOGIN_PAGE.encode("utf-8")
