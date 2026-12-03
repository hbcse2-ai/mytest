"""Cross-cutting security controls, mapped to the OWASP Top 10 (2021) in SECURITY.md."""
import functools
import hmac
import logging
import re
import secrets
import string
import time
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from urllib.parse import urlsplit

from flask import abort, current_app, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db

log = logging.getLogger("nsmk.security")

USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")
# Used to spend the same hashing time whether or not a username exists (prevents user enumeration).
DUMMY_HASH = generate_password_hash(secrets.token_hex(16))

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
ALLOWED_WHILE_MUST_CHANGE = {"auth.change_password", "auth.logout", "static"}


# ----------------------------------------------------------------- time helpers
def utcnow():
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt):
    return dt.isoformat()


def parse_ts(value):
    return datetime.fromisoformat(value)


# ----------------------------------------------------------------- validation
def validate_username(username):
    if isinstance(username, str) and USERNAME_RE.fullmatch(username):
        return None
    return "Username must be 3-32 characters: letters, digits, dot, dash or underscore."


def validate_password(password, username=""):
    """Return a list of problems; an empty list means the password is acceptable."""
    pw = password if isinstance(password, str) else ""
    problems = []
    if len(pw) < 10:
        problems.append("at least 10 characters")
    if len(pw) > 128:
        problems.append("at most 128 characters")
    if not re.search(r"[a-z]", pw):
        problems.append("a lowercase letter")
    if not re.search(r"[A-Z]", pw):
        problems.append("an uppercase letter")
    if not re.search(r"\d", pw):
        problems.append("a digit")
    if username and username.lower() in pw.lower():
        problems.append("must not contain the username")
    return problems


def generate_temp_password(length=14):
    alphabet = string.ascii_letters + string.digits
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if not validate_password(pw):
            return pw


def parse_rupees(text):
    """'12.50' -> 1250 paise. Returns None for anything invalid, zero, or unreasonably large."""
    text = (text or "").strip()
    if not re.fullmatch(r"\d{1,6}(\.\d{1,2})?", text):
        return None
    try:
        paise = int(Decimal(text) * 100)
    except InvalidOperation:
        return None
    return paise if 0 < paise <= 10_000_000 else None


def clean_text(value, max_len):
    """Trim, drop control characters and enforce a maximum length."""
    value = (value or "").strip()
    value = "".join(ch for ch in value if ch.isprintable())
    return value[:max_len]


def hash_password(password):
    return generate_password_hash(password)  # Werkzeug default: scrypt with a random salt


def verify_password(stored_hash, password):
    return check_password_hash(stored_hash, password)


def new_session_token():
    return secrets.token_urlsafe(32)


# ----------------------------------------------------------------- audit logging (A09)
def client_ip():
    # Only remote_addr is trusted. Behind a reverse proxy, configure werkzeug's ProxyFix explicitly.
    return request.remote_addr if request else None


def audit(action, detail="", user_id=None):
    if user_id is None and g.get("user") is not None:
        user_id = g.user["id"]
    detail = str(detail).replace("\r", " ").replace("\n", " ")[:500]  # no log injection
    ip = client_ip()
    get_db().execute(
        "INSERT INTO audit_log (ts, user_id, ip, action, detail) VALUES (?, ?, ?, ?, ?)",
        (iso(utcnow()), user_id, ip, action, detail),
    )
    log.info("audit action=%s user=%s ip=%s detail=%s", action, user_id, ip, detail)


# ----------------------------------------------------------------- CSRF (A01 / A08)
def csrf_token():
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token


def _check_csrf():
    if request.method not in STATE_CHANGING:
        return None
    sent = request.form.get("csrf_token", "")
    expected = session.get("_csrf", "")
    if not sent or not expected or not hmac.compare_digest(sent, expected):
        log.warning("CSRF check failed for %s %s from %s", request.method, request.path, client_ip())
        abort(400, description="The form expired or was invalid. Please go back, reload and try again.")
    return None


# ----------------------------------------------------------------- sessions (A07)
def _load_user():
    g.user = None
    uid = session.get("uid")
    if uid is None:
        return None
    idle_limit = current_app.config["PERMANENT_SESSION_LIFETIME"].total_seconds()
    now = time.time()
    if now - session.get("last", 0) > idle_limit:
        session.clear()
        flash("Your session expired. Please log in again.", "info")
        return None
    row = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    # The session token changes on password change / deactivation, which ends every existing session.
    if row is None or not row["is_active"] or not hmac.compare_digest(row["session_token"], session.get("stok", "")):
        session.clear()
        return None
    session["last"] = now
    g.user = row
    return None


def _force_password_change():
    if g.user is not None and g.user["must_change_password"] and request.endpoint not in ALLOWED_WHILE_MUST_CHANGE:
        flash("Please set a new password before continuing.", "info")
        return redirect(url_for("auth.change_password"))
    return None


def start_session(user):
    session.clear()  # new session on login: no session fixation
    session.permanent = True
    session["uid"] = user["id"]
    session["stok"] = user["session_token"]
    session["last"] = time.time()


def safe_next(target):
    """Allow only same-site relative paths as post-login redirects (no open redirect)."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return None
    return target


# ----------------------------------------------------------------- access control (A01)
def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            nxt = request.full_path.rstrip("?") if request.method == "GET" else None
            return redirect(url_for("auth.login", next=nxt))
        return view(*args, **kwargs)

    return wrapped


def roles_required(*roles):
    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("auth.login"))
            if g.user["role"] not in roles:
                audit("access_denied", f"{request.method} {request.path}")
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


# ----------------------------------------------------------------- headers (A05)
def _security_headers(resp):
    h = resp.headers
    h["Content-Security-Policy"] = CSP
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "same-origin"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    h["Cross-Origin-Resource-Policy"] = "same-origin"
    if request.is_secure:
        h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.endpoint != "static":
        h["Cache-Control"] = "no-store"
    return resp


ERROR_TEXT = {
    400: "Bad request",
    403: "You do not have permission to do that.",
    404: "Page not found.",
    405: "Method not allowed.",
    413: "Request too large.",
    429: "Too many attempts. Please wait a few minutes and try again.",
    500: "Something went wrong. The error has been logged.",
}


def _error_handler(err):
    code = getattr(err, "code", 500) or 500
    message = ERROR_TEXT.get(code, "Error")
    if code == 400 and getattr(err, "description", None) and "form expired" in err.description:
        message = err.description
    if code == 500:
        log.exception("Unhandled error on %s", request.path)
    return render_template("error.html", code=code, message=message), code


def money(paise):
    return f"₹{(paise or 0) / 100:,.2f}"


def fmt_date(value):
    if not value:
        return ""
    try:
        return parse_ts(value).strftime("%d %b %Y")
    except ValueError:
        return value


def init_app(app):
    app.before_request(_load_user)
    app.before_request(_check_csrf)
    app.before_request(_force_password_change)
    app.after_request(_security_headers)
    for code in ERROR_TEXT:
        app.register_error_handler(code, _error_handler)
    app.jinja_env.globals["csrf_token"] = csrf_token
    app.jinja_env.filters["money"] = money
    app.jinja_env.filters["date"] = fmt_date
