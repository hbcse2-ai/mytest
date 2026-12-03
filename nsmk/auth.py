"""Login, logout and password change, with brute-force protection (OWASP A07)."""
from datetime import timedelta

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, session, url_for

from .db import get_db
from .security import (
    DUMMY_HASH,
    audit,
    client_ip,
    hash_password,
    iso,
    login_required,
    new_session_token,
    parse_ts,
    safe_next,
    start_session,
    utcnow,
    validate_password,
    verify_password,
)

bp = Blueprint("auth", __name__)

GENERIC_FAILURE = "Invalid username or password."


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("main.dashboard"))
    if request.method == "GET":
        return render_template("auth/login.html", username="")

    cfg = current_app.config
    conn = get_db()
    now = utcnow()
    ip = client_ip()
    username = request.form.get("username", "").strip()[:64]
    password = request.form.get("password", "")[:256]

    window_start = iso(now - timedelta(minutes=cfg["LOCKOUT_MINUTES"]))
    conn.execute("DELETE FROM login_attempts WHERE ts < ?", (iso(now - timedelta(days=1)),))
    recent_failures = conn.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND ts > ?", (ip, window_start)
    ).fetchone()[0]
    if recent_failures >= cfg["IP_FAIL_LIMIT"]:
        audit("login_throttled", f"ip_failures={recent_failures}")
        abort(429)

    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if user is None:
        verify_password(DUMMY_HASH, password)  # same work as a real check: no username enumeration
        ok = locked = False
    else:
        locked = bool(user["locked_until"]) and parse_ts(user["locked_until"]) > now
        password_ok = verify_password(user["password_hash"], password)
        ok = password_ok and not locked and bool(user["is_active"])

    if not ok:
        conn.execute("INSERT INTO login_attempts (ip, ts) VALUES (?, ?)", (ip, iso(now)))
        if user is not None and not locked:
            failures = user["failed_logins"] + 1
            if failures >= cfg["LOCKOUT_THRESHOLD"]:
                until = now + timedelta(minutes=cfg["LOCKOUT_MINUTES"])
                conn.execute("UPDATE users SET failed_logins = 0, locked_until = ? WHERE id = ?", (iso(until), user["id"]))
                audit("account_locked", f"until={iso(until)}", user_id=user["id"])
            else:
                conn.execute("UPDATE users SET failed_logins = ? WHERE id = ?", (failures, user["id"]))
        audit("login_failed", f"username={username!r} locked={locked}", user_id=user["id"] if user else None)
        flash(GENERIC_FAILURE, "error")  # same message for unknown user, wrong password, locked, inactive
        return render_template("auth/login.html", username=username), 401

    conn.execute("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user["id"],))
    start_session(user)
    audit("login_success", user_id=user["id"])
    return redirect(safe_next(request.args.get("next")) or url_for("main.dashboard"))


@bp.route("/logout", methods=["POST"])
def logout():
    if g.user is not None:
        audit("logout")
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))


@bp.route("/password", methods=["GET", "POST"])
@login_required
def change_password():
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        errors = []
        if not verify_password(g.user["password_hash"], current[:256]):
            errors.append("Your current password is incorrect.")
        if new != confirm:
            errors.append("The new passwords do not match.")
        if new == current:
            errors.append("The new password must be different from the current one.")
        problems = validate_password(new, g.user["username"])
        if problems:
            errors.append("New password needs: " + ", ".join(problems) + ".")
        if errors:
            for e in errors:
                flash(e, "error")
            audit("password_change_failed")
            return render_template("auth/change_password.html"), 400
        token = new_session_token()
        get_db().execute(
            "UPDATE users SET password_hash = ?, must_change_password = 0, session_token = ? WHERE id = ?",
            (hash_password(new), token, g.user["id"]),
        )
        audit("password_changed")
        user = get_db().execute("SELECT * FROM users WHERE id = ?", (g.user["id"],)).fetchone()
        start_session(user)  # other sessions are now invalid; this one continues with a fresh token
        flash("Password changed.", "success")
        return redirect(url_for("main.dashboard"))
    return render_template("auth/change_password.html")
