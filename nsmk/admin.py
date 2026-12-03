"""Admin-only area. The blueprint-wide guard denies everyone else by default (OWASP A01)."""
from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .db import get_db
from .security import (
    audit,
    clean_text,
    generate_temp_password,
    hash_password,
    iso,
    new_session_token,
    parse_rupees,
    utcnow,
    validate_username,
)
from .services import LibraryError, charge_fine, issue_book, resolve_fine

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.before_request
def require_admin():
    if g.user is None:
        return redirect(url_for("auth.login"))
    if g.user["role"] != "admin":
        audit("access_denied", f"{request.method} {request.path}")
        abort(403)
    return None


def _int_field(name):
    value = request.form.get(name, "")
    return int(value) if value.isdigit() else None


# ----------------------------------------------------------------- users
@bp.route("/users")
def users():
    rows = get_db().execute(
        "SELECT u.*, (SELECT COUNT(*) FROM loans l WHERE l.user_id = u.id AND l.returned_at IS NULL) AS active_loans,"
        " (SELECT COALESCE(SUM(amount_paise), 0) FROM fines f WHERE f.user_id = u.id AND f.status = 'unpaid') AS unpaid"
        " FROM users u ORDER BY u.role, u.username"
    ).fetchall()
    return render_template("admin/users.html", users=rows)


@bp.route("/users/new", methods=["GET", "POST"])
def new_user():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        full_name = clean_text(request.form.get("full_name"), 100)
        role = request.form.get("role", "")
        errors = [e for e in [validate_username(username)] if e]
        if not full_name:
            errors.append("Full name is required.")
        if role not in ("teacher", "student", "admin"):
            errors.append("Choose a valid role.")
        conn = get_db()
        if not errors and conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            errors.append("That username is already taken.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("admin/user_form.html", form=request.form), 400
        temp = generate_temp_password()
        cur = conn.execute(
            "INSERT INTO users (username, full_name, role, password_hash, must_change_password, session_token)"
            " VALUES (?, ?, ?, ?, 1, ?)",
            (username, full_name, role, hash_password(temp), new_session_token()),
        )
        audit("user_created", f"user={cur.lastrowid} role={role}")
        # Shown once, in this response only; never stored in plain text or put in the session cookie.
        return render_template("admin/temp_password.html", username=username, password=temp, action="created")
    return render_template("admin/user_form.html", form={"role": "student"})


@bp.route("/users/<int:user_id>/toggle", methods=["POST"])
def toggle_user(user_id):
    if user_id == g.user["id"]:
        flash("You cannot deactivate your own account.", "error")
        return redirect(url_for("admin.users"))
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        abort(404)
    new_state = 0 if user["is_active"] else 1
    # Rotating the session token logs the user out everywhere.
    conn.execute("UPDATE users SET is_active = ?, session_token = ? WHERE id = ?", (new_state, new_session_token(), user_id))
    audit("user_activated" if new_state else "user_deactivated", f"user={user_id}")
    flash(f"{user['username']} {'activated' if new_state else 'deactivated'}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/reset-password", methods=["POST"])
def reset_password(user_id):
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        abort(404)
    if user_id == g.user["id"]:
        flash("Use 'Change password' for your own account.", "error")
        return redirect(url_for("admin.users"))
    temp = generate_temp_password()
    conn.execute(
        "UPDATE users SET password_hash = ?, must_change_password = 1, session_token = ?, failed_logins = 0,"
        " locked_until = NULL WHERE id = ?",
        (hash_password(temp), new_session_token(), user_id),
    )
    audit("password_reset", f"user={user_id}")
    return render_template("admin/temp_password.html", username=user["username"], password=temp, action="reset")


# ----------------------------------------------------------------- loans
@bp.route("/loans")
def loans():
    conn = get_db()
    active = conn.execute(
        "SELECT l.*, b.title, u.username, u.full_name, u.role FROM loans l"
        " JOIN books b ON b.id = l.book_id JOIN users u ON u.id = l.user_id"
        " WHERE l.returned_at IS NULL ORDER BY l.due_at"
    ).fetchall()
    borrowers = conn.execute(
        "SELECT id, username, full_name, role FROM users WHERE is_active = 1 AND role IN ('teacher', 'student')"
        " ORDER BY full_name"
    ).fetchall()
    books = conn.execute(
        "SELECT b.id, b.title, b.total_copies - (SELECT COUNT(*) FROM loans l WHERE l.book_id = b.id"
        " AND l.returned_at IS NULL) AS available FROM books b WHERE b.is_deleted = 0 ORDER BY b.title"
    ).fetchall()
    return render_template(
        "admin/loans.html",
        loans=active,
        borrowers=borrowers,
        books=[b for b in books if b["available"] > 0],
        now=iso(utcnow()),
    )


@bp.route("/loans/issue", methods=["POST"])
def issue():
    book_id, user_id = _int_field("book_id"), _int_field("user_id")
    if book_id is None or user_id is None:
        flash("Choose a borrower and a book.", "error")
        return redirect(url_for("admin.loans"))
    try:
        _, due = issue_book(book_id, user_id, g.user["id"])
        flash(f"Book issued, due {due.strftime('%d %b %Y')}.", "success")
    except LibraryError as exc:
        flash(str(exc), "error")
    return redirect(url_for("admin.loans"))


# ----------------------------------------------------------------- fines
@bp.route("/fines")
def fines():
    status = request.args.get("status", "unpaid")
    if status not in ("unpaid", "paid", "waived", "all"):
        status = "unpaid"
    conn = get_db()
    sql = "SELECT f.*, u.username, u.full_name FROM fines f JOIN users u ON u.id = f.user_id"
    params = []
    if status != "all":
        sql += " WHERE f.status = ?"
        params.append(status)
    sql += " ORDER BY f.created_at DESC LIMIT 200"
    rows = conn.execute(sql, params).fetchall()
    members = conn.execute(
        "SELECT id, username, full_name, role FROM users WHERE role IN ('teacher', 'student') ORDER BY full_name"
    ).fetchall()
    return render_template("admin/fines.html", fines=rows, members=members, status=status)


@bp.route("/fines/charge", methods=["POST"])
def charge():
    user_id = _int_field("user_id")
    amount = parse_rupees(request.form.get("amount"))
    reason = clean_text(request.form.get("reason"), 200)
    errors = []
    if user_id is None:
        errors.append("Choose a member.")
    if amount is None:
        errors.append("Amount must be a positive number of rupees, e.g. 50 or 12.50.")
    if len(reason) < 3:
        errors.append("Give a reason (at least 3 characters).")
    if not errors:
        try:
            charge_fine(user_id, amount, reason, g.user["id"])
            flash("Fine charged.", "success")
        except LibraryError as exc:
            errors.append(str(exc))
    for e in errors:
        flash(e, "error")
    return redirect(url_for("admin.fines"))


@bp.route("/fines/<int:fine_id>/resolve", methods=["POST"])
def resolve(fine_id):
    try:
        resolve_fine(fine_id, request.form.get("action", ""), g.user["id"])
        flash("Fine updated.", "success")
    except LibraryError as exc:
        flash(str(exc), "error")
    return redirect(url_for("admin.fines"))


# ----------------------------------------------------------------- audit log
@bp.route("/audit")
def audit_log():
    rows = get_db().execute(
        "SELECT a.*, u.username FROM audit_log a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT 300"
    ).fetchall()
    return render_template("admin/audit.html", rows=rows)
