from flask import Blueprint, g, redirect, render_template, url_for

from .db import get_db
from .security import iso, login_required, utcnow
from .services import estimated_fine, unpaid_total, user_loans

bp = Blueprint("main", __name__)


@bp.route("/")
def index():
    return redirect(url_for("main.dashboard" if g.user else "auth.login"))


@bp.route("/dashboard")
@login_required
def dashboard():
    conn = get_db()
    if g.user["role"] == "admin":
        now = iso(utcnow())
        stats = {
            "books": conn.execute("SELECT COUNT(*) FROM books WHERE is_deleted = 0").fetchone()[0],
            "copies": conn.execute("SELECT COALESCE(SUM(total_copies), 0) FROM books WHERE is_deleted = 0").fetchone()[0],
            "users": conn.execute("SELECT COUNT(*) FROM users WHERE role != 'admin' AND is_active = 1").fetchone()[0],
            "loans": conn.execute("SELECT COUNT(*) FROM loans WHERE returned_at IS NULL").fetchone()[0],
            "overdue": conn.execute(
                "SELECT COUNT(*) FROM loans WHERE returned_at IS NULL AND due_at < ?", (now,)
            ).fetchone()[0],
            "unpaid": conn.execute("SELECT COALESCE(SUM(amount_paise), 0) FROM fines WHERE status = 'unpaid'").fetchone()[0],
        }
        recent = conn.execute(
            "SELECT a.ts, a.action, a.detail, u.username FROM audit_log a LEFT JOIN users u ON u.id = a.user_id"
            " WHERE a.action IN ('loan_issued', 'loan_returned', 'fine_charged', 'book_added', 'book_deleted')"
            " ORDER BY a.id DESC LIMIT 8"
        ).fetchall()
        return render_template("dashboard_admin.html", stats=stats, recent=recent)

    loans = [dict(l, est_fine=estimated_fine(l)) for l in user_loans(g.user["id"])]
    history = [l for l in user_loans(g.user["id"], active_only=False) if l["returned_at"]]
    fines = conn.execute(
        "SELECT * FROM fines WHERE user_id = ? ORDER BY created_at DESC LIMIT 50", (g.user["id"],)
    ).fetchall()
    return render_template(
        "dashboard_user.html",
        loans=loans,
        history=history,
        fines=fines,
        unpaid=unpaid_total(conn, g.user["id"]),
        now=iso(utcnow()),
    )
