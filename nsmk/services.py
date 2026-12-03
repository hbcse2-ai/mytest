"""Library business rules. Every rule is enforced here, server-side, inside a transaction (OWASP A04)."""
from datetime import timedelta

from flask import current_app
from werkzeug.exceptions import NotFound

from .db import get_db, transaction
from .security import audit, iso, parse_ts, utcnow


class LibraryError(Exception):
    """A rule was broken; the message is safe to show to the user."""


def active_loan_count(conn, user_id):
    return conn.execute("SELECT COUNT(*) FROM loans WHERE user_id = ? AND returned_at IS NULL", (user_id,)).fetchone()[0]


def copies_on_loan(conn, book_id):
    return conn.execute("SELECT COUNT(*) FROM loans WHERE book_id = ? AND returned_at IS NULL", (book_id,)).fetchone()[0]


def unpaid_total(conn, user_id):
    return conn.execute(
        "SELECT COALESCE(SUM(amount_paise), 0) FROM fines WHERE user_id = ? AND status = 'unpaid'", (user_id,)
    ).fetchone()[0]


def issue_book(book_id, borrower_id, actor_id):
    cfg = current_app.config
    with transaction() as conn:
        book = conn.execute("SELECT * FROM books WHERE id = ? AND is_deleted = 0", (book_id,)).fetchone()
        if book is None:
            raise LibraryError("Book not found.")
        user = conn.execute("SELECT * FROM users WHERE id = ? AND is_active = 1", (borrower_id,)).fetchone()
        if user is None or user["role"] not in cfg["LOAN_DAYS"]:
            raise LibraryError("Books can only be issued to active teachers and students.")
        if unpaid_total(conn, user["id"]) > 0:
            raise LibraryError("Borrowing is blocked until all unpaid fines are cleared.")
        limit = cfg["MAX_LOANS"][user["role"]]
        if active_loan_count(conn, user["id"]) >= limit:
            raise LibraryError(f"Loan limit reached: a {user['role']} can hold {limit} books at a time.")
        already = conn.execute(
            "SELECT 1 FROM loans WHERE book_id = ? AND user_id = ? AND returned_at IS NULL", (book_id, user["id"])
        ).fetchone()
        if already:
            raise LibraryError("This user already has a copy of that book.")
        if copies_on_loan(conn, book_id) >= book["total_copies"]:
            raise LibraryError("No copies of that book are available right now.")
        now = utcnow()
        due = now + timedelta(days=cfg["LOAN_DAYS"][user["role"]])
        cur = conn.execute(
            "INSERT INTO loans (book_id, user_id, issued_at, due_at, issued_by) VALUES (?, ?, ?, ?, ?)",
            (book_id, user["id"], iso(now), iso(due), actor_id),
        )
        audit("loan_issued", f"loan={cur.lastrowid} book={book_id} borrower={user['id']}", user_id=actor_id)
        return cur.lastrowid, due


def return_loan(loan_id, actor):
    """Return a loan. Non-admins may only return their own loans. Returns the late fine in paise (0 if none)."""
    cfg = current_app.config
    with transaction() as conn:
        loan = conn.execute("SELECT * FROM loans WHERE id = ? AND returned_at IS NULL", (loan_id,)).fetchone()
        # 404 rather than 403 for someone else's loan, so loan IDs cannot be probed.
        if loan is None or (actor["role"] != "admin" and loan["user_id"] != actor["id"]):
            raise NotFound()
        now = utcnow()
        conn.execute("UPDATE loans SET returned_at = ?, returned_by = ? WHERE id = ?", (iso(now), actor["id"], loan_id))
        days_late = (now - parse_ts(loan["due_at"])).days
        fine = 0
        if days_late > 0:
            fine = days_late * cfg["FINE_PER_DAY_PAISE"]
            conn.execute(
                "INSERT INTO fines (user_id, loan_id, amount_paise, reason, created_at, created_by)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (loan["user_id"], loan_id, fine, f"Late return: {days_late} day(s) overdue", iso(now), actor["id"]),
            )
        audit("loan_returned", f"loan={loan_id} days_late={max(days_late, 0)} fine_paise={fine}", user_id=actor["id"])
        return fine


def charge_fine(user_id, amount_paise, reason, actor_id):
    with transaction() as conn:
        user = conn.execute("SELECT id, role FROM users WHERE id = ?", (user_id,)).fetchone()
        if user is None or user["role"] == "admin":
            raise LibraryError("Fines can only be charged to teachers and students.")
        cur = conn.execute(
            "INSERT INTO fines (user_id, amount_paise, reason, created_at, created_by) VALUES (?, ?, ?, ?, ?)",
            (user_id, amount_paise, reason, iso(utcnow()), actor_id),
        )
        audit("fine_charged", f"fine={cur.lastrowid} user={user_id} paise={amount_paise}", user_id=actor_id)
        return cur.lastrowid


def resolve_fine(fine_id, new_status, actor_id):
    if new_status not in ("paid", "waived"):
        raise LibraryError("Unknown action.")
    with transaction() as conn:
        fine = conn.execute("SELECT * FROM fines WHERE id = ?", (fine_id,)).fetchone()
        if fine is None:
            raise NotFound()
        if fine["status"] != "unpaid":
            raise LibraryError("That fine has already been settled.")
        conn.execute(
            "UPDATE fines SET status = ?, resolved_at = ?, resolved_by = ? WHERE id = ?",
            (new_status, iso(utcnow()), actor_id, fine_id),
        )
        audit("fine_" + new_status, f"fine={fine_id}", user_id=actor_id)


def delete_book(book_id, actor_id):
    """Soft delete, so loan and fine history keeps its references."""
    with transaction() as conn:
        book = conn.execute("SELECT * FROM books WHERE id = ? AND is_deleted = 0", (book_id,)).fetchone()
        if book is None:
            raise NotFound()
        if copies_on_loan(conn, book_id):
            raise LibraryError("This book cannot be deleted while copies are on loan.")
        conn.execute("UPDATE books SET is_deleted = 1 WHERE id = ?", (book_id,))
        audit("book_deleted", f"book={book_id} title={book['title']}", user_id=actor_id)


def save_book(data, actor_id, book_id=None):
    with transaction() as conn:
        if data["isbn"]:
            clash = conn.execute(
                "SELECT id FROM books WHERE isbn = ? AND is_deleted = 0 AND id IS NOT ?", (data["isbn"], book_id)
            ).fetchone()
            if clash:
                raise LibraryError("Another book already uses that ISBN.")
        if book_id is None:
            cur = conn.execute(
                "INSERT INTO books (isbn, title, author, category, total_copies) VALUES (?, ?, ?, ?, ?)",
                (data["isbn"] or None, data["title"], data["author"], data["category"], data["copies"]),
            )
            audit("book_added", f"book={cur.lastrowid} title={data['title']}", user_id=actor_id)
            return cur.lastrowid
        book = conn.execute("SELECT * FROM books WHERE id = ? AND is_deleted = 0", (book_id,)).fetchone()
        if book is None:
            raise NotFound()
        on_loan = copies_on_loan(conn, book_id)
        if data["copies"] < on_loan:
            raise LibraryError(f"{on_loan} copies are on loan, so total copies cannot be lower than that.")
        conn.execute(
            "UPDATE books SET isbn = ?, title = ?, author = ?, category = ?, total_copies = ? WHERE id = ?",
            (data["isbn"] or None, data["title"], data["author"], data["category"], data["copies"], book_id),
        )
        audit("book_updated", f"book={book_id}", user_id=actor_id)
        return book_id


ACTIVE_LOANS_SQL = (
    "SELECT l.*, b.title, b.author FROM loans l JOIN books b ON b.id = l.book_id"
    " WHERE l.user_id = ? AND l.returned_at IS NULL ORDER BY l.due_at"
)
RECENT_LOANS_SQL = (
    "SELECT l.*, b.title, b.author FROM loans l JOIN books b ON b.id = l.book_id"
    " WHERE l.user_id = ? ORDER BY l.issued_at DESC LIMIT 20"
)


def user_loans(user_id, active_only=True):
    sql = ACTIVE_LOANS_SQL if active_only else RECENT_LOANS_SQL
    return get_db().execute(sql, (user_id,)).fetchall()


def estimated_fine(loan):
    days = (utcnow() - parse_ts(loan["due_at"])).days
    return max(days, 0) * current_app.config["FINE_PER_DAY_PAISE"]
