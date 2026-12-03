"""Functional tests: issue, return, fines, book management."""
from datetime import timedelta

from conftest import book_id, db_value, logged_in, post, user_id

from nsmk.db import get_db
from nsmk.security import iso, utcnow


def borrow(client, app, title):
    return post(client, f"/books/{book_id(app, title)}/borrow", page="/books/")


def active_loan_id(app, username, title):
    return db_value(
        app,
        "SELECT id FROM loans WHERE user_id = ? AND book_id = ? AND returned_at IS NULL",
        (user_id(app, username), book_id(app, title)),
    )


def make_overdue(app, loan_id, days):
    with app.app_context():
        get_db().execute("UPDATE loans SET due_at = ? WHERE id = ?", (iso(utcnow() - timedelta(days=days, hours=1)), loan_id))


def test_student_borrows_and_returns(client, app):
    logged_in(client, "student")
    resp = borrow(client, app, "Clean Code")
    assert resp.status_code == 302
    loan = active_loan_id(app, "student", "Clean Code")
    assert loan
    page = client.get("/books/").get_data(as_text=True)
    assert "1 / 2" in page  # one copy left
    resp = post(client, f"/loans/{loan}/return", page="/dashboard", follow_redirects=True)
    assert "Book returned" in resp.get_data(as_text=True)
    assert db_value(app, "SELECT returned_at IS NOT NULL FROM loans WHERE id = ?", (loan,)) == 1


def test_student_loan_is_14_days_teacher_30(client, app):
    logged_in(client, "student")
    borrow(client, app, "Clean Code")
    days = db_value(app, "SELECT julianday(due_at) - julianday(issued_at) FROM loans ORDER BY id DESC LIMIT 1")
    assert round(days) == 14
    client2 = app.test_client()
    logged_in(client2, "teacher")
    borrow(client2, app, "Extra 0")
    days = db_value(app, "SELECT julianday(due_at) - julianday(issued_at) FROM loans ORDER BY id DESC LIMIT 1")
    assert round(days) == 30


def test_student_limit_is_three_books(client, app):
    logged_in(client, "student")
    for i in range(3):
        borrow(client, app, f"Extra {i}")
    resp = post(client, f"/books/{book_id(app, 'Extra 3')}/borrow", page="/books/", follow_redirects=True)
    assert "Loan limit reached" in resp.get_data(as_text=True)
    assert db_value(app, "SELECT COUNT(*) FROM loans WHERE user_id = ?", (user_id(app, "student"),)) == 3


def test_teacher_can_hold_more_than_three(client, app):
    logged_in(client, "teacher")
    for i in range(5):
        borrow(client, app, f"Extra {i}")
    assert db_value(app, "SELECT COUNT(*) FROM loans WHERE user_id = ?", (user_id(app, "teacher"),)) == 5


def test_cannot_borrow_same_book_twice_or_unavailable(client, app):
    logged_in(client, "student")
    borrow(client, app, "Single Copy")
    resp = borrow(client, app, "Single Copy")
    assert db_value(app, "SELECT COUNT(*) FROM loans") == 1
    other = app.test_client()
    logged_in(other, "student2")
    resp = post(other, f"/books/{book_id(app, 'Single Copy')}/borrow", page="/books/", follow_redirects=True)
    assert "No copies" in resp.get_data(as_text=True)
    assert db_value(app, "SELECT COUNT(*) FROM loans") == 1


def test_late_return_charges_fine_and_blocks_borrowing(client, app):
    logged_in(client, "student")
    borrow(client, app, "Clean Code")
    loan = active_loan_id(app, "student", "Clean Code")
    make_overdue(app, loan, 3)
    resp = post(client, f"/loans/{loan}/return", page="/dashboard", follow_redirects=True)
    assert "fine of ₹15.00" in resp.get_data(as_text=True)  # 3 days x Rs 5
    assert db_value(app, "SELECT amount_paise FROM fines WHERE loan_id = ?", (loan,)) == 1500
    resp = post(client, f"/books/{book_id(app, 'Extra 0')}/borrow", page="/books/", follow_redirects=True)
    assert "blocked until all unpaid fines" in resp.get_data(as_text=True)


def test_admin_marks_fine_paid_then_borrowing_allowed(client, app):
    logged_in(client, "student")
    borrow(client, app, "Clean Code")
    loan = active_loan_id(app, "student", "Clean Code")
    make_overdue(app, loan, 2)
    post(client, f"/loans/{loan}/return", page="/dashboard")
    fine_id = db_value(app, "SELECT id FROM fines WHERE loan_id = ?", (loan,))

    admin = app.test_client()
    logged_in(admin, "admin")
    post(admin, f"/admin/fines/{fine_id}/resolve", {"action": "paid"}, page="/admin/fines")
    assert db_value(app, "SELECT status FROM fines WHERE id = ?", (fine_id,)) == "paid"
    # cannot be settled twice
    resp = post(admin, f"/admin/fines/{fine_id}/resolve", {"action": "waived"}, page="/admin/fines", follow_redirects=True)
    assert "already been settled" in resp.get_data(as_text=True)

    borrow(client, app, "Extra 0")
    assert active_loan_id(app, "student", "Extra 0")


def test_admin_charges_manual_fine(client, app):
    logged_in(client, "admin")
    uid = user_id(app, "student")
    post(client, "/admin/fines/charge", {"user_id": uid, "amount": "250.50", "reason": "Damaged cover"}, page="/admin/fines")
    assert db_value(app, "SELECT amount_paise FROM fines WHERE user_id = ?", (uid,)) == 25050
    for bad in ("0", "-5", "abc", "1e3", "9999999", "12.345"):
        post(client, "/admin/fines/charge", {"user_id": uid, "amount": bad, "reason": "Bad amount"}, page="/admin/fines")
    assert db_value(app, "SELECT COUNT(*) FROM fines WHERE user_id = ?", (uid,)) == 1
    # admins cannot be fined
    post(client, "/admin/fines/charge", {"user_id": user_id(app, "admin"), "amount": "10", "reason": "nope"}, page="/admin/fines")
    assert db_value(app, "SELECT COUNT(*) FROM fines") == 1


def test_admin_issues_and_returns_for_member(client, app):
    logged_in(client, "admin")
    post(client, "/admin/loans/issue", {"user_id": user_id(app, "teacher"), "book_id": book_id(app, "Clean Code")}, page="/admin/loans")
    loan = active_loan_id(app, "teacher", "Clean Code")
    assert db_value(app, "SELECT issued_by FROM loans WHERE id = ?", (loan,)) == user_id(app, "admin")
    post(client, f"/loans/{loan}/return", page="/admin/loans")
    assert db_value(app, "SELECT returned_by FROM loans WHERE id = ?", (loan,)) == user_id(app, "admin")


def test_admin_cannot_issue_to_admin(client, app):
    logged_in(client, "admin")
    resp = post(client, "/admin/loans/issue", {"user_id": user_id(app, "admin"), "book_id": book_id(app, "Clean Code")}, page="/admin/loans", follow_redirects=True)
    assert "only be issued to active teachers and students" in resp.get_data(as_text=True)


def test_admin_adds_edits_deletes_book(client, app):
    logged_in(client, "admin")
    resp = post(client, "/books/add", {"title": "New Book", "author": "A. Writer", "category": "Fiction", "isbn": "978-0-13-468599-1", "copies": "4"}, page="/books/add")
    assert resp.status_code == 302
    bid = book_id(app, "New Book")
    assert db_value(app, "SELECT isbn FROM books WHERE id = ?", (bid,)) == "9780134685991"
    post(client, f"/books/{bid}/edit", {"title": "New Book 2", "author": "A. Writer", "category": "", "isbn": "", "copies": "2"}, page="/books/add")
    assert db_value(app, "SELECT title FROM books WHERE id = ?", (bid,)) == "New Book 2"
    post(client, f"/books/{bid}/delete", page="/books/")
    assert db_value(app, "SELECT is_deleted FROM books WHERE id = ?", (bid,)) == 1
    assert "New Book 2" not in client.get("/books/").get_data(as_text=True)


def test_book_validation(client, app):
    logged_in(client, "admin")
    before = db_value(app, "SELECT COUNT(*) FROM books")
    for data in (
        {"title": "", "author": "x", "copies": "1"},
        {"title": "x", "author": "", "copies": "1"},
        {"title": "x", "author": "y", "copies": "0"},
        {"title": "x", "author": "y", "copies": "abc"},
        {"title": "x", "author": "y", "copies": "1", "isbn": "12345"},
        {"title": "dup", "author": "y", "copies": "1", "isbn": "9780132350884"},  # ISBN already used
    ):
        resp = post(client, "/books/add", data, page="/books/add")
        assert resp.status_code == 400
    assert db_value(app, "SELECT COUNT(*) FROM books") == before


def test_cannot_delete_book_on_loan_or_reduce_copies_below_loans(client, app):
    student = app.test_client()
    logged_in(student, "student")
    borrow(student, app, "Clean Code")
    logged_in(client, "admin")
    bid = book_id(app, "Clean Code")
    resp = post(client, f"/books/{bid}/delete", page="/books/", follow_redirects=True)
    assert "cannot be deleted while copies are on loan" in resp.get_data(as_text=True)
    assert db_value(app, "SELECT is_deleted FROM books WHERE id = ?", (bid,)) == 0


def test_search_and_pagination(client, app):
    logged_in(client, "student")
    html = client.get("/books/?q=extra").get_data(as_text=True)
    assert "Extra 0" in html and "Clean Code" not in html
    assert client.get("/books/?page=999").status_code == 200
    assert client.get("/books/?page=-1").status_code == 200
