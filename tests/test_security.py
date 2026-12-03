"""Security tests, grouped by OWASP Top 10 (2021) category."""
from conftest import PASSWORDS, book_id, csrf, db_value, find, logged_in, login, post, user_id

from nsmk.db import get_db


# ------------------------------------------------------------------ A01 Broken Access Control
def test_anonymous_users_are_redirected_to_login(client):
    for path in ("/dashboard", "/books/", "/admin/users", "/admin/fines", "/admin/loans", "/admin/audit", "/password"):
        resp = client.get(path)
        assert resp.status_code == 302 and "/login" in resp.headers["Location"], path


def test_students_and_teachers_cannot_use_admin_pages(app):
    for role in ("student", "teacher"):
        c = app.test_client()
        logged_in(c, role)
        for path in ("/admin/users", "/admin/users/new", "/admin/fines", "/admin/loans", "/admin/audit", "/books/add"):
            assert c.get(path).status_code == 403, (role, path)
        assert post(c, "/admin/fines/charge", {"user_id": user_id(app, role), "amount": "1", "reason": "self"}, page="/books/").status_code == 403
        assert post(c, f"/books/{book_id(app, 'Clean Code')}/delete", page="/books/").status_code == 403
        assert post(c, "/admin/users/new", {"username": "evil", "full_name": "x", "role": "admin"}, page="/books/").status_code == 403
    assert db_value(app, "SELECT COUNT(*) FROM fines") == 0
    assert db_value(app, "SELECT is_deleted FROM books WHERE title = 'Clean Code'") == 0
    assert db_value(app, "SELECT COUNT(*) FROM users WHERE username = 'evil'") == 0
    assert db_value(app, "SELECT COUNT(*) FROM audit_log WHERE action = 'access_denied'") > 0


def test_student_cannot_return_someone_elses_loan(app):
    owner = app.test_client()
    logged_in(owner, "student")
    post(owner, f"/books/{book_id(app, 'Clean Code')}/borrow", page="/books/")
    loan = db_value(app, "SELECT id FROM loans")
    attacker = app.test_client()
    logged_in(attacker, "student2")
    assert post(attacker, f"/loans/{loan}/return", page="/dashboard").status_code == 404  # IDOR blocked
    assert db_value(app, "SELECT returned_at FROM loans WHERE id = ?", (loan,)) is None


def test_admin_cannot_borrow_for_themselves_via_borrow_route(client, app):
    logged_in(client, "admin")
    assert post(client, f"/books/{book_id(app, 'Clean Code')}/borrow", page="/books/").status_code == 403


def test_state_changes_require_post(client, app):
    logged_in(client, "admin")
    assert client.get(f"/books/{book_id(app, 'Clean Code')}/delete").status_code == 405
    assert client.get("/logout").status_code == 405


def test_csrf_token_required(client, app):
    logged_in(client, "admin")
    bid = book_id(app, "Clean Code")
    assert client.post(f"/books/{bid}/delete").status_code == 400
    assert client.post(f"/books/{bid}/delete", data={"csrf_token": "forged"}).status_code == 400
    assert db_value(app, "SELECT is_deleted FROM books WHERE id = ?", (bid,)) == 0
    assert client.post("/login", data={"username": "admin", "password": PASSWORDS["admin"]}).status_code == 400


# ------------------------------------------------------------------ A02 Cryptographic Failures
def test_passwords_are_hashed_with_scrypt(app):
    stored = db_value(app, "SELECT password_hash FROM users WHERE username = 'admin'")
    assert stored.startswith("scrypt:") and PASSWORDS["admin"] not in stored


def test_session_cookie_flags(client):
    resp = login(client, "student")
    cookie = resp.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert PASSWORDS["student"] not in cookie


def test_secure_cookie_is_default(tmp_path, monkeypatch):
    from nsmk import create_app

    monkeypatch.delenv("NSMK_COOKIE_SECURE", raising=False)
    app = create_app({"DATABASE": str(tmp_path / "x.db"), "SECRET_KEY": "k" * 64})
    assert app.config["SESSION_COOKIE_SECURE"] is True


# ------------------------------------------------------------------ A03 Injection
def test_sql_injection_in_login_and_search(client, app):
    resp = post(client, "/login", {"username": "admin' --", "password": "x"})
    assert resp.status_code == 401
    resp = post(client, "/login", {"username": "' OR '1'='1", "password": "' OR '1'='1"})
    assert resp.status_code == 401
    logged_in(client, "student")
    for q in ("' OR 1=1 --", "%", "_", "\\", "'; DROP TABLE books; --"):
        resp = client.get("/books/", query_string={"q": q})
        assert resp.status_code == 200
        assert "Clean Code" not in resp.get_data(as_text=True), q
    assert db_value(app, "SELECT COUNT(*) FROM books") == 7


def test_stored_xss_is_escaped(client, app):
    logged_in(client, "admin")
    payload = '<script>alert("x")</script>'
    post(client, "/books/add", {"title": payload, "author": "<img src=x onerror=alert(1)>", "copies": "1"}, page="/books/add")
    html = client.get("/books/").get_data(as_text=True)
    assert payload not in html and "<img src=x" not in html
    assert "&lt;script&gt;" in html


def test_reflected_xss_in_search_is_escaped(client):
    logged_in(client, "student")
    html = client.get("/books/", query_string={"q": '"><script>alert(1)</script>'}).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html


# ------------------------------------------------------------------ A04 Insecure Design
def test_cannot_tamper_with_ids_or_amounts(client, app):
    logged_in(client, "admin")
    for bad_id in ("abc", "-1", "1 OR 1=1", ""):
        post(client, "/admin/loans/issue", {"user_id": bad_id, "book_id": bad_id}, page="/admin/loans")
    assert db_value(app, "SELECT COUNT(*) FROM loans") == 0
    assert post(client, "/admin/fines/999/resolve", {"action": "paid"}, page="/admin/fines").status_code == 404


# ------------------------------------------------------------------ A05 Security Misconfiguration
def test_security_headers(client):
    resp = client.get("/login")
    h = resp.headers
    assert "default-src 'self'" in h["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["X-Frame-Options"] == "DENY"
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["Referrer-Policy"] == "same-origin"
    assert h["Cache-Control"] == "no-store"


def test_errors_do_not_leak_details(client):
    resp = client.get("/no-such-page")
    assert resp.status_code == 404
    body = resp.get_data(as_text=True)
    assert "Traceback" not in body and "werkzeug" not in body.lower()


def test_no_default_admin_account(tmp_path):
    from nsmk import create_app

    app = create_app({"DATABASE": str(tmp_path / "fresh.db"), "SECRET_KEY": "k" * 64})
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0


def test_request_size_limit(client):
    assert client.post("/login", data={"username": "a" * 100_000}).status_code == 413


# ------------------------------------------------------------------ A07 Identification & Authentication Failures
def test_generic_login_error_for_unknown_user_and_wrong_password(client):
    r1 = post(client, "/login", {"username": "nobody", "password": "whatever"})
    r2 = post(client, "/login", {"username": "admin", "password": "wrong"})
    assert r1.status_code == r2.status_code == 401
    assert "Invalid username or password." in r1.get_data(as_text=True)
    assert "Invalid username or password." in r2.get_data(as_text=True)


def test_account_lockout_after_five_failures(client, app):
    for _ in range(5):
        post(client, "/login", {"username": "student", "password": "wrong-password"})
    assert db_value(app, "SELECT locked_until IS NOT NULL FROM users WHERE username = 'student'") == 1
    # correct password is refused while locked
    assert login(client, "student").status_code == 401
    assert db_value(app, "SELECT COUNT(*) FROM audit_log WHERE action = 'account_locked'") == 1


def test_ip_throttling(app):
    app.config["IP_FAIL_LIMIT"] = 3
    c = app.test_client()
    for name in ("a1", "a2", "a3"):
        post(c, "/login", {"username": name, "password": "x"})
    assert post(c, "/login", {"username": "admin", "password": PASSWORDS["admin"]}).status_code == 429


def test_session_is_regenerated_on_login(client):
    csrf(client)
    with client.session_transaction() as s:
        s["planted"] = "attacker-value"
    login(client, "student")
    with client.session_transaction() as s:
        assert "planted" not in s and "uid" in s


def test_open_redirect_blocked(client):
    token = csrf(client)
    for target in ("//evil.example", "https://evil.example", "/\\evil.example"):
        resp = client.post(f"/login?next={target}", data={"username": "student", "password": PASSWORDS["student"], "csrf_token": token})
        assert resp.headers["Location"].endswith("/dashboard"), target
        client.post("/logout", data={"csrf_token": csrf(client, "/dashboard")})
        token = csrf(client)


def test_logout_invalidates_session(client):
    logged_in(client, "student")
    post(client, "/logout", page="/dashboard")
    assert client.get("/dashboard").status_code == 302


def test_deactivation_ends_existing_sessions(app):
    victim = app.test_client()
    logged_in(victim, "student")
    assert victim.get("/dashboard").status_code == 200
    admin = app.test_client()
    logged_in(admin, "admin")
    post(admin, f"/admin/users/{user_id(app, 'student')}/toggle", page="/admin/users")
    assert victim.get("/dashboard").status_code == 302
    assert login(app.test_client(), "student").status_code == 401


def test_idle_session_timeout(client):
    logged_in(client, "student")
    with client.session_transaction() as s:
        s["last"] = s["last"] - 31 * 60
    assert client.get("/dashboard").status_code == 302


def test_new_user_must_change_temp_password(client, app):
    logged_in(client, "admin")
    resp = post(client, "/admin/users/new", {"username": "newkid", "full_name": "New Kid", "role": "student"}, page="/admin/users/new")
    temp = find(r"Temporary password</dt><dd class=\"mono\">([^<]+)</dd>", resp.get_data(as_text=True))
    assert temp and db_value(app, "SELECT must_change_password FROM users WHERE username = 'newkid'") == 1
    kid = app.test_client()
    login(kid, "newkid", temp)
    assert "/password" in kid.get("/books/").headers["Location"]  # forced to change first
    weak = post(kid, "/password", {"current_password": temp, "new_password": "short", "confirm_password": "short"}, page="/password")
    assert weak.status_code == 400
    ok = post(kid, "/password", {"current_password": temp, "new_password": "BrandNew12345", "confirm_password": "BrandNew12345"}, page="/password")
    assert ok.status_code == 302
    assert kid.get("/books/").status_code == 200


def test_password_policy():
    from nsmk.security import validate_password

    assert validate_password("Abcdefgh12") == []
    for weak in ("short1A", "alllowercase123", "ALLUPPERCASE123", "NoDigitsHereAtAll", "x" * 200):
        assert validate_password(weak), weak
    assert validate_password("Student123x", "student")  # contains the username


# ------------------------------------------------------------------ A09 Logging & Monitoring
def test_security_events_are_audited(client, app):
    post(client, "/login", {"username": "admin", "password": "bad"})
    logged_in(client, "admin")
    actions = {r[0] for r in _rows(app, "SELECT action FROM audit_log")}
    assert {"login_failed", "login_success"} <= actions


def test_audit_log_strips_newlines(client, app):
    post(client, "/login", {"username": "evil\nFAKE ENTRY", "password": "x"})
    detail = db_value(app, "SELECT detail FROM audit_log WHERE action = 'login_failed'")
    assert "\n" not in detail


def _rows(app, sql):
    with app.app_context():
        return get_db().execute(sql).fetchall()
