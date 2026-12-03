import re

import pytest

from nsmk import create_app
from nsmk.db import get_db
from nsmk.security import hash_password, new_session_token

PASSWORDS = {"admin": "AdminPass123", "teacher": "TeacherPass123", "student": "StudentPass123", "student2": "Student2Pass123"}


@pytest.fixture
def app(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "DATABASE": str(tmp_path / "test.sqlite3"),
            "SECRET_KEY": "test-secret-key-" + "x" * 48,
            "SESSION_COOKIE_SECURE": False,  # the test client speaks plain http
        }
    )
    with app.app_context():
        conn = get_db()
        for username, role in (("admin", "admin"), ("teacher", "teacher"), ("student", "student"), ("student2", "student")):
            conn.execute(
                "INSERT INTO users (username, full_name, role, password_hash, must_change_password, session_token)"
                " VALUES (?, ?, ?, ?, 0, ?)",
                (username, username.title(), role, hash_password(PASSWORDS[username]), new_session_token()),
            )
        conn.execute("INSERT INTO books (isbn, title, author, category, total_copies) VALUES ('9780132350884', 'Clean Code', 'Robert Martin', 'SE', 2)")
        conn.execute("INSERT INTO books (isbn, title, author, category, total_copies) VALUES (NULL, 'Single Copy', 'Someone', 'Misc', 1)")
        for i in range(5):
            conn.execute("INSERT INTO books (title, author, total_copies) VALUES (?, 'Author', 3)", (f"Extra {i}",))
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def csrf(client, path="/login"):
    """Render a page so a CSRF token exists in the session, then read it back."""
    client.get(path)
    with client.session_transaction() as sess:
        return sess["_csrf"]


def post(client, path, data=None, page="/login", **kw):
    data = dict(data or {})
    data["csrf_token"] = csrf(client, page)
    return client.post(path, data=data, **kw)


def login(client, username, password=None):
    return post(client, "/login", {"username": username, "password": password or PASSWORDS[username]})


def logged_in(client, username):
    resp = login(client, username)
    assert resp.status_code == 302, resp.data
    return client


def db_value(app, sql, params=()):
    with app.app_context():
        return get_db().execute(sql, params).fetchone()[0]


def book_id(app, title):
    return db_value(app, "SELECT id FROM books WHERE title = ?", (title,))


def user_id(app, username):
    return db_value(app, "SELECT id FROM users WHERE username = ?", (username,))


def find(pattern, html):
    m = re.search(pattern, html)
    return m.group(1) if m else None
