"""NSMK Library: a small, security-focused library management web app."""
import logging
import os
import secrets
from datetime import timedelta

from flask import Flask


def _load_or_create_secret(instance_path):
    """Return a persistent random secret key stored in the instance folder (never in git)."""
    path = os.path.join(instance_path, "secret_key")
    try:
        with open(path, encoding="ascii") as fh:
            key = fh.read().strip()
        if len(key) >= 64:
            return key
    except FileNotFoundError:
        pass
    key = secrets.token_hex(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(key)
    return key


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        DATABASE=os.environ.get("NSMK_DATABASE") or os.path.join(app.instance_path, "nsmk_library.sqlite3"),
        # Session cookie hardening (OWASP A02 / A07)
        SESSION_COOKIE_NAME="nsmk_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("NSMK_COOKIE_SECURE", "1") != "0",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=64 * 1024,
        # Library rules
        LOAN_DAYS={"student": 14, "teacher": 30},
        MAX_LOANS={"student": 3, "teacher": 10},
        FINE_PER_DAY_PAISE=int(os.environ.get("NSMK_FINE_PER_DAY_PAISE", "500")),  # Rs 5 per day
        # Brute-force protection
        LOCKOUT_THRESHOLD=5,
        LOCKOUT_MINUTES=15,
        IP_FAIL_LIMIT=20,
    )
    if test_config:
        app.config.update(test_config)

    os.makedirs(app.instance_path, exist_ok=True)
    if not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = os.environ.get("NSMK_SECRET_KEY") or _load_or_create_secret(app.instance_path)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    from . import admin, auth, books, db, loans, main, security

    db.init_app(app)
    security.init_app(app)
    for bp in (main.bp, auth.bp, books.bp, loans.bp, admin.bp):
        app.register_blueprint(bp)

    with app.app_context():
        db.init_db()
    return app
