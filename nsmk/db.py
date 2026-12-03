"""SQLite access. All queries in the app use bound parameters (OWASP A03)."""
import sqlite3
from contextlib import contextmanager

import click
from flask import current_app, g


def get_db():
    if "db" not in g:
        # isolation_level=None: autocommit, transactions are opened explicitly with transaction()
        conn = sqlite3.connect(current_app.config["DATABASE"], isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        g.db = conn
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    with current_app.open_resource("schema.sql") as fh:
        get_db().executescript(fh.read().decode("utf-8"))


@contextmanager
def transaction():
    """BEGIN IMMEDIATE takes the write lock up front, so check-then-insert logic is race-free."""
    conn = get_db()
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")


SAMPLE_BOOKS = [
    ("9780132350884", "Clean Code", "Robert C. Martin", "Software Engineering", 3),
    ("9780262033848", "Introduction to Algorithms", "Cormen, Leiserson, Rivest, Stein", "Computer Science", 4),
    ("9780134685991", "Effective Java", "Joshua Bloch", "Programming", 2),
    ("9781492078005", "Learning Python", "Mark Lutz", "Programming", 3),
    ("9780131103627", "The C Programming Language", "Kernighan, Ritchie", "Programming", 2),
    ("9780073523323", "Database System Concepts", "Silberschatz, Korth, Sudarshan", "Databases", 3),
    ("9780133594140", "Computer Networking: A Top-Down Approach", "Kurose, Ross", "Networks", 2),
    ("9781118063330", "Operating System Concepts", "Silberschatz, Galvin, Gagne", "Operating Systems", 3),
]


@click.command("init-db")
def init_db_command():
    """Create the database tables (safe to run repeatedly)."""
    init_db()
    click.echo("Database initialised.")


@click.command("create-admin")
@click.option("--username", prompt=True)
@click.option("--full-name", prompt=True)
@click.password_option()
def create_admin_command(username, full_name, password):
    """Create an admin account. There are no default credentials."""
    from .security import hash_password, new_session_token, validate_password, validate_username

    errors = [e for e in [validate_username(username)] if e] + validate_password(password, username)
    full_name = full_name.strip()
    if not 1 <= len(full_name) <= 100:
        errors.append("full name must be 1-100 characters")
    if errors:
        raise click.ClickException("; ".join(errors))
    conn = get_db()
    if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        raise click.ClickException("That username already exists.")
    conn.execute(
        "INSERT INTO users (username, full_name, role, password_hash, must_change_password, session_token)"
        " VALUES (?, ?, 'admin', ?, 0, ?)",
        (username, full_name, hash_password(password), new_session_token()),
    )
    click.echo(f"Admin '{username}' created.")


@click.command("seed-books")
def seed_books_command():
    """Add a few sample books for trying the app out."""
    conn = get_db()
    added = 0
    for isbn, title, author, category, copies in SAMPLE_BOOKS:
        if conn.execute("SELECT 1 FROM books WHERE isbn = ? AND is_deleted = 0", (isbn,)).fetchone():
            continue
        conn.execute(
            "INSERT INTO books (isbn, title, author, category, total_copies) VALUES (?, ?, ?, ?, ?)",
            (isbn, title, author, category, copies),
        )
        added += 1
    click.echo(f"Added {added} sample book(s).")


def init_app(app):
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
    app.cli.add_command(create_admin_command)
    app.cli.add_command(seed_books_command)
