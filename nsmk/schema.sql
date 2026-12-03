-- NSMK Library schema. Every statement is idempotent, so it is safe to run on every start.
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id                   INTEGER PRIMARY KEY,
    username             TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    full_name            TEXT    NOT NULL,
    role                 TEXT    NOT NULL CHECK (role IN ('admin', 'teacher', 'student')),
    password_hash        TEXT    NOT NULL,
    is_active            INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    must_change_password INTEGER NOT NULL DEFAULT 1 CHECK (must_change_password IN (0, 1)),
    failed_logins        INTEGER NOT NULL DEFAULT 0,
    locked_until         TEXT,
    session_token        TEXT    NOT NULL,
    created_at           TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'))
);

CREATE TABLE IF NOT EXISTS books (
    id           INTEGER PRIMARY KEY,
    isbn         TEXT,
    title        TEXT    NOT NULL,
    author       TEXT    NOT NULL,
    category     TEXT    NOT NULL DEFAULT '',
    total_copies INTEGER NOT NULL CHECK (total_copies BETWEEN 1 AND 1000),
    is_deleted   INTEGER NOT NULL DEFAULT 0 CHECK (is_deleted IN (0, 1)),
    created_at   TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now'))
);
-- An ISBN must be unique among books that have not been deleted.
CREATE UNIQUE INDEX IF NOT EXISTS books_isbn_active ON books(isbn) WHERE is_deleted = 0 AND isbn IS NOT NULL;

CREATE TABLE IF NOT EXISTS loans (
    id          INTEGER PRIMARY KEY,
    book_id     INTEGER NOT NULL REFERENCES books(id) ON DELETE RESTRICT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    issued_at   TEXT    NOT NULL,
    due_at      TEXT    NOT NULL,
    returned_at TEXT,
    issued_by   INTEGER REFERENCES users(id),
    returned_by INTEGER REFERENCES users(id)
);
-- A user can hold at most one copy of the same title at a time.
CREATE UNIQUE INDEX IF NOT EXISTS loans_one_active_per_user_book ON loans(book_id, user_id) WHERE returned_at IS NULL;
CREATE INDEX IF NOT EXISTS loans_user_active ON loans(user_id, returned_at);

CREATE TABLE IF NOT EXISTS fines (
    id           INTEGER PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    loan_id      INTEGER REFERENCES loans(id),
    amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
    reason       TEXT    NOT NULL,
    status       TEXT    NOT NULL DEFAULT 'unpaid' CHECK (status IN ('unpaid', 'paid', 'waived')),
    created_at   TEXT    NOT NULL,
    created_by   INTEGER REFERENCES users(id),
    resolved_at  TEXT,
    resolved_by  INTEGER REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS fines_user_status ON fines(user_id, status);

CREATE TABLE IF NOT EXISTS audit_log (
    id      INTEGER PRIMARY KEY,
    ts      TEXT NOT NULL,
    user_id INTEGER,
    ip      TEXT,
    action  TEXT NOT NULL,
    detail  TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY,
    ip TEXT NOT NULL,
    ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS login_attempts_ip_ts ON login_attempts(ip, ts);
