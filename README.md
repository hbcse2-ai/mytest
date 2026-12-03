# NSMK Library

A web-based library management system for a school or college. It has three kinds of accounts, **Admin**, **Teacher** and **Student**. It stores its data in **SQLite** and is built to defend against the **OWASP Top 10** web application risks.

## Features

| | Admin (librarian) | Teacher | Student |
| --- | :---: | :---: | :---: |
| Search the book catalogue | ✅ | ✅ | ✅ |
| Borrow (issue to self) and return own books | — | ✅ | ✅ |
| Issue a book to any teacher or student, and mark returns | ✅ | — | — |
| Add, edit and delete books | ✅ | — | — |
| Charge fines, and mark fines paid or waived | ✅ | — | — |
| Create accounts, reset passwords, deactivate users | ✅ | — | — |
| View the security audit log | ✅ | — | — |
| See own loans, due dates and fines | — | ✅ | ✅ |

### Library rules

| Rule | Student | Teacher |
| --- | --- | --- |
| Loan period | 14 days | 30 days |
| Books held at once | 3 | 10 |
| Late fine | ₹5 per day overdue (`NSMK_FINE_PER_DAY_PAISE`) | same |

- Late fines are charged automatically when an overdue book is returned.
- A member with **any unpaid fine cannot borrow** until an admin marks the fine paid or waived.
- Admins can also charge manual fines, for example for a lost or damaged book.
- A book cannot be deleted while copies are on loan. Deleting a book hides it but keeps its loan history.

## Two ways to use it

- **Desktop app (Windows):** download `NSMK Library.exe`. Run it on the library PC as the **host**, and on every other PC as a **client**. Everyone shares one database over an encrypted, certificate-pinned connection. See **[DESKTOP.md](DESKTOP.md)**.
- **Web app:** run the server below and use any browser.

## Quick start: web app (Windows)

```powershell
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

flask --app nsmk create-admin      # prompts for username, name and a strong password
flask --app nsmk seed-books        # optional: adds 8 sample books

$env:NSMK_COOKIE_SECURE = "0"      # local testing over plain http only
flask --app nsmk run
```

Open <http://127.0.0.1:5000>, log in as the admin, then go to **Users → Add user** to create teachers and students. Each new user gets a one-time temporary password and must change it at first login.

On macOS or Linux, use `python3 -m venv .venv`, `source .venv/bin/activate` and `export NSMK_COOKIE_SECURE=0`.

## Running in production

```bash
pip install -r requirements.txt
export NSMK_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
waitress-serve --listen=127.0.0.1:8000 wsgi:app
```

Put it behind a reverse proxy (nginx, IIS or Caddy) that serves **HTTPS**. Leave `NSMK_COOKIE_SECURE` unset in production so session cookies are only sent over HTTPS. If the proxy forwards client IPs, wrap the app with Werkzeug's `ProxyFix`, so that rate limiting and the audit log see real addresses.

### Configuration (environment variables)

| Variable | Default | Purpose |
| --- | --- | --- |
| `NSMK_SECRET_KEY` | random key generated in `instance/secret_key` | Signs session cookies |
| `NSMK_DATABASE` | `instance/nsmk_library.sqlite3` | SQLite database file |
| `NSMK_COOKIE_SECURE` | `1` | Set to `0` only for local plain-http testing |
| `NSMK_FINE_PER_DAY_PAISE` | `500` (₹5) | Late fine per day |

The `instance/` folder holds the database and secret key. It is git-ignored, so back it up separately.

## Tests and security checks

```bash
pip install -r requirements-dev.txt
pytest                                  # 54 functional, security and desktop tests
bandit -r nsmk nsmk_desktop             # static security analysis
pip-audit -r requirements.txt           # known-vulnerable dependency check
```

See [SECURITY.md](SECURITY.md) for how each OWASP Top 10 risk is handled and which tests cover it.

## Project layout

```
nsmk/
  __init__.py      app factory and configuration
  security.py      sessions, CSRF, access control, headers, password policy, audit log
  services.py      library rules: issue, return, fines, books (transactional)
  auth.py          login (with lockout), logout, change password
  books.py         catalogue, borrow, add/edit/delete books
  loans.py         returning books
  admin.py         users, issue desk, fines, audit log (admin only)
  db.py            SQLite connection plus CLI: init-db, create-admin, seed-books
  schema.sql       tables, constraints and indexes
  templates/ static/
nsmk_desktop/      desktop app: TLS host server, pinned relay, setup wizard, window
run_desktop.py     desktop entry point (build_desktop.ps1 builds the .exe)
tests/             pytest suite (test_security.py is organised by OWASP category)
wsgi.py            production entry point
```

## License

MIT
