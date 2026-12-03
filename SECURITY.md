# Security design: OWASP Top 10 (2021)

This page explains how NSMK Library handles each OWASP Top 10 risk, and which automated tests check it. The tests are in `tests/test_security.py`, grouped by category. To run them:

```bash
pytest                          # functional and security tests
bandit -r nsmk                  # static analysis
pip-audit -r requirements.txt   # known CVEs in dependencies
```

## A01 Broken Access Control

- **Deny by default:** every page requires login. The whole `/admin` blueprint is guarded by a single admin-only check, and other admin routes use `@roles_required("admin")`.
- **Object-level checks:** students and teachers can only return **their own** loans. Someone else's loan returns *404*, so IDs cannot be probed.
- **CSRF protection:** every form carries a per-session token that is compared in constant time. Any POST without a valid token is rejected with 400.
- **State changes are POST-only.** Deleting, logging out, issuing and returning cannot be triggered by a link or an image tag.
- Denied attempts are written to the audit log.
- *Tests:* `test_anonymous_users_are_redirected_to_login`, `test_students_and_teachers_cannot_use_admin_pages`, `test_student_cannot_return_someone_elses_loan`, `test_csrf_token_required`, `test_state_changes_require_post`

## A02 Cryptographic Failures

- Passwords are hashed with **scrypt** and a per-password random salt (Werkzeug). Plain-text passwords are never stored or logged.
- Session cookies are signed with a 256-bit random secret. The secret is kept in `instance/secret_key` or `NSMK_SECRET_KEY`, never in git.
- Cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` by default. HSTS is sent when the app is served over HTTPS.
- Temporary passwords are shown once in the response. They are never put in the (readable) session cookie.
- *Tests:* `test_passwords_are_hashed_with_scrypt`, `test_session_cookie_flags`, `test_secure_cookie_is_default`

## A03 Injection

- **All SQL uses bound parameters.** Search input passed to `LIKE` is escaped, so `%` and `_` are matched literally.
- Jinja2 auto-escaping is on for all templates, and a strict **Content-Security-Policy** (`script-src 'self'`, no inline scripts) blocks injected scripts even if escaping were ever bypassed.
- Inputs are validated server-side: username pattern, ISBN format, number ranges, text lengths, and money as a decimal with at most 2 places.
- *Tests:* `test_sql_injection_in_login_and_search`, `test_stored_xss_is_escaped`, `test_reflected_xss_in_search_is_escaped`

## A04 Insecure Design

- Business rules are enforced on the server inside a single `BEGIN IMMEDIATE` transaction, so they cannot be skipped or raced. The rules are loan limits, available copies, one copy per member, no borrowing with unpaid fines, and no deleting books that are on loan.
- Database constraints act as a second safety net: `CHECK` constraints, foreign keys, and a unique index preventing duplicate active loans.
- Money is stored as integer paise, which avoids floating-point rounding errors.
- *Tests:* `test_cannot_tamper_with_ids_or_amounts`, plus the rule tests in `tests/test_library.py`

## A05 Security Misconfiguration

- Security headers are sent on every response: `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy`. `Cache-Control: no-store` is set on pages.
- Debug mode is off. Custom error pages show no stack traces.
- **There are no default accounts.** The first admin is created with `flask --app nsmk create-admin`, which enforces the password policy.
- Request bodies are capped at 64 KB.
- *Tests:* `test_security_headers`, `test_errors_do_not_leak_details`, `test_no_default_admin_account`, `test_request_size_limit`

## A06 Vulnerable and Outdated Components

- Dependencies are few (Flask and Waitress) and pinned in `requirements.txt`.
- `pip-audit` checks them against known CVEs. At release it reported "No known vulnerabilities found".

## A07 Identification and Authentication Failures

- **Password policy:** 10–128 characters, with uppercase, lowercase and a digit, and must not contain the username.
- **Account lockout:** after 5 failed logins the account is locked for 15 minutes.
- **Per-IP throttling:** after 20 failures in 15 minutes, further attempts get HTTP 429.
- **The same error message** is shown for an unknown user, a wrong password, a locked account or an inactive account. A dummy hash check keeps response times the same, which prevents username enumeration.
- **The session is regenerated on login**, which prevents session fixation. There is a 30-minute idle timeout.
- A server-side session token is rotated when a password changes, an admin resets it, or a user is deactivated. This immediately ends all of that user's existing sessions.
- New and reset accounts must change their temporary password before doing anything else.
- The post-login `next` redirect only accepts same-site relative paths, which prevents open redirects.
- *Tests:* `test_generic_login_error_for_unknown_user_and_wrong_password`, `test_account_lockout_after_five_failures`, `test_ip_throttling`, `test_session_is_regenerated_on_login`, `test_open_redirect_blocked`, `test_logout_invalidates_session`, `test_deactivation_ends_existing_sessions`, `test_idle_session_timeout`, `test_new_user_must_change_temp_password`, `test_password_policy`

## A08 Software and Data Integrity Failures

- Sessions are signed (itsdangerous). No pickle or other unsafe deserialisation is used.
- CSRF tokens protect every state-changing request (see A01).
- Static assets come only from the app itself. No third-party CDNs are used.

## A09 Security Logging and Monitoring Failures

- The `audit_log` table records every login success and failure, lockout, throttle, denied access, password change and reset, and every library change: books, loans, fines and users. Each entry includes the time, user and IP address.
- Admins can view the log at **Audit log**. Suspicious events are highlighted.
- Line breaks are stripped from logged values, which prevents log injection.
- *Tests:* `test_security_events_are_audited`, `test_audit_log_strips_newlines`

## A10 Server-Side Request Forgery

- The app never makes outbound HTTP requests based on user input, so there is no SSRF attack surface.

## Desktop app (shared over the network)

- Traffic between computers uses TLS 1.2 or newer, with a self-signed host certificate. **Clients pin that certificate** after you compare the security code during pairing. A different or forged certificate is refused before any credential is sent (A02, A07).
- The embedded window talks only to a relay on `127.0.0.1`. The relay checks the `Host` header, which blocks DNS rebinding (A01). The window runs in private mode.
- The database, secret key and TLS private key stay on the host in the user's `%APPDATA%` folder (A02).
- All access control stays on the host, so a modified client gains nothing (A01, A04).
- *Tests:* `tests/test_desktop.py`, including `test_impostor_server_is_rejected`, `test_relay_rejects_foreign_host_header`, `test_full_login_through_the_relay` and `test_plain_http_to_host_is_refused`

## Reporting a vulnerability

Please open a private security advisory on the GitHub repository rather than a public issue.
