"""Host side: the NSMK web app served over TLS on the local network with cheroot (a production WSGI server)."""
import threading

from cheroot import wsgi
from cheroot.ssl.builtin import BuiltinSSLAdapter

from . import config, tls


def create_host_app():
    """The same Flask app as the web version, with its database and secret key in the desktop data folder."""
    from nsmk import _load_or_create_secret, create_app

    return create_app(
        {
            "DATABASE": config.path("nsmk_library.sqlite3"),
            "SECRET_KEY": _load_or_create_secret(config.data_dir()),
            "SESSION_COOKIE_SECURE": True,  # traffic between computers is always TLS
        }
    )


def admin_exists(app):
    from nsmk.db import get_db

    with app.app_context():
        return get_db().execute("SELECT 1 FROM users WHERE role = 'admin' AND is_active = 1 LIMIT 1").fetchone() is not None


def create_admin(app, username, full_name, password, confirm):
    """Create the first admin. Returns a list of problems (empty on success)."""
    from nsmk.db import get_db
    from nsmk.security import hash_password, new_session_token, validate_password, validate_username

    username, full_name = username.strip(), full_name.strip()
    problems = [p for p in [validate_username(username)] if p]
    if not 1 <= len(full_name) <= 100:
        problems.append("Full name is required.")
    if password != confirm:
        problems.append("The passwords do not match.")
    weak = validate_password(password, username)
    if weak:
        problems.append("Password needs: " + ", ".join(weak) + ".")
    if problems:
        return problems
    with app.app_context():
        conn = get_db()
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            return ["That username already exists."]
        conn.execute(
            "INSERT INTO users (username, full_name, role, password_hash, must_change_password, session_token)"
            " VALUES (?, ?, 'admin', ?, 0, ?)",
            (username, full_name, hash_password(password), new_session_token()),
        )
    return []


class _Adapter(BuiltinSSLAdapter):
    def __init__(self, cert_path, key_path):
        super().__init__(cert_path, key_path)
        self.context = tls.server_context(cert_path, key_path)  # TLS 1.2+ only


class LibraryServer:
    def __init__(self, app, host, port, cert_path, key_path):
        self._server = wsgi.Server((host, port), app, numthreads=10, server_name="nsmk-library")
        self._server.ssl_adapter = _Adapter(cert_path, key_path)
        self._thread = None

    def start(self):
        self._server.prepare()  # binds the port now, so "port in use" errors surface immediately
        self._thread = threading.Thread(target=self._server.serve, name="nsmk-server", daemon=True)
        self._thread.start()

    @property
    def port(self):
        return self._server.bind_addr[1]

    def stop(self):
        self._server.stop()
