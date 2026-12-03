"""Desktop app: TLS server, certificate pinning and the loopback relay (no GUI needed)."""
import http.client
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

import pytest
from conftest import PASSWORDS

from nsmk import create_app
from nsmk.db import get_db
from nsmk.security import hash_password, new_session_token
from nsmk_desktop import tls
from nsmk_desktop.app import parse_address, server_info_html
from nsmk_desktop.proxy import LoopbackProxy, PinMismatch
from nsmk_desktop.server import LibraryServer, admin_exists, create_admin


def make_cert(tmp_path, name):
    cert, key = tmp_path / f"{name}.pem", tmp_path / f"{name}.key"
    tls.ensure_certificate(str(cert), str(key))
    return str(cert), str(key), cert.read_text()


@pytest.fixture
def host(tmp_path):
    """A real host: the Flask app behind cheroot TLS on a random port, with Secure cookies on."""
    app = create_app({"DATABASE": str(tmp_path / "host.db"), "SECRET_KEY": "s" * 64, "SESSION_COOKIE_SECURE": True})
    with app.app_context():
        get_db().execute(
            "INSERT INTO users (username, full_name, role, password_hash, must_change_password, session_token)"
            " VALUES ('student', 'Student', 'student', ?, 0, ?)",
            (hash_password(PASSWORDS["student"]), new_session_token()),
        )
    cert, key, pem = make_cert(tmp_path, "server")
    server = LibraryServer(app, "127.0.0.1", 0, cert, key)
    server.start()
    yield {"app": app, "port": server.port, "pem": pem}
    server.stop()


def test_certificate_is_reused_and_fingerprint_is_stable(tmp_path):
    cert, key, pem = make_cert(tmp_path, "a")
    tls.ensure_certificate(cert, key)  # second call must not regenerate
    assert open(cert).read() == pem
    code = tls.fingerprint_pem(pem)
    assert len(code.split()) == 16 and all(len(g) == 4 for g in code.split())


def test_pairing_reads_the_servers_real_certificate(host):
    pem = tls.fetch_server_certificate("127.0.0.1", host["port"])
    assert tls.fingerprint_pem(pem) == tls.fingerprint_pem(host["pem"])


def test_pinned_connection_succeeds(host):
    proxy = LoopbackProxy("127.0.0.1", host["port"], host["pem"])
    proxy.check_server()  # no exception


def test_impostor_server_is_rejected(host, tmp_path):
    """A client paired with a different certificate (i.e. a man-in-the-middle) must refuse to talk."""
    _, _, other_pem = make_cert(tmp_path, "impostor")
    proxy = LoopbackProxy("127.0.0.1", host["port"], other_pem)
    with pytest.raises(ssl.SSLError):
        proxy.check_server()
    proxy.start()
    try:
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(proxy.url + "login")
        assert err.value.code == 502
        assert "Do not log in" in err.value.read().decode()
    finally:
        proxy.stop()


def test_plain_http_to_host_is_refused(host):
    conn = http.client.HTTPConnection("127.0.0.1", host["port"], timeout=5)
    with pytest.raises((http.client.HTTPException, OSError)):
        conn.request("GET", "/login")
        resp = conn.getresponse()
        assert resp.status >= 400  # cheroot answers plain http on a TLS port with an error, never the app
        raise OSError("refused")


def test_full_login_through_the_relay(host):
    proxy = LoopbackProxy("127.0.0.1", host["port"], host["pem"])
    proxy.start()
    try:
        jar = urllib.request.HTTPCookieProcessor()
        opener = urllib.request.build_opener(jar)
        page = opener.open(proxy.url + "login")
        cookie_header = page.headers.get("Set-Cookie", "")
        assert "HttpOnly" in cookie_header and "Secure" not in cookie_header  # loopback leg only
        assert page.headers["X-Frame-Options"] == "DENY"  # app security headers pass through
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.read().decode()).group(1)
        data = urllib.parse.urlencode({"username": "student", "password": PASSWORDS["student"], "csrf_token": token})
        resp = opener.open(proxy.url + "login", data.encode())
        assert "Welcome, Student" in resp.read().decode()
        assert resp.url.startswith(proxy.url)  # redirects stay on the relay
        with host["app"].app_context():
            ip = get_db().execute("SELECT ip FROM audit_log WHERE action = 'login_success'").fetchone()[0]
        assert ip == "127.0.0.1"
    finally:
        proxy.stop()


def test_relay_rejects_foreign_host_header(host):
    """DNS-rebinding protection: only requests addressed to the loopback relay itself are forwarded."""
    proxy = LoopbackProxy("127.0.0.1", host["port"], host["pem"])
    proxy.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
        conn.request("GET", "/login", headers={"Host": "evil.example"})
        assert conn.getresponse().status == 421
    finally:
        proxy.stop()


def test_unreachable_server_shows_friendly_error(tmp_path):
    _, _, pem = make_cert(tmp_path, "x")
    proxy = LoopbackProxy("127.0.0.1", 1, pem)  # nothing listens on port 1
    proxy.start()
    try:
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(proxy.url)
        assert err.value.code == 502
        assert "Cannot reach the library server" in err.value.read().decode()
    finally:
        proxy.stop()


def test_first_admin_creation_enforces_policy(tmp_path):
    app = create_app({"DATABASE": str(tmp_path / "a.db"), "SECRET_KEY": "s" * 64})
    assert not admin_exists(app)
    assert create_admin(app, "x", "", "short", "short")  # several problems
    assert create_admin(app, "librarian", "Head Librarian", "GoodPass12345", "Different12345")
    assert create_admin(app, "librarian", "Head Librarian", "GoodPass12345", "GoodPass12345") == []
    assert admin_exists(app)


def test_address_parsing():
    assert parse_address("192.168.1.20:8443") == ("192.168.1.20", 8443)
    assert parse_address("https://library-pc:9000/") == ("library-pc", 9000)
    assert parse_address("library-pc") == ("library-pc", 8443)
    for bad in ("", "host:abc", "host:70000", "user@host:8443", "a/b:1"):
        assert parse_address(bad) is None, bad


def test_server_info_page_escapes_values():
    page = server_info_html(["<b>1.2.3.4</b>"], 8443, "ABCD " * 16)
    assert "<b>1.2.3.4</b>" not in page and "&lt;b&gt;" in page
