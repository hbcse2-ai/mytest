"""Loopback relay used by the desktop window.

The app window talks plain HTTP to 127.0.0.1 only; the relay forwards each request to the library
server over TLS that trusts only the pinned certificate. This gives real certificate pinning without
asking the embedded browser to ignore certificate errors.
"""
import html
import http.client
import http.server
import logging
import re
import ssl
import sys
import threading

from . import tls

log = logging.getLogger("nsmk.desktop.proxy")

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "trailers",
    "transfer-encoding", "upgrade", "host", "content-length",
}
MAX_BODY = 1_000_000


class PinMismatch(ssl.SSLError):
    pass


def _error_page(title, message):
    body = (
        "<!doctype html><meta charset='utf-8'><title>NSMK Library</title>"
        "<body style='font-family:Segoe UI,sans-serif;max-width:560px;margin:60px auto;color:#1d2433'>"
        f"<h1>{html.escape(title)}</h1><p>{html.escape(message)}</p>"
        "<p><a href='/'>Try again</a></p></body>"
    )
    return body.encode("utf-8")


class _QuietServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # The window closing a kept-alive connection is normal; only log real errors.
        if isinstance(sys.exc_info()[1], (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        log.exception("Relay error for %s", client_address)


class LoopbackProxy:
    def __init__(self, target_host, target_port, cert_pem):
        self.target_host = target_host
        self.target_port = target_port
        self.ctx = tls.pinned_context(cert_pem)
        self.fingerprint = tls.fingerprint_pem(cert_pem)
        self._httpd = _QuietServer(("127.0.0.1", 0), self._handler_class())
        self._httpd.daemon_threads = True
        self.port = self._httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/"
        self._thread = None

    def check_server(self):
        """Raise OSError / ssl.SSLError (PinMismatch) if the server cannot be reached or is not the paired one."""
        conn = self._connect()
        conn.close()

    def _connect(self):
        conn = http.client.HTTPSConnection(self.target_host, self.target_port, context=self.ctx, timeout=30)
        conn.connect()  # TLS handshake: fails here unless the server presents the pinned certificate
        if tls.fingerprint_der(conn.sock.getpeercert(binary_form=True)) != self.fingerprint:
            conn.close()
            raise PinMismatch("server certificate does not match the paired certificate")
        return conn

    def start(self):
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="nsmk-proxy", daemon=True)
        self._thread.start()

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()

    def _handler_class(self):
        proxy = self
        allowed_hosts = None  # filled in lazily once the port is known

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "NSMK-Desktop"
            sys_version = ""

            def log_message(self, *args):  # requests are already audited by the server
                pass

            def _reply(self, status, body, content_type="text/html; charset=utf-8", headers=()):
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _forward(self):
                nonlocal allowed_hosts
                if allowed_hosts is None:
                    allowed_hosts = {f"127.0.0.1:{proxy.port}", f"localhost:{proxy.port}"}
                # Blocks DNS-rebinding: a web page in another browser cannot drive this relay.
                if self.headers.get("Host", "") not in allowed_hosts:
                    self._reply(421, b"Misdirected request", "text/plain")
                    return
                length = self.headers.get("Content-Length", "0")
                if not length.isdigit() or int(length) > MAX_BODY:
                    self._reply(413, b"Request too large", "text/plain")
                    return
                body = self.rfile.read(int(length)) if int(length) else None
                headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP}
                headers["Host"] = f"{proxy.target_host}:{proxy.target_port}"
                try:
                    conn = proxy._connect()
                    try:
                        conn.request(self.command, self.path, body=body, headers=headers)
                        resp = conn.getresponse()
                        data = resp.read()
                    finally:
                        conn.close()
                except PinMismatch:
                    self._reply(502, _error_page(
                        "Server identity changed",
                        "The library server presented a different security certificate from the one this computer "
                        "was paired with. This can mean someone is intercepting the connection. Do not log in. "
                        "Ask your administrator, then re-pair with 'NSMK Library --reset' if the server was reinstalled."))
                    return
                except ssl.SSLError:
                    self._reply(502, _error_page(
                        "Secure connection failed",
                        "The library server's certificate could not be verified, so the connection was stopped. "
                        "Do not log in. Ask your administrator to check the server."))
                    return
                except (OSError, http.client.HTTPException):
                    self._reply(502, _error_page(
                        "Cannot reach the library server",
                        f"Could not connect to {proxy.target_host}:{proxy.target_port}. Check that the host computer "
                        "is switched on, NSMK Library is open there, and both computers are on the same network."))
                    return

                self.send_response(resp.status, resp.reason)
                for name, value in resp.getheaders():
                    lname = name.lower()
                    if lname in HOP_BY_HOP or lname == "strict-transport-security":
                        continue
                    if lname == "set-cookie":
                        # The loopback leg never leaves this computer; the network leg is TLS.
                        value = re.sub(r";\s*Secure", "", value, flags=re.IGNORECASE)
                    if lname == "location":
                        prefix = f"https://{proxy.target_host}:{proxy.target_port}"
                        if value.startswith(prefix):
                            value = value[len(prefix):] or "/"
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            do_GET = do_POST = do_HEAD = do_PUT = do_PATCH = do_DELETE = _forward

        return Handler
