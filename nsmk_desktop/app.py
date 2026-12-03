"""Desktop entry point: first-run setup (tkinter), then the library window (pywebview / Edge WebView2)."""
import argparse
import html
import logging
import os
import ssl
import sys
import threading
import tkinter as tk
from tkinter import messagebox, ttk

from . import config, tls
from .proxy import LoopbackProxy, PinMismatch

log = logging.getLogger("nsmk.desktop")
TITLE = config.APP_NAME


# ----------------------------------------------------------------- setup wizard
class Wizard:
    """Asks once whether this computer hosts the library or connects to one, and pairs clients."""

    def __init__(self, cfg):
        self.cfg = dict(cfg)
        self.result = None
        self.root = tk.Tk()
        self.root.title(f"{TITLE} - Setup")
        self.root.resizable(False, False)
        self.frame = None
        self.show_choice()

    def _new_frame(self):
        if self.frame:
            self.frame.destroy()
        self.frame = ttk.Frame(self.root, padding=24)
        self.frame.grid()
        return self.frame

    def show_choice(self):
        f = self._new_frame()
        ttk.Label(f, text="Welcome to NSMK Library", font=("Segoe UI", 16, "bold")).grid(sticky="w")
        ttk.Label(f, text="How will this computer be used?", padding=(0, 6, 0, 14)).grid(sticky="w")
        ttk.Button(f, text="Host the library on this computer\n(keeps the shared database; others connect here)",
                   command=self.show_host, width=52).grid(pady=4, ipady=6)
        ttk.Button(f, text="Connect to the library on another computer\n(for staff, teachers and student terminals)",
                   command=self.show_client, width=52).grid(pady=4, ipady=6)

    def show_host(self):
        f = self._new_frame()
        ttk.Label(f, text="Host the library", font=("Segoe UI", 14, "bold")).grid(columnspan=2, sticky="w")
        ttk.Label(f, wraplength=420, padding=(0, 6, 0, 10), text=(
            "This computer will store the library database and share it securely on the local network. "
            "Windows may ask to allow network access; choose Private networks.")).grid(columnspan=2, sticky="w")
        ttk.Label(f, text="Port").grid(row=2, column=0, sticky="w")
        port = tk.StringVar(value=str(self.cfg.get("port", config.DEFAULT_PORT)))
        ttk.Entry(f, textvariable=port, width=10).grid(row=2, column=1, sticky="w")

        def done():
            if not port.get().isdigit() or not 1024 <= int(port.get()) <= 65535:
                messagebox.showerror(TITLE, "Port must be a number from 1024 to 65535.", parent=self.root)
                return
            self.result = {"mode": "host", "port": int(port.get())}
            self.root.destroy()

        self._nav(f, 3, done, "Start hosting")

    def show_client(self):
        f = self._new_frame()
        ttk.Label(f, text="Connect to the library", font=("Segoe UI", 14, "bold")).grid(columnspan=2, sticky="w")
        ttk.Label(f, wraplength=420, padding=(0, 6, 0, 10), text=(
            "Enter the address shown in the 'Server' window on the host computer, for example 192.168.1.20:8443."
        )).grid(columnspan=2, sticky="w")
        addr = tk.StringVar(value=self.cfg.get("address", ""))
        ttk.Label(f, text="Server address").grid(row=2, column=0, sticky="w")
        entry = ttk.Entry(f, textvariable=addr, width=32)
        entry.grid(row=2, column=1, sticky="w")
        entry.focus_set()

        def done():
            parsed = parse_address(addr.get())
            if not parsed:
                messagebox.showerror(TITLE, "Enter the address as host:port, e.g. 192.168.1.20:8443.", parent=self.root)
                return
            host, port = parsed
            try:
                pem = tls.fetch_server_certificate(host, port)
            except (OSError, ssl.SSLError) as exc:
                messagebox.showerror(TITLE, f"Could not reach {host}:{port}.\n\n{exc}\n\nCheck the address and that "
                                     "NSMK Library is running on the host computer.", parent=self.root)
                return
            code = tls.fingerprint_pem(pem)
            ok = messagebox.askyesno(
                f"{TITLE} - Confirm server", "Compare this security code with the one shown in the 'Server' window on "
                f"the host computer:\n\n{wrap_code(code)}\n\nDo they match exactly?\n\nIf they do not match, choose No: "
                "someone may be intercepting the connection.", parent=self.root, icon="warning")
            if not ok:
                return
            self.result = {"mode": "client", "address": f"{host}:{port}", "host": host, "port": port, "cert_pem": pem}
            self.root.destroy()

        self._nav(f, 3, done, "Connect")

    def _nav(self, f, row, done, label):
        bar = ttk.Frame(f, padding=(0, 16, 0, 0))
        bar.grid(row=row, columnspan=2, sticky="e")
        ttk.Button(bar, text="Back", command=self.show_choice).grid(row=0, column=0, padx=4)
        ttk.Button(bar, text=label, command=done).grid(row=0, column=1)
        self.root.bind("<Return>", lambda _e: done())

    def run(self):
        self.root.mainloop()
        return self.result


def admin_dialog(app):
    """Ask for the first admin account on a new host. Returns True when one was created."""
    from .server import create_admin

    root = tk.Tk()
    root.title(f"{TITLE} - Create the administrator")
    root.resizable(False, False)
    f = ttk.Frame(root, padding=24)
    f.grid()
    ttk.Label(f, text="Create the library administrator", font=("Segoe UI", 14, "bold")).grid(columnspan=2, sticky="w")
    ttk.Label(f, wraplength=420, padding=(0, 6, 0, 10), text=(
        "There are no default accounts. Choose a strong password: at least 10 characters with upper- and "
        "lowercase letters and a digit.")).grid(columnspan=2, sticky="w")
    fields = {}
    for i, (key, label, secret) in enumerate([("full_name", "Full name", False), ("username", "Username", False),
                                              ("password", "Password", True), ("confirm", "Confirm password", True)]):
        ttk.Label(f, text=label).grid(row=i + 2, column=0, sticky="w", pady=3)
        var = tk.StringVar()
        ttk.Entry(f, textvariable=var, width=30, show="•" if secret else "").grid(row=i + 2, column=1, pady=3)
        fields[key] = var
    created = {"ok": False}

    def submit():
        problems = create_admin(app, fields["username"].get(), fields["full_name"].get(),
                                fields["password"].get(), fields["confirm"].get())
        if problems:
            messagebox.showerror(TITLE, "\n".join(problems), parent=root)
            return
        created["ok"] = True
        root.destroy()

    ttk.Button(f, text="Create administrator", command=submit).grid(row=7, columnspan=2, pady=(14, 0), sticky="e")
    root.bind("<Return>", lambda _e: submit())
    root.mainloop()
    return created["ok"]


# ----------------------------------------------------------------- helpers
def parse_address(text):
    text = (text or "").strip().removeprefix("https://").removeprefix("http://").rstrip("/")
    host, _, port = text.rpartition(":")
    if not host:
        host, port = text, str(config.DEFAULT_PORT)
    if not host or not port.isdigit() or not 1 <= int(port) <= 65535 or any(c in host for c in "/@ \\"):
        return None
    return host, int(port)


def wrap_code(code):
    groups = code.split()
    return "\n".join(" ".join(groups[i:i + 8]) for i in range(0, len(groups), 8))


def server_info_html(addresses, port, code):
    rows = "".join(f"<li><code>{html.escape(ip)}:{port}</code></li>" for ip in addresses if not ip.startswith("127."))
    rows = rows or f"<li><code>127.0.0.1:{port}</code> (no network address found)</li>"
    return f"""<!doctype html><html><head><meta charset="utf-8"><style>
    body{{font-family:Segoe UI,sans-serif;margin:22px;color:#1d2433;background:#f4f6fb}}
    h1{{font-size:18px;margin:0 0 6px}} code{{font-size:15px}} .code{{font-family:Consolas,monospace;font-size:14px;
    background:#fff;border:1px solid #dde3ee;border-radius:8px;padding:10px;line-height:1.6}}
    .ok{{color:#067647;font-weight:600}} p{{margin:8px 0}} li{{margin:3px 0}}</style></head><body>
    <h1>Library server</h1><p class="ok">&#9679; Sharing the library on this network</p>
    <p>On other computers, open NSMK Library, choose <b>Connect</b> and enter one of these addresses:</p>
    <ul>{rows}</ul>
    <p>Then check that they see this <b>security code</b>:</p>
    <div class="code">{html.escape(wrap_code(code)).replace(chr(10), "<br>")}</div>
    <p>Keep NSMK Library open on this computer while others are using it. Closing it stops sharing.</p>
    </body></html>"""


def fatal(message):
    log.error(message)
    try:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror(TITLE, message)
        root.destroy()
    except tk.TclError:
        pass
    sys.exit(1)


def open_windows(windows, on_closed):
    import webview

    created = [webview.create_window(**w) for w in windows]
    created[0].events.closed += on_closed  # closing the main window quits the app
    webview.start()  # private mode by default: no cookies or cache are kept on disk


# ----------------------------------------------------------------- modes
def run_host(cfg, server_only=False):
    from .server import LibraryServer, admin_exists, create_host_app

    cert_path, key_path = config.path("server-cert.pem"), config.path("server-key.pem")
    tls.ensure_certificate(cert_path, key_path)
    with open(cert_path, encoding="ascii") as fh:
        cert_pem = fh.read()
    app = create_host_app()
    if not admin_exists(app):
        if server_only:
            log.warning("No administrator exists yet. Open the app with its window once to create one.")
        elif not admin_dialog(app):
            return
    port = int(cfg.get("port", config.DEFAULT_PORT))
    server = LibraryServer(app, "0.0.0.0", port, cert_path, key_path)  # nosec B104 - LAN sharing is the purpose of host mode
    try:
        server.start()
    except OSError as exc:
        fatal(f"Could not start the library server on port {port}: {exc}\n\nIs NSMK Library already running, "
              "or is another program using that port? Run 'NSMK Library --reset' to choose another port.")
    _, addresses = tls.local_addresses()
    code = tls.fingerprint_pem(cert_pem)
    log.info("Hosting on port %s; addresses %s; security code %s", port, addresses, code)
    if server_only:
        stop = threading.Event()
        try:
            stop.wait()
        except KeyboardInterrupt:
            pass
        server.stop()
        return

    proxy = LoopbackProxy("127.0.0.1", port, cert_pem)
    proxy.start()
    open_windows(
        [
            {"title": TITLE, "url": proxy.url, "width": 1200, "height": 820, "min_size": (800, 560)},
            {"title": f"{TITLE} - Server", "html": server_info_html(addresses, port, code), "width": 460, "height": 470},
        ],
        on_closed=lambda: None,
    )
    proxy.stop()
    server.stop()


def run_client(cfg):
    try:
        proxy = LoopbackProxy(cfg["host"], int(cfg["port"]), cfg["cert_pem"])
    except (KeyError, ValueError, ssl.SSLError):
        fatal("The saved connection settings are damaged. Run 'NSMK Library --reset' to connect again.")
    try:
        proxy.check_server()
    except PinMismatch:
        fatal("The library server's security certificate has changed since this computer was paired.\n\n"
              "This can mean someone is intercepting the connection. Do not continue unless your administrator "
              "confirms the server was reinstalled; then run 'NSMK Library --reset' and pair again.")
    except ssl.SSLError as exc:
        fatal(f"The secure connection to the library server failed: {exc}")
    except OSError:
        pass  # server may be starting; the window shows a "cannot reach" page with a retry link
    proxy.start()
    open_windows(
        [{"title": f"{TITLE} - {cfg.get('address', '')}", "url": proxy.url, "width": 1200, "height": 820,
          "min_size": (800, 560)}],
        on_closed=lambda: None,
    )
    proxy.stop()


def _setup_logging():
    if sys.stdout is None:  # windowed build has no console
        sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=[logging.FileHandler(config.path("nsmk-desktop.log"), encoding="utf-8"), logging.StreamHandler()],
    )


def main(argv=None):
    parser = argparse.ArgumentParser(prog="NSMK Library", description="NSMK Library desktop app")
    parser.add_argument("--reset", action="store_true", help="run first-time setup again (choose host/client, re-pair)")
    parser.add_argument("--server-only", action="store_true", help="host mode without a window (dedicated server PC)")
    args = parser.parse_args(argv)
    _setup_logging()

    cfg = config.load()
    if args.reset or cfg.get("mode") not in ("host", "client"):
        result = Wizard(cfg).run()
        if not result:
            return 0
        cfg = result
        config.save(cfg)
    if cfg["mode"] == "host":
        run_host(cfg, server_only=args.server_only)
    else:
        run_client(cfg)
    return 0
