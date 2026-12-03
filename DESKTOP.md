# NSMK Library: shared desktop app (Windows)

`NSMK Library.exe` lets several computers share **one** library: the same books, loans, fines and accounts. You need nothing else installed. The app uses Microsoft Edge WebView2, which comes with Windows 10 and 11.

```
                 Library desk PC (HOST)                         Other PCs (CLIENTS)
        ┌──────────────────────────────────────┐        ┌───────────────────────────────┐
        │ NSMK Library.exe                     │  TLS   │ NSMK Library.exe              │
        │  • SQLite database  (only copy)      │◄──────►│  • no data stored             │
        │  • HTTPS server on port 8443         │ pinned │  • verifies the host's        │
        │  • its own library window            │  cert  │    certificate on every call  │
        └──────────────────────────────────────┘        └───────────────────────────────┘
```

The database lives on the host only. Placing a SQLite file on a shared network drive and opening it from several PCs can corrupt it, so the app never does that.

## Set up the host (once)

1. Copy `NSMK Library.exe` to the library desk computer and run it.
2. Choose **Host the library on this computer** and keep the default port, **8443**.
3. If Windows Firewall asks, allow access on **Private networks**.
4. Create the **administrator** account. There are no default passwords.
5. Two windows open: the **library**, and a **Server** window. The Server window shows:
   - the address other computers should enter, for example `192.168.1.20:8443`
   - a **security code**: 16 groups of 4 characters

Keep the app open on the host while others use it. Closing it stops sharing.

## Connect a client (once per computer)

1. Run `NSMK Library.exe` and choose **Connect to the library on another computer**.
2. Type the address from the host's Server window.
3. A security code appears. **Check it matches the host's code exactly**, then click **Yes**.
   - If it does not match, click **No**. Someone may be intercepting the connection.
4. The library window opens. Teachers and students log in with the accounts the admin created for them.

On later launches the app connects straight away.

## Command-line options

| Option | What it does |
| --- | --- |
| `--reset` | Run setup again, for example to switch between host and client, or re-pair after the host was reinstalled |
| `--server-only` | Host without any window, for a dedicated server PC (run it from Task Scheduler at startup) |

## Where data is kept

All data is in `%APPDATA%\NSMK Library\`:

- `nsmk_library.sqlite3`: the database (host only). **Back this file up regularly.**
- `secret_key`, `server-key.pem`, `server-cert.pem`: the host's keys. Keep them private and don't copy them to other PCs.
- `desktop.json`: the mode, plus the paired certificate on clients.
- `nsmk-desktop.log`: the app log.

## Security design

- **Encrypted traffic:** everything between computers uses TLS 1.2 or newer. The host generates its own key and certificate the first time it runs.
- **Certificate pinning:** a client trusts only the exact certificate it was paired with, after you compared the security code. A different or forged certificate is refused before any password or session cookie is sent. The window then shows "Server identity changed. Do not log in."
- **The window never talks to the network directly.** It talks to a relay that listens only on `127.0.0.1`. The relay does the pinned TLS, so the embedded browser never has to ignore certificate errors. It also rejects requests addressed to any other host name, which blocks DNS-rebinding attacks from other web pages.
- **The same server-side protections as the web version:** login lockout, CSRF tokens, role checks, audit log and the rest (see [SECURITY.md](SECURITY.md)). The app enforces them on the host, so a modified client cannot get around them.
- **Nothing kept between launches:** the window runs in private mode, so no cookies or cache are saved, and closing the app logs you out.

## Build the .exe yourself

```powershell
powershell -ExecutionPolicy Bypass -File build_desktop.ps1   # -> dist\NSMK Library.exe
```

To run from source without building, use `python run_desktop.py`.
