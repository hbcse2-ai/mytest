"""Per-user settings and data folder (%APPDATA%\\NSMK Library on Windows)."""
import json
import os

APP_NAME = "NSMK Library"
DEFAULT_PORT = 8443


def data_dir():
    base = os.environ.get("NSMK_DESKTOP_HOME") or os.path.join(
        os.environ.get("APPDATA") or os.path.expanduser("~"), APP_NAME
    )
    os.makedirs(base, exist_ok=True)
    return base


def path(name):
    return os.path.join(data_dir(), name)


def load():
    try:
        with open(path("desktop.json"), encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, ValueError):
        return {}


def save(cfg):
    target = path("desktop.json")
    tmp = target + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
    os.replace(tmp, target)
