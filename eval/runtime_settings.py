"""Django settings used only to run the AuthProbe baseline.

Imports the testbed settings unchanged, then points the sqlite file and the
request log at eval/.runtime. RequestLogMiddleware writes to
``settings.BASE_DIR / "request_log.jsonl"``, so overriding BASE_DIR is what
keeps that log (and the database) out of testbed/. API behaviour is otherwise
the testbed's own code.
"""
from pathlib import Path

from config.settings import *  # noqa: F403

_RUNTIME = Path(__file__).resolve().parent / ".runtime"
_RUNTIME.mkdir(parents=True, exist_ok=True)

BASE_DIR = _RUNTIME
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": _RUNTIME / "db.sqlite3",
    }
}
