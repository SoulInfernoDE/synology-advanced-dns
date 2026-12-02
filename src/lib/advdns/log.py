"""Event log: one JSON object per line in logs/advanced-dns.log.

Every line has a time, a level, an event code the UI translates and the
event's arguments. Secrets are never passed to this module.
"""

import json
import os
import subprocess
import time

from . import paths

MAX_BYTES = 512 * 1024


def _rotate():
    try:
        if os.path.getsize(paths.LOG) > MAX_BYTES:
            os.replace(paths.LOG, paths.LOG + ".1")
    except OSError:
        pass


def event(level, ev, **args):
    paths.init_dirs()
    _rotate()
    line = {"t": int(time.time()), "lvl": level, "ev": ev}
    if args:
        line["a"] = {k: v for k, v in args.items() if v is not None}
    fd = os.open(paths.LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(line, sort_keys=True) + "\n")


def info(ev, **a):
    event("info", ev, **a)


def warn(ev, **a):
    event("warn", ev, **a)


def error(ev, **a):
    event("error", ev, **a)


def tail(n=300):
    """Last n log events (newest last)."""
    lines = []
    for p in (paths.LOG + ".1", paths.LOG):
        try:
            with open(p, encoding="utf-8") as f:
                lines.extend(f.readlines())
        except OSError:
            pass
    out = []
    for ln in lines[-n:]:
        try:
            out.append(json.loads(ln))
        except ValueError:
            continue
    return out


def notify(key, enabled=True):
    """DSM notification to the administrators (best effort). The texts are
    ui/texts/<language>/strings, section [notify]."""
    if not enabled:
        return
    tool = "/usr/syno/bin/synodsmnotify"
    if not os.path.exists(tool):
        return
    try:
        subprocess.run([tool, "-c", paths.APP_ID, "@administrators",
                        "%s:app:title" % paths.PKG, "%s:notify:%s" % (paths.PKG, key)],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=30)
    except (OSError, subprocess.SubprocessError):
        pass
