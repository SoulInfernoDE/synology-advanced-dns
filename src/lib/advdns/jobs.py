"""Background jobs for FRITZ!Box changes.

A change can wait up to two minutes for the confirmation on the box, longer
than a web request may take. api.cgi starts "advanced-dns fritz-job ID"; the
job writes its state to the RAM directory and the UI polls it:

  queued -> running -> (waiting_2fa) -> done | failed

The job file holds the action and its parameters, never the password (the
job reads it from the secrets folder itself).
"""

import json
import os
import re
import time

from . import log, paths, store

ACTIONS = ("upnp_status", "sharing_add", "sharing_enable", "sharing_remove", "rebind_add", "rebind_remove")
_ID = re.compile(r"^[0-9a-f]{12}$")


def _dir():
    d = os.path.join(paths.RUNTIME or paths.VAR, "jobs")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def _path(jid, suffix=".json"):
    if not _ID.match(jid or ""):
        raise ValueError("job id")
    return os.path.join(_dir(), jid + suffix)


def create(action, params):
    if action not in ACTIONS:
        raise ValueError("action")
    jid = store.new_id()
    # Keep the 20 newest jobs.
    files = sorted((os.path.join(_dir(), f) for f in os.listdir(_dir()) if f.endswith(".json")),
                   key=os.path.getmtime)
    for f in files[:-20]:
        for p in (f, f[:-5] + ".cancel", f[:-5] + ".code"):
            try:
                os.unlink(p)
            except OSError:
                pass
    store.write_json(_path(jid), {"id": jid, "action": action, "params": params, "state": "queued",
                                  "t": int(time.time())})
    return jid


def read(jid):
    j = store.read_json(_path(jid), None)
    if not isinstance(j, dict):
        return None
    # A job whose process is gone without finishing (NAS restart, killed).
    if j.get("state") in ("queued", "running", "waiting_2fa") and time.time() - j.get("t", 0) > 300:
        j.update(state="failed", error="fritz_job_lost")
    return j


def update(jid, **kw):
    j = store.read_json(_path(jid), {}) or {}
    j.update(kw)
    j["t"] = int(time.time())
    store.write_json(_path(jid), j)


def put_code(jid, code):
    """A code from the authenticator app for the waiting job (RAM, 0600)."""
    fd = os.open(_path(jid, ".code"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(code)


def take_code(jid):
    p = _path(jid, ".code")
    try:
        with open(p) as f:
            code = f.read().strip()
        os.unlink(p)
        return code if re.match(r"^[0-9]{6}$", code) else None
    except OSError:
        return None


def cancel(jid):
    with open(_path(jid, ".cancel"), "w"):
        pass


def cancelled(jid):
    return os.path.exists(_path(jid, ".cancel"))


def run(jid):
    """Executed in the detached process."""
    from . import fritzcfg
    from .fritz import FritzError
    j = read(jid)
    if not j:
        return 1
    update(jid, state="running")

    def second_factor(methods):
        update(jid, state="waiting_2fa", methods=methods)
        return lambda: cancelled(jid)

    box = None
    try:
        box = fritzcfg.open_box(second_factor)
        box.code_source = lambda: take_code(jid)
        box.code_result = lambda ok: update(jid, code_error=not ok, code_checked=int(time.time()))
        p = j.get("params") or {}
        a = j["action"]
        if a == "upnp_status":
            box.set_upnp_status(bool(p.get("enabled")))
            log.info("fritz_upnp_status", enabled=bool(p.get("enabled")))
            result = {}
        elif a == "sharing_add":
            added = box.add_sharing(p.get("device_id"), p.get("name"), p.get("protocol", "TCP"),
                                    p.get("external_port"), p.get("internal_port"), p.get("ip_versions"),
                                    bool(p.get("enabled", True)))
            for s in added:
                log.info("fritz_sharing_added", name=s["name"], device=s["device"], protocol=s["protocol"],
                         port=s["external_port"], versions=s["ip_versions"])
            result = {"added": [s["id"] for s in added]}
        elif a == "rebind_add":
            box.add_rebind_exception(p.get("name"))
            log.info("fritz_rebind_added", name=p.get("name"))
            result = {}
        elif a == "rebind_remove":
            box.remove_rebind_exception(p.get("id"))
            log.info("fritz_rebind_removed", id=p.get("id"))
            result = {}
        elif a == "sharing_enable":
            box.set_sharing_enabled(p.get("id"), bool(p.get("enabled")))
            log.info("fritz_sharing_switched", id=p.get("id"), enabled=bool(p.get("enabled")))
            result = {}
        else:
            box.remove_sharing(p.get("id"))
            log.info("fritz_sharing_removed", id=p.get("id"))
            result = {}
        update(jid, state="done", result=result)
        return 0
    except FritzError as e:
        log.error("fritz_change_failed", action=j.get("action"), error=e.code, detail=e.detail or None)
        update(jid, state="failed", error=e.code, detail=e.detail)
        return 1
    except Exception as e:  # report instead of leaving the UI waiting
        update(jid, state="failed", error="fritz_internal", detail=type(e).__name__)
        return 1
    finally:
        if box is not None:
            box.close()
