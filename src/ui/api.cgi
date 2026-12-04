#!/usr/bin/python3 -IB
# JSON API for the Advanced DNS web interface.
#
# Only POST requests from logged-in DSM administrators are accepted. Requests
# must carry the header "X-ADVDNS: 1": browsers cannot add custom headers to
# cross-site requests, which protects the API against CSRF.
#
# API keys are accepted here and stored, but never sent back to the browser.
import json
import os
import re
import subprocess
import sys

_here = os.path.dirname(os.path.realpath(__file__))
_target = os.path.dirname(_here)
if not os.path.isdir(os.path.join(_target, "lib", "advdns")):
    # Served as /webman/3rdparty/<package>/api.cgi without a resolvable link.
    _pkg = os.environ.get("SCRIPT_NAME", "").split("/3rdparty/", 1)[-1].split("/", 1)[0] or "AdvancedDNS"
    _target = "/var/packages/%s/target" % _pkg
sys.path.insert(0, os.path.join(_target, "lib"))
os.environ.setdefault("ADVDNS_TARGET", _target)

from advdns import cli, engine, log, netinfo, paths, store  # noqa: E402
from advdns.providers import ProviderError, get_provider  # noqa: E402

AUTH_CGI = os.environ.get("ADVDNS_AUTH_CGI", "/usr/syno/synoman/webman/modules/authenticate.cgi")
LOGIN_CGI = os.environ.get("ADVDNS_LOGIN_CGI", "/usr/syno/synoman/webman/login.cgi")
GROUP_FILE = os.environ.get("ADVDNS_GROUP_FILE", "/etc/group")
MAX_BODY = 256 * 1024


def respond(obj, status=None):
    out = sys.stdout
    if status:
        out.write("Status: %s\r\n" % status)
    out.write("Content-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\n"
              "X-Content-Type-Options: nosniff\r\n\r\n")
    out.write(json.dumps(obj))
    out.flush()
    sys.exit(0)


def fail(code, **extra):
    d = {"ok": False, "error": code}
    d.update(extra)
    respond(d)


def deny(code):
    respond({"ok": False, "error": code}, "403 Forbidden")


# --- Authentication ------------------------------------------------------------

def _run_cgi(path, env_extra):
    env = {k: v for k, v in os.environ.items() if k.startswith("HTTP_") or k in (
        "REMOTE_ADDR", "SERVER_NAME", "SERVER_PORT", "HTTPS", "PATH")}
    env.update(env_extra)
    try:
        r = subprocess.run([path], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=20)
        return r.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return ""


def auth_user():
    token = os.environ.get("HTTP_X_SYNO_TOKEN", "")
    if not token:
        # CSRF protection may be off: ask DSM for the token of this session.
        out = _run_cgi(LOGIN_CGI, {"REQUEST_METHOD": "GET", "QUERY_STRING": ""})
        m = re.search(r'"SynoToken"\s*:\s*"([^"]*)"', out)
        token = m.group(1) if m else ""
    out = _run_cgi(AUTH_CGI, {"REQUEST_METHOD": "GET", "QUERY_STRING": "SynoToken=" + token,
                              "HTTP_X_SYNO_TOKEN": token})
    return out.strip()


def is_admin(user):
    if not user or not re.match(r"^[^:\s,]{1,64}$", user):
        return False
    try:
        with open(GROUP_FILE, encoding="utf-8") as f:
            for line in f:
                p = line.rstrip("\n").split(":")
                if len(p) >= 4 and p[0] == "administrators" and user in p[3].split(","):
                    return True
    except OSError:
        pass
    try:
        import grp
        import pwd
        pw = pwd.getpwnam(user)
        return pw.pw_gid == grp.getgrnam("administrators").gr_gid
    except (KeyError, ImportError):
        return False


# --- Helpers -------------------------------------------------------------------

def spawn_run(only=None):
    """Start an update run in the background (the CGI returns at once)."""
    if os.environ.get("ADVDNS_NO_SPAWN"):  # tests
        return True
    args = [os.path.join(_target, "bin", "advanced-dns"), "run", "--force"]
    if only:
        args += ["--only", only]
    try:
        subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
        return True
    except OSError as e:
        # The service still picks the change up at its next check.
        log.error("run_start_failed", detail=str(e)[:200])
        return False


def check_key(provider, api_key):
    """Try a key and return the zones it can see, or fail with a code."""
    try:
        return get_provider({"provider": provider}, {"api_key": api_key}, store.dev_overrides()).check()
    except ProviderError as e:
        fail(e.code, detail=e.detail)


def _single_line(v, maxlen):
    return isinstance(v, str) and len(v) <= maxlen and "\n" not in v and "\r" not in v


# --- Actions -------------------------------------------------------------------

def act_status(p):
    respond(cli.status())


def act_settings_save(p):
    cfg = store.load_config()
    try:
        cfg["settings"] = store.validate_settings(p.get("settings") or {})
    except store.ConfigError as e:
        fail(e.args[0])
    with engine.RunLock(30):
        store.save_config(cfg)
    log.info("settings_saved")
    respond({"ok": True, "settings": cfg["settings"]})


def act_account_save(p):
    cfg = store.load_config()
    aid = p.get("id") or ""
    provider = p.get("provider") or "ionos"
    name = (p.get("name") or "").strip() or provider.upper()
    key = (p.get("api_key") or "").strip()
    if provider not in store.PROVIDERS:
        fail("invalid_provider")
    if not _single_line(name, 60):
        fail("invalid_account_name")
    if key and (not _single_line(key, 512) or not re.match(r"^[\x21-\x7e]+$", key)):
        fail("invalid_api_key")
    acc = next((a for a in cfg["accounts"] if a["id"] == aid), None) if aid else None
    if aid and acc is None:
        fail("invalid_account")
    if acc is None and not key:
        fail("api_key_required")
    zones = check_key(provider, key) if key else None
    if acc is None:
        acc = {"id": store.new_id(), "provider": provider}
        cfg["accounts"].append(acc)
    acc["name"] = name
    with engine.RunLock(30):
        if key:
            store.save_secret(acc["id"], {"api_key": key})
        store.save_config(cfg)
    if key:
        engine.reset_account(acc["id"])
    log.info("account_saved", account=name, key_changed=bool(key))
    respond({"ok": True, "account": dict(acc, has_key=store.has_secret(acc["id"])), "zones": zones})


def act_account_test(p):
    cfg = store.load_config()
    acc = next((a for a in cfg["accounts"] if a["id"] == p.get("id")), None)
    if acc is None:
        fail("invalid_account")
    sec = store.load_secret(acc["id"])
    if not sec.get("api_key"):
        fail("no_api_key")
    respond({"ok": True, "zones": check_key(acc["provider"], sec["api_key"])})


def act_account_hosts(p):
    """Names with A/AAAA records in the account's zones, for the add form."""
    cfg = store.load_config()
    acc = next((a for a in cfg["accounts"] if a["id"] == p.get("id")), None)
    if acc is None:
        fail("invalid_account")
    sec = store.load_secret(acc["id"])
    if not sec.get("api_key"):
        fail("no_api_key")
    try:
        prov = get_provider(acc, sec, store.dev_overrides())
        hosts = prov.hosts()
        zones = prov.check()
    except ProviderError as e:
        fail(e.code, detail=e.detail)
    managed = sorted(r["name"] for r in cfg["records"])
    respond({"ok": True, "hosts": hosts[:500], "zones": zones, "managed": managed})


def act_account_delete(p):
    cfg = store.load_config()
    aid = p.get("id")
    if any(r.get("account") == aid for r in cfg["records"]):
        fail("account_in_use")
    acc = next((a for a in cfg["accounts"] if a["id"] == aid), None)
    if acc is None:
        fail("invalid_account")
    cfg["accounts"] = [a for a in cfg["accounts"] if a["id"] != aid]
    with engine.RunLock(30):
        store.save_config(cfg)
        store.delete_secret(aid)
    log.info("account_deleted", account=acc.get("name"))
    respond({"ok": True})


def act_record_save(p):
    cfg = store.load_config()
    data = p.get("record") or {}
    rid = data.get("id") or ""
    try:
        rec = store.validate_record(data, cfg)
    except store.ConfigError as e:
        fail(e.args[0])
    if any(r["name"] == rec["name"] and r["id"] != rid for r in cfg["records"]):
        fail("duplicate_name")
    if rid:
        if not any(r["id"] == rid for r in cfg["records"]):
            fail("invalid_record")
        rec["id"] = rid
        cfg["records"] = [rec if r["id"] == rid else r for r in cfg["records"]]
    else:
        if len(cfg["records"]) >= 100:
            fail("too_many_records")
        rec["id"] = store.new_id()
        cfg["records"].append(rec)
    with engine.RunLock(30):
        store.save_config(cfg)
    engine.reset_record(rec["id"])
    log.info("record_saved", name=rec["name"])
    if rec["enabled"]:
        spawn_run(rec["id"])
    respond({"ok": True, "record": rec})


def act_records_add(p):
    """Add several names at once with the same settings. All names are
    checked first; nothing is saved when one of them is invalid."""
    cfg = store.load_config()
    data = p.get("record") or {}
    names = p.get("names") or []
    if not isinstance(names, list) or not names or len(names) > 100:
        fail("invalid_name")
    existing = {r["name"] for r in cfg["records"]}
    new, seen = [], set()
    for n in names:
        try:
            rec = store.validate_record(dict(data, name=n), cfg)
        except store.ConfigError as e:
            fail(e.args[0], name=str(n)[:253])
        if rec["name"] in existing or rec["name"] in seen:
            fail("duplicate_name", name=rec["name"])
        seen.add(rec["name"])
        rec["id"] = store.new_id()
        new.append(rec)
    if len(cfg["records"]) + len(new) > 100:
        fail("too_many_records")
    cfg["records"].extend(new)
    with engine.RunLock(30):
        store.save_config(cfg)
    for rec in new:
        log.info("record_saved", name=rec["name"])
    if any(r["enabled"] for r in new):
        spawn_run(",".join(r["id"] for r in new if r["enabled"]))
    respond({"ok": True, "records": new})


def act_record_delete(p):
    cfg = store.load_config()
    rec = next((r for r in cfg["records"] if r["id"] == p.get("id")), None)
    if rec is None:
        fail("invalid_record")
    cfg["records"] = [r for r in cfg["records"] if r["id"] != rec["id"]]
    with engine.RunLock(30):
        store.save_config(cfg)
    engine.reset_record(rec["id"])
    log.info("record_removed", name=rec["name"])
    respond({"ok": True})


def act_run_now(p):
    if not spawn_run():
        # Fall back to the service: it checks for this file every few seconds.
        try:
            open(paths.TRIGGER, "w").close()
        except OSError:
            fail("run_start_failed")
    respond({"ok": True})


def act_log(p):
    respond({"ok": True, "events": log.tail(400)})


def act_ipv6_choices(p):
    dev = store.dev_overrides()
    addrs, _ = engine.local_ipv6(dev)
    respond({"ok": True, "addresses": netinfo.list_ipv6_choices(addrs)})


ACTIONS = {
    "status": act_status,
    "settings_save": act_settings_save,
    "account_save": act_account_save,
    "account_test": act_account_test,
    "account_hosts": act_account_hosts,
    "account_delete": act_account_delete,
    "record_save": act_record_save,
    "records_add": act_records_add,
    "record_delete": act_record_delete,
    "run_now": act_run_now,
    "log": act_log,
    "ipv6_choices": act_ipv6_choices,
}


def main():
    if os.environ.get("REQUEST_METHOD") != "POST":
        deny("method_not_allowed")
    if os.environ.get("HTTP_X_ADVDNS") != "1":
        deny("csrf")
    user = auth_user()
    if not user:
        deny("not_logged_in")
    if not is_admin(user):
        deny("not_admin")
    try:
        n = int(os.environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        n = 0
    if n > MAX_BODY:
        deny("too_large")
    try:
        p = json.loads(sys.stdin.buffer.read(n).decode("utf-8") or "{}") if n > 0 else {}
    except ValueError:
        fail("bad_request")
    if not isinstance(p, dict):
        fail("bad_request")
    paths.init_dirs()
    fn = ACTIONS.get(p.get("action"))
    if fn is None:
        fail("unknown_action")
    try:
        fn(p)
    except engine.Busy:
        fail("busy")


main()
