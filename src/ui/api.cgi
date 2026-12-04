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

from advdns import cli, dnsq, engine, fritz, fritzcfg, jobs, log, netinfo, paths, store  # noqa: E402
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


def check_account(account, secret):
    """Try the credentials and return the zones they can see (providers that
    can list zones), or None when the provider cannot test without updating."""
    try:
        prov = get_provider(account, secret, store.dev_overrides())
        if not prov.LISTS_ZONES:
            return None
        return prov.check()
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
    """Create or change a DNS account. The provider's form fields come from
    its registry entry; secret fields go to secrets/, the rest to the
    account. On a change, empty secret fields keep the stored values."""
    from advdns.providers import REGISTRY
    cfg = store.load_config()
    aid = p.get("id") or ""
    acc = next((a for a in cfg["accounts"] if a["id"] == aid), None) if aid else None
    if aid and acc is None:
        fail("invalid_account")
    provider = acc["provider"] if acc else (p.get("provider") or "ionos")
    if provider not in REGISTRY:
        fail("invalid_provider")
    name = (p.get("name") or "").strip() or provider.upper()
    if not _single_line(name, 60):
        fail("invalid_account_name")
    values = p.get("fields") or {}
    if not isinstance(values, dict):
        fail("bad_request")
    if "api_key" in p and "api_key" not in values:  # older clients
        values["api_key"] = p.get("api_key")
    secret = dict(store.load_secret(acc["id"])) if acc else {}
    plain = {}
    for f in REGISTRY[provider]["fields"]:
        key, kind = f["key"], f["kind"]
        v = str(values.get(key) or "").strip()
        if v and (not _single_line(v, 1024) or not re.match(r"^[\x20-\x7e]+$", v)):
            fail("invalid_field", field=key)
        if kind == "choice" and v and v not in f.get("choices", []):
            fail("invalid_field", field=key)
        if kind == "secret":
            if v:
                secret[key] = v
            elif not secret.get(key) and not f.get("optional"):
                fail("field_required", field=key)
        else:
            cond = f.get("show_if") or {}
            shown = all(str(values.get(k) or "") == w for k, w in cond.items())
            if not shown:
                v = ""
            elif not v and (not f.get("optional") or cond):
                fail("field_required", field=key)
            plain[key] = v
    new = acc is None
    account = dict(acc or {"id": store.new_id(), "provider": provider})
    account.update(plain, name=name)
    changed_secret = any(str(values.get(f["key"]) or "") for f in REGISTRY[provider]["fields"] if f["kind"] == "secret")
    zones = check_account(account, secret) if (new or changed_secret or plain) else None
    if new:
        cfg["accounts"].append(account)
    else:
        cfg["accounts"] = [account if a["id"] == account["id"] else a for a in cfg["accounts"]]
    with engine.RunLock(30):
        store.save_secret(account["id"], secret)
        store.save_config(cfg)
    engine.reset_account(account["id"])
    log.info("account_saved", account=name, key_changed=changed_secret)
    respond({"ok": True, "account": dict(account, has_key=store.has_secret(account["id"])), "zones": zones})


def act_account_test(p):
    cfg = store.load_config()
    acc = next((a for a in cfg["accounts"] if a["id"] == p.get("id")), None)
    if acc is None:
        fail("invalid_account")
    respond({"ok": True, "zones": check_account(acc, store.load_secret(acc["id"]))})


def act_account_hosts(p):
    """Names with A/AAAA records in the account's zones, for the add form."""
    cfg = store.load_config()
    acc = next((a for a in cfg["accounts"] if a["id"] == p.get("id")), None)
    if acc is None:
        fail("invalid_account")
    sec = store.load_secret(acc["id"])
    try:
        prov = get_provider(acc, sec, store.dev_overrides())
        if not prov.LISTS_ZONES:
            respond({"ok": True, "hosts": [], "zones": [], "managed": sorted(r["name"] for r in cfg["records"]),
                     "unsupported": True})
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


# --- FRITZ!Box ------------------------------------------------------------------

def _fritz_fail(e):
    fail(e.code, detail=e.detail)


def _nas_ipv4():
    """The NAS's IPv4 in the home network (source address towards the router)."""
    if store.dev_overrides().get("nas_ipv4"):
        return store.dev_overrides()["nas_ipv4"]
    gw = dnsq.default_gateway_v4()
    if not gw:
        return ""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((gw, 9))
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def act_fritz_get(p):
    s = fritzcfg.settings()
    respond({"ok": True, "configured": fritzcfg.configured(), "host": s["host"], "user": s["user"],
             "fingerprint": s["fingerprint"], "default_host": dnsq.default_gateway_v4() or "fritz.box"})


def act_fritz_probe(p):
    """Certificate fingerprint and user names of the box at `host` (no login)."""
    try:
        host = fritz.clean_host(p.get("host"))
        dev = store.dev_overrides()
        fp = "" if dev.get("fritz_web") else fritz.probe_certificate(host)
        web = fritz.Web(fritz.Endpoint(host, fritz.WEB_PORT, fp, dev.get("fritz_web", "")), "", "")
        try:
            users = web.users()
        finally:
            web.close()
    except fritz.FritzError as e:
        _fritz_fail(e)
    respond({"ok": True, "host": host, "fingerprint": fp, "users": users[:20]})


def act_fritz_save(p):
    """Test the login with the confirmed certificate and store it."""
    try:
        host = fritz.clean_host(p.get("host"))
    except fritz.FritzError as e:
        _fritz_fail(e)
    user = (p.get("user") or "").strip()
    pw = p.get("password") or ""
    fp = (p.get("fingerprint") or "").strip().upper()
    if not _single_line(user, 64) or not user:
        fail("fritz_invalid_user")
    if pw and not _single_line(pw, 256):
        fail("fritz_invalid_password")
    if fp and not re.match(r"^([0-9A-F]{2}:){31}[0-9A-F]{2}$", fp):
        fail("fritz_invalid_fingerprint")
    old = fritzcfg.settings()
    if not pw:
        if old["host"] != host or old["user"] != user:
            fail("fritz_password_required")
        pw = store.load_secret(fritzcfg.SECRET_ID).get("password", "")
    box = fritz.Box(host, user, pw, fp, store.dev_overrides())
    try:
        facts = box.check()
    except fritz.FritzError as e:
        _fritz_fail(e)
    finally:
        box.close()
    fritzcfg.save(host, user, pw, fp)
    log.info("fritz_saved", host=host, user=user)
    respond({"ok": True, "facts": facts})


def act_fritz_forget(p):
    fritzcfg.forget()
    log.info("fritz_forgotten")
    respond({"ok": True})


def act_fritz_check(p):
    """Login test, UPnP status information, sharings and devices."""
    try:
        box = fritzcfg.open_box()
    except fritz.FritzError as e:
        _fritz_fail(e)
    try:
        facts = box.check()
        sharings = box.sharings()
        devices = box.devices()
        try:
            rebind = box.rebind_exceptions()
        except fritz.FritzError:
            rebind = None
    except fritz.FritzError as e:
        _fritz_fail(e)
    finally:
        box.close()
    st = store.load_state()
    respond({"ok": True, "facts": facts, "sharings": sharings, "devices": devices, "nas_ipv4": _nas_ipv4(),
             "net": st.get("net", {}), "rebind_exceptions": rebind})


def act_fritz_job_start(p):
    action = p.get("job")
    params = p.get("params") or {}
    if action not in jobs.ACTIONS or not isinstance(params, dict):
        fail("bad_request")
    if not fritzcfg.configured():
        fail("fritz_not_configured")
    clean = {k: params[k] for k in ("enabled", "device_id", "name", "protocol", "external_port", "internal_port",
                                    "ip_versions", "id") if k in params}
    for v in clean.values():
        if not isinstance(v, (bool, int)) and not _single_line(str(v), 100):
            fail("bad_request")
    jid = jobs.create(action, clean)
    if os.environ.get("ADVDNS_NO_SPAWN"):  # tests run the job in-process
        jobs.run(jid)
    else:
        try:
            subprocess.Popen([os.path.join(_target, "bin", "advanced-dns"), "fritz-job", jid],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True, close_fds=True)
        except OSError:
            jobs.update(jid, state="failed", error="run_start_failed")
    respond({"ok": True, "job": jid})


def act_fritz_job(p):
    try:
        j = jobs.read(p.get("id") or "")
    except ValueError:
        j = None
    if not j:
        fail("fritz_job_unknown")
    respond({"ok": True, "job": {k: j.get(k) for k in ("id", "action", "state", "methods", "error", "detail",
                                                       "result", "code_error", "code_checked")}})


def act_fritz_job_code(p):
    code = str(p.get("code") or "").strip()
    if not re.match(r"^[0-9]{6}$", code):
        fail("fritz_invalid_code")
    try:
        j = jobs.read(p.get("id") or "")
        if not j or j.get("state") != "waiting_2fa":
            fail("fritz_job_unknown")
        jobs.put_code(p.get("id"), code)
    except (ValueError, OSError):
        fail("fritz_job_unknown")
    respond({"ok": True})


def act_fritz_job_cancel(p):
    try:
        jobs.cancel(p.get("id") or "")
    except (ValueError, OSError):
        fail("fritz_job_unknown")
    respond({"ok": True})


ACTIONS = {
    "fritz_get": act_fritz_get,
    "fritz_probe": act_fritz_probe,
    "fritz_save": act_fritz_save,
    "fritz_forget": act_fritz_forget,
    "fritz_check": act_fritz_check,
    "fritz_job_start": act_fritz_job_start,
    "fritz_job": act_fritz_job,
    "fritz_job_cancel": act_fritz_job_cancel,
    "fritz_job_code": act_fritz_job_code,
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
