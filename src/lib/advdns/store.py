"""Configuration, secrets and state files.

All files are written atomically (temporary file + rename) with mode 600.
API keys live in secrets/<account id>.json, never in config.json, so the
configuration can be shown and exported without credentials.
"""

import copy
import json
import os
import re
import secrets as _secrets

from . import paths

DEFAULT_SETTINGS = {
    # Seconds between two checks of the addresses.
    "interval": 300,
    # Seconds after which the records are read from the provider again even
    # when nothing changed locally (catches changes made by hand or by
    # another updater).
    "verify_interval": 3600,
    # "auto": detect whether the public IPv4 is reachable; "reachable": the
    # connection has its own public IPv4 (port forwardings work);
    # "unreachable": DS-Lite, carrier-grade NAT or no IPv4 at all.
    "ipv4_mode": "auto",
    # Services that return the caller's address as plain text. Asked over
    # IPv4 resp. IPv6 only.
    "ipv4_echo": ["https://api.ipify.org", "https://ipv4.icanhazip.com", "https://checkip.amazonaws.com"],
    "ipv6_echo": ["https://api6.ipify.org", "https://ipv6.icanhazip.com"],
    # Ask the router (UPnP IGD) for its WAN IPv4 address.
    "upnp": True,
    # Fixed UPnP description URL (e.g. http://192.168.178.1:49000/igddesc.xml);
    # empty: discover with SSDP.
    "upnp_url": "",
    # How many checks in a row must find the IPv4 unreachable before an A
    # record is deleted.
    "delete_after": 3,
    # DSM notifications to administrators.
    "notify": True,
    # After an update, ask the router and a public resolver for the name and
    # warn when the router hides the address (DNS rebind protection).
    "dns_check": True,
    # Resolver of the home network; empty: the default gateway (the router).
    "local_resolver": "",
    "public_resolver": "1.1.1.1",
}

RECORD_DEFAULTS = {
    "enabled": True,
    "aaaa": True,
    # "auto": the NAS's own global IPv6 address; "iface": the address of the
    # interface in ipv6_iface.
    "ipv6_source": "auto",
    "ipv6_iface": "",
    # Optional interface identifier (e.g. ::211:32ff:fe12:3456) for another
    # host in the same network: the NAS's /64 prefix + this identifier.
    "ipv6_iid": "",
    # "auto": publish the public IPv4 only when it is reachable; "off": never
    # touch the A record.
    "a": "auto",
    # What happens to an existing A record while the IPv4 is unreachable:
    # "delete" or "keep" (only report).
    "a_unreachable": "delete",
    "ttl": 60,
}

def providers():
    from .providers import REGISTRY
    return tuple(REGISTRY)

_ID_RE = re.compile(r"^[a-z0-9]{8,32}$")
_HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9-]{2,63}$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")


class ConfigError(ValueError):
    """Invalid input. args[0] is an error code the UI translates."""


def new_id():
    return _secrets.token_hex(6)


def valid_id(v):
    return isinstance(v, str) and bool(_ID_RE.match(v))


def valid_hostname(name):
    return isinstance(name, str) and bool(_HOST_RE.match(name)) and ".." not in name


# --- Generic JSON files -------------------------------------------------------

def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return copy.deepcopy(default)


def write_json(path, data):
    tmp = "%s.tmp.%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# --- Configuration ------------------------------------------------------------

def load_config():
    cfg = read_json(paths.CONFIG, {})
    if not isinstance(cfg, dict):
        cfg = {}
    settings = dict(DEFAULT_SETTINGS)
    settings.update({k: v for k, v in (cfg.get("settings") or {}).items() if k in DEFAULT_SETTINGS})
    records = []
    for r in cfg.get("records") or []:
        if isinstance(r, dict) and valid_id(r.get("id")):
            rec = dict(RECORD_DEFAULTS)
            rec.update(r)
            records.append(rec)
    accounts = [a for a in cfg.get("accounts") or [] if isinstance(a, dict) and valid_id(a.get("id"))]
    out = {"version": 1, "settings": settings, "accounts": accounts, "records": records}
    if isinstance(cfg.get("fritz"), dict):
        out["fritz"] = cfg["fritz"]
    return out


def save_config(cfg):
    paths.init_dirs()
    write_json(paths.CONFIG, cfg)


def dev_overrides():
    """Test overrides from var/dev.json (absent on normal installations)."""
    d = read_json(paths.DEV, {})
    return d if isinstance(d, dict) else {}


def _url_ok(u, allow_http=False):
    if not isinstance(u, str) or len(u) > 300 or any(c in u for c in " \r\n\t\"'<>"):
        return False
    return u.startswith("https://") or (allow_http and u.startswith("http://"))


def validate_settings(new):
    """Return a cleaned copy of the settings dict or raise ConfigError."""
    out = dict(DEFAULT_SETTINGS)
    for k, v in new.items():
        if k not in DEFAULT_SETTINGS:
            continue
        out[k] = v
    try:
        out["interval"] = int(out["interval"])
        out["verify_interval"] = int(out["verify_interval"])
        out["delete_after"] = int(out["delete_after"])
    except (TypeError, ValueError):
        raise ConfigError("invalid_number")
    if not 60 <= out["interval"] <= 86400:
        raise ConfigError("invalid_interval")
    if not 300 <= out["verify_interval"] <= 604800:
        raise ConfigError("invalid_verify_interval")
    if not 1 <= out["delete_after"] <= 20:
        raise ConfigError("invalid_delete_after")
    if out["ipv4_mode"] not in ("auto", "reachable", "unreachable"):
        raise ConfigError("invalid_ipv4_mode")
    allow_http = bool(dev_overrides().get("allow_http"))
    for k in ("ipv4_echo", "ipv6_echo"):
        v = out[k]
        if isinstance(v, str):
            v = [x.strip() for x in v.splitlines() if x.strip()]
        if not isinstance(v, list) or len(v) > 8 or not all(_url_ok(x, allow_http) for x in v):
            raise ConfigError("invalid_echo_url")
        out[k] = v
    u = out["upnp_url"] or ""
    if u and not (isinstance(u, str) and u.startswith("http://") and _url_ok(u, True)):
        raise ConfigError("invalid_upnp_url")
    out["upnp_url"] = u
    from .dnsq import parse_server
    for k in ("local_resolver", "public_resolver"):
        v = str(out[k] or "").strip()
        if v:
            try:
                parse_server(v)
            except ValueError:
                raise ConfigError("invalid_resolver")
        out[k] = v
    if not out["public_resolver"]:
        out["public_resolver"] = DEFAULT_SETTINGS["public_resolver"]
    out["dns_check"] = bool(out["dns_check"]) and out["dns_check"] not in ("0", "false")
    out["upnp"] = bool(out["upnp"]) and out["upnp"] not in ("0", "false")
    out["notify"] = bool(out["notify"]) and out["notify"] not in ("0", "false")
    return out


def validate_record(new, cfg):
    rec = dict(RECORD_DEFAULTS)
    for k in list(RECORD_DEFAULTS) + ["name", "account"]:
        if k in new:
            rec[k] = new[k]
    name = str(rec.get("name") or "").strip().rstrip(".").lower()
    if not valid_hostname(name):
        raise ConfigError("invalid_name")
    rec["name"] = name
    if not any(a["id"] == rec.get("account") for a in cfg["accounts"]):
        raise ConfigError("invalid_account")
    for k in ("enabled", "aaaa"):
        rec[k] = rec[k] is True or rec[k] in ("1", "true", 1)
    if rec["ipv6_source"] not in ("auto", "iface"):
        raise ConfigError("invalid_ipv6_source")
    rec["ipv6_iface"] = str(rec["ipv6_iface"] or "").strip()
    if rec["ipv6_source"] == "iface" and not _IFACE_RE.match(rec["ipv6_iface"]):
        raise ConfigError("invalid_iface")
    iid = str(rec["ipv6_iid"] or "").strip()
    if iid:
        from .netinfo import parse_iid
        if parse_iid(iid) is None:
            raise ConfigError("invalid_iid")
    rec["ipv6_iid"] = iid
    if rec["a"] not in ("auto", "off"):
        raise ConfigError("invalid_a_mode")
    if rec["a_unreachable"] not in ("delete", "keep"):
        raise ConfigError("invalid_a_unreachable")
    try:
        rec["ttl"] = int(rec["ttl"])
    except (TypeError, ValueError):
        raise ConfigError("invalid_ttl")
    if not 60 <= rec["ttl"] <= 86400:
        raise ConfigError("invalid_ttl")
    if not rec["aaaa"] and rec["a"] == "off":
        raise ConfigError("nothing_to_update")
    return rec


# --- Secrets -----------------------------------------------------------------

def _secret_path(account_id):
    if not valid_id(account_id):
        raise ConfigError("invalid_account")
    return os.path.join(paths.SECRETS, account_id + ".json")


def save_secret(account_id, data):
    paths.init_dirs()
    write_json(_secret_path(account_id), data)


def load_secret(account_id):
    d = read_json(_secret_path(account_id), {})
    return d if isinstance(d, dict) else {}


def delete_secret(account_id):
    try:
        os.unlink(_secret_path(account_id))
    except OSError:
        pass


def has_secret(account_id):
    return bool(load_secret(account_id))


# --- State -------------------------------------------------------------------

# State keys that change on every check (times, raw answers). They are kept
# in RAM only; the copy on the data volume is rewritten only when the rest
# changes, so a quiet NAS does not keep its disks awake.
VOLATILE = {"checked", "verified", "streak_t", "ipv4_answers", "ipv6_answers", "last", "now"}


def durable(obj):
    if isinstance(obj, dict):
        return {k: durable(v) for k, v in obj.items() if k not in VOLATILE}
    if isinstance(obj, list):
        return [durable(v) for v in obj]
    return obj


def load_state():
    s = None
    if paths.RUNTIME_STATE:
        s = read_json(paths.RUNTIME_STATE, None)
    if not isinstance(s, dict):
        s = read_json(paths.STATE, {})
    if not isinstance(s, dict):
        s = {}
    s.setdefault("records", {})
    s.setdefault("net", {})
    return s


def save_state(state):
    """Keep the full state in RAM; write the data volume only on changes."""
    if not paths.RUNTIME_STATE:
        paths.init_dirs()
        write_json(paths.STATE, state)
        return
    write_json(paths.RUNTIME_STATE, state)
    old = read_json(paths.STATE, None)
    if old is None or json.dumps(durable(old), sort_keys=True) != json.dumps(durable(state), sort_keys=True):
        paths.init_dirs()
        write_json(paths.STATE, state)
