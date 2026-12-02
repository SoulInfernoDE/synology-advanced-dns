"""Package locations. DSM installs the package to /var/packages/<name>/target
and keeps persistent data in /var/packages/<name>/var (a link into @appdata).
Everything can be overridden with environment variables for tests."""

import os

PKG = os.environ.get("ADVDNS_PKG") or os.environ.get("SYNOPKG_PKGNAME") or "AdvancedDNS"
TARGET = os.environ.get("ADVDNS_TARGET") or os.environ.get("SYNOPKG_PKGDEST") or (
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
VAR = os.environ.get("ADVDNS_VAR") or os.environ.get("SYNOPKG_PKGVAR") or "/var/packages/%s/var" % PKG

CONFIG = os.path.join(VAR, "config.json")
STATE = os.path.join(VAR, "state.json")
SECRETS = os.path.join(VAR, "secrets")
LOGS = os.path.join(VAR, "logs")
LOG = os.path.join(LOGS, "advanced-dns.log")
EVENTS = os.path.join(LOGS, "events.jsonl")
LOCK = os.path.join(VAR, "run.lock")
PIDFILE = os.path.join(VAR, "service.pid")
TRIGGER = os.path.join(VAR, "trigger")
# Test and development overrides (see README, section "Testing"). The file is
# only read when it exists; normal installations never have it.
DEV = os.path.join(VAR, "dev.json")

# DSM desktop application id (INFO dsmappname), used for notifications.
APP_ID = "SYNO.SDS.AdvancedDNS.Application"


def init_dirs():
    for d in (VAR, SECRETS, LOGS):
        os.makedirs(d, exist_ok=True)
    for d in (VAR, SECRETS):
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass


def version():
    """Package version from DSM's INFO file, else the VERSION file."""
    info = "/var/packages/%s/INFO" % PKG
    try:
        with open(info, encoding="utf-8") as f:
            for line in f:
                if line.startswith("version="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    try:
        with open(os.path.join(TARGET, "VERSION"), encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return "dev"
