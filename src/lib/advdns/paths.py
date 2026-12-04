"""Package locations. DSM installs the package to /var/packages/<name>/target
and keeps persistent data in /var/packages/<name>/var (a link into @appdata).
Everything can be overridden with environment variables for tests."""

import os

PKG = os.environ.get("ADVDNS_PKG") or os.environ.get("SYNOPKG_PKGNAME") or "AdvancedDNS"
TARGET = os.environ.get("ADVDNS_TARGET") or os.environ.get("SYNOPKG_PKGDEST") or (
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
VAR = os.environ.get("ADVDNS_VAR") or os.environ.get("SYNOPKG_PKGVAR") or "/var/packages/%s/var" % PKG

CONFIG = os.path.join(VAR, "config.json")
# Durable state on the data volume: written only when something that matters
# changes (addresses, statuses, errors), so the disks can sleep.
STATE = os.path.join(VAR, "state.json")
SECRETS = os.path.join(VAR, "secrets")
LOGS = os.path.join(VAR, "logs")
LOG = os.path.join(LOGS, "advanced-dns.log")
EVENTS = os.path.join(LOGS, "events.jsonl")
PIDFILE = os.path.join(VAR, "service.pid")
# Test and development overrides (see README, section "Testing"). The file is
# only read when it exists; normal installations never have it.
DEV = os.path.join(VAR, "dev.json")

# DSM desktop application id (INFO dsmappname), used for notifications.
APP_ID = "SYNO.SDS.AdvancedDNS.Application"


def init_dirs():
    for d in (VAR, SECRETS, LOGS):
        os.makedirs(d, exist_ok=True)
    for d in (VAR, SECRETS):
        # chmod only when needed: even an unchanged chmod updates the inode
        # (ctime) and would wake sleeping disks.
        try:
            if os.stat(d).st_mode & 0o777 != 0o700:
                os.chmod(d, 0o700)
        except OSError:
            pass


def _runtime_dir():
    """Directory in RAM (tmpfs) for data that changes on every check: the
    full state, the run lock and the "update now" trigger. Nothing written
    there touches the disks. Returns None when no safe directory exists;
    everything then stays in VAR."""
    want = os.environ.get("ADVDNS_RUNTIME")
    if not want:
        if not os.path.isdir("/dev/shm"):
            return None
        want = "/dev/shm/advdns-%s" % PKG
    try:
        os.mkdir(want, 0o700)
    except FileExistsError:
        pass
    except OSError:
        return None
    try:
        st = os.lstat(want)
    except OSError:
        return None
    # Must be our own private directory (never follow a planted link).
    import stat as _stat
    if not _stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        return None
    return want


RUNTIME = _runtime_dir()
_RT = RUNTIME or VAR
RUNTIME_STATE = os.path.join(RUNTIME, "state.json") if RUNTIME else None
LOCK = os.path.join(_RT, "run.lock")
TRIGGER = os.path.join(_RT, "trigger")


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
