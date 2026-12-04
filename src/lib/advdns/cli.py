"""Command line interface and the resident update service.

  advanced-dns run [--force] [--only ID[,ID...]]  one update run now
  advanced-dns status                     configuration and state (JSON, no secrets)
  advanced-dns log [N]                    last N log events
  advanced-dns service                    the service loop DSM starts
"""

import json
import os
import signal
import sys
import time

from . import engine, log, netinfo, paths, store

USAGE = __doc__


def drop_root():
    """Run as the package user, so all files keep the right owner."""
    if os.getuid() != 0 or os.environ.get("ADVDNS_ALLOW_ROOT"):
        return
    import pwd
    try:
        pw = pwd.getpwnam(paths.PKG)
    except KeyError:
        return
    os.setgroups([])
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    os.environ["HOME"] = paths.VAR


def status():
    cfg = store.load_config()
    st = store.load_state()
    accounts = [dict(a, has_key=store.has_secret(a["id"])) for a in cfg["accounts"]]
    from .providers import provider_info
    return {"ok": True, "version": paths.version(), "settings": cfg["settings"], "accounts": accounts,
            "providers": provider_info(),
            "records": cfg["records"], "state": st, "service": service_running(), "now": int(time.time())}


def service_running():
    try:
        with open(paths.PIDFILE) as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


def _fingerprint(dev):
    addrs, routes = engine.local_ipv6(dev)
    return sorted(str(a["addr"]) for a in addrs if netinfo.usable_ipv6(dict(a, iface="x"))), sorted(routes)


def _write_pid():
    try:
        with open(paths.PIDFILE) as f:
            if f.read().strip() == str(os.getpid()):
                return
    except OSError:
        pass
    paths.init_dirs()
    tmp = "%s.%d" % (paths.PIDFILE, os.getpid())
    with open(tmp, "w") as f:
        f.write(str(os.getpid()))
    os.replace(tmp, paths.PIDFILE)


def service():
    paths.init_dirs()
    _write_pid()
    stop = {"flag": False}

    def on_term(signum, frame):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    log.info("service_started", version=paths.version())
    # Give the network a moment after a boot or package start.
    next_run = time.time() + 20
    last_fp = None
    try:
        while not stop["flag"]:
            now = time.time()
            # DSM decides from this file whether the service runs; restore it
            # if it was removed, so DSM never starts a second service.
            _write_pid()
            dev = store.dev_overrides()
            fp = _fingerprint(dev)
            reason = None
            if last_fp is not None and fp != last_fp:
                reason = "ipv6_changed"
            elif os.path.exists(paths.TRIGGER):
                reason = "manual"
            elif now >= next_run:
                reason = "interval"
            last_fp = fp
            if reason:
                try:
                    os.unlink(paths.TRIGGER)
                except OSError:
                    pass
                try:
                    if reason == "ipv6_changed":
                        log.info("ipv6_changed")
                    engine.run(force=(reason == "manual"))
                except engine.Busy:
                    pass
                except Exception as e:  # keep the service alive; details in the log
                    log.error("run_crashed", error=type(e).__name__, detail=str(e)[:200])
                interval = store.load_config()["settings"]["interval"]
                next_run = time.time() + interval
            for _ in range(10):
                if stop["flag"] or os.path.exists(paths.TRIGGER):
                    break
                time.sleep(3)
    finally:
        try:
            os.unlink(paths.PIDFILE)
        except OSError:
            pass
        log.info("service_stopped")


def main(argv):
    cmd = argv[0] if argv else "help"
    args = argv[1:]
    drop_root()
    paths.init_dirs()
    if cmd == "run":
        only = None
        if "--only" in args:
            i = args.index("--only")
            only = {x for x in ",".join(args[i + 1:i + 2]).split(",") if x}
        try:
            res = engine.run(force="--force" in args, only=only)
        except engine.Busy:
            print(json.dumps({"ok": False, "error": "busy"}))
            return 1
        print(json.dumps(res))
        return 1 if res["errors"] else 0
    if cmd == "status":
        print(json.dumps(status(), indent=1, sort_keys=True))
        return 0
    if cmd == "log":
        n = int(args[0]) if args and args[0].isdigit() else 50
        for e in log.tail(n):
            print(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e.get("t", 0))),
                  e.get("lvl", ""), e.get("ev", ""), json.dumps(e.get("a", {}), sort_keys=True))
        return 0
    if cmd == "service":
        service()
        return 0
    if cmd == "fritz-job":
        from . import jobs
        return jobs.run(args[0] if args else "")
    sys.stdout.write(USAGE)
    return 0 if cmd in ("help", "-h", "--help") else 2
