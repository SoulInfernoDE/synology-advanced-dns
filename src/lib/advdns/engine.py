"""One update run: detect the addresses, decide per record and type what
should be published, and change only what differs.

Safety rules (see docs/FMEA.md):
- An A record is written only when the IPv4 verdict is "reachable".
- An A record is deleted only when the verdict is "unreachable" in
  `delete_after` checks in a row (or set by hand) and the record is set to
  "delete"; an "unknown" verdict never changes A records.
- A missing IPv6 address never deletes an AAAA record (it is kept until a
  new address is known).
- Records disabled at the provider are not touched.
- Errors back off exponentially per record and type.
"""

import fcntl
import ipaddress
import os
import socket
import time

from . import dnsq, log, netinfo, paths, store
from .providers import ProviderError, get_provider

BACKOFF_MAX = 3600
BACKOFF_FATAL = 6 * 3600
# Errors that concern the whole account, not one record: after one of them
# the other records of the account are not sent to the provider again in the
# same run (they get the same error and wait time).
ACCOUNT_WIDE = ("server_error", "network", "rate_limited", "auth_failed", "no_api_key")


class Busy(Exception):
    pass


class RunLock:
    def __init__(self, wait=120):
        self.wait = wait
        self.fd = None

    def __enter__(self):
        self.fd = os.open(paths.LOCK, os.O_RDWR | os.O_CREAT, 0o600)
        end = time.time() + self.wait
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError:
                if time.time() >= end:
                    os.close(self.fd)
                    raise Busy()
                time.sleep(1)

    def __exit__(self, *a):
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)


def same_ip(a, b):
    try:
        return ipaddress.ip_address(str(a).strip()) == ipaddress.ip_address(str(b).strip())
    except ValueError:
        return False


def local_ipv6(dev):
    return (netinfo.read_if_inet6(dev.get("if_inet6") or netinfo.IF_INET6),
            netinfo.default_route_ifaces(dev.get("ipv6_route") or netinfo.IPV6_ROUTE))


def probe_network(cfg, st, dev):
    """Collect the address information for this run (stored in state.net)."""
    s = cfg["settings"]
    recs = [r for r in cfg["records"] if r.get("enabled")]
    net = st.get("net", {})
    addrs, routes = local_ipv6(dev)
    v6 = netinfo.echo(s["ipv6_echo"], socket.AF_INET6, want=1) if s["ipv6_echo"] else \
        {"addr": None, "agree": True, "answers": []}
    need_v4 = any(r.get("a") == "auto" for r in recs) or not recs
    v4 = {"addr": None, "agree": True, "answers": []}
    router = {"ok": False, "error": "not_needed"}
    if need_v4 and s["ipv4_mode"] != "unreachable":
        v4 = netinfo.echo(s["ipv4_echo"], socket.AF_INET, want=2)
        if s["ipv4_mode"] == "auto" and v4.get("addr"):
            router, loc = netinfo.router_wan(s, net.get("upnp_location"))
            if loc:
                net["upnp_location"] = loc
    verdict, reason = netinfo.classify_ipv4(s["ipv4_mode"], v4, router, bool(v6.get("addr")))
    old = net.get("verdict")
    now = int(time.time())
    if verdict == "unreachable":
        # Count checks at least a minute apart, so pressing "Update now"
        # several times cannot shorten the waiting time before a deletion.
        if now - int(net.get("streak_t", 0)) >= int(dev.get("streak_gap", 60)):
            # Capped (delete_after is at most 20), so a lasting DS-Lite
            # verdict does not change the state on every check.
            net["streak"] = min(int(net.get("streak", 0)) + 1, 20)
            net["streak_t"] = now
    elif verdict == "reachable":
        net["streak"] = 0
        net["streak_t"] = 0
    if old != verdict or net.get("reason") != reason:
        (log.warn if verdict == "unreachable" else log.info)(
            "ipv4_verdict", verdict=verdict, reason=reason, ipv4=v4.get("addr"),
            wan=router.get("wan") if router.get("ok") else None)
    net.update({
        "checked": int(time.time()), "verdict": verdict, "reason": reason,
        "ipv4": v4.get("addr"), "ipv4_answers": v4.get("answers"),
        "ipv6_outside": v6.get("addr"), "ipv6_answers": v6.get("answers"),
        "router": {k: router.get(k) for k in ("ok", "wan", "status", "error", "dslite") if k in router},
        "ipv6_local": netinfo.list_ipv6_choices(addrs),
    })
    st["net"] = net
    can_delete = verdict == "unreachable" and (
        reason == "manual" or net["streak"] >= int(s["delete_after"]))
    return {"addrs": addrs, "routes": routes, "verdict": verdict, "reason": reason,
            "ipv4": v4.get("addr"), "can_delete": can_delete}


def plan(rec, rtype, net, ts):
    """What should happen to one record type: (action, value, status).
    action: "set", "delete", "check_kept", or None (leave it alone)."""
    if rtype == "AAAA":
        if not rec.get("aaaa"):
            return None, None, "off"
        addr, why = netinfo.pick_ipv6(net["addrs"], rec["ipv6_source"], rec["ipv6_iface"],
                                      rec["ipv6_iid"], prefer=ts.get("published") or None,
                                      routes=net["routes"])
        if not addr:
            return None, None, why
        return "set", addr, "ok"
    if rec.get("a") == "off":
        return None, None, "off"
    v = net["verdict"]
    if v == "reachable" and net["ipv4"]:
        return "set", net["ipv4"], "ok"
    if v == "unreachable":
        if rec.get("a_unreachable") == "delete":
            if net["can_delete"]:
                return "delete", None, "ipv4_unreachable"
            return "check_kept", None, "ipv4_unreachable_waiting"
        return "check_kept", None, "ipv4_unreachable_kept"
    return None, None, "ipv4_unknown"


def _backoff(ts, err, now):
    ts["fails"] = int(ts.get("fails", 0)) + 1
    if err.retry_after:
        delay = min(max(int(err.retry_after), 60), BACKOFF_MAX)
    elif err.retry:
        delay = min(60 * 2 ** (ts["fails"] - 1), BACKOFF_MAX)
    else:
        delay = BACKOFF_FATAL
    ts["next_try"] = int(now + delay)


def apply_one(prov, rec, rtype, action, value, ts, s, force, now):
    """Run the planned action for one record type. Updates ts in place."""
    name = rec["name"]
    fresh = (now - int(ts.get("verified", 0))) < int(s["verify_interval"])
    ttl = rec["ttl"] if getattr(prov, "MANAGES_TTL", True) else None
    if ttl is not None and hasattr(prov, "effective_ttl"):
        ttl = prov.effective_ttl(name, ttl)  # e.g. deSEC raises it to the domain minimum
    if action == "set" and not force and fresh and same_ip(ts.get("published"), value) \
            and ts.get("ttl") == ttl and ts.get("status") == "ok":
        return  # nothing changed since the last confirmed state
    if action in ("delete", "check_kept") and not force and fresh and ts.get("published") == "" \
            and ts.get("status") in ("ok", "ipv4_unreachable", "ipv4_unreachable_kept",
                                     "ipv4_unreachable_waiting", "ipv4_unreachable_cannot_remove"):
        ts["status"] = "ipv4_unreachable" if action == "delete" else ts.get("_planned")
        return  # known to be absent
    cur = prov.get(name, rtype)
    ts["verified"] = int(now)
    ts["current"] = [r.content for r in cur]
    if action == "set":
        if any(r.disabled for r in cur):
            ts["status"] = "disabled_at_provider"
            return
        if len(cur) == 1 and same_ip(cur[0].content, value) and (ttl is None or cur[0].ttl == ttl):
            ts.update({"status": "ok", "published": value, "ttl": ttl})
            return
        change = prov.set(name, rtype, value, rec["ttl"], cur)
        log.info("record_set", name=name, type=rtype, old=", ".join(r.content for r in cur) or None,
                 new=value, change=change)
        ts.update({"status": "ok", "published": value, "ttl": ttl, "changed": int(now),
                   "current": [value]})
        return
    if action == "delete":
        if cur:
            prov.delete(name, rtype, cur)
            log.warn("record_deleted", name=name, type=rtype, old=", ".join(r.content for r in cur))
            log.notify("a_deleted", s["notify"])
            ts.update({"changed": int(now), "current": []})
        ts.update({"status": "ipv4_unreachable", "published": ""})
        return
    if action == "check_kept":
        if cur and ts.get("status") != ts.get("_planned"):
            log.warn("a_unreachable_present", name=name, old=", ".join(r.content for r in cur),
                     mode=rec.get("a_unreachable"))
        ts.update({"status": ts.get("_planned"), "published": "" if not cur else None})


def resolvers(s, dev):
    """(local, public) resolver addresses for the resolution check, or None."""
    local = dev.get("local_resolver") or s.get("local_resolver") or \
        dnsq.default_gateway_v4(dev.get("route_v4") or "/proc/net/route")
    public = dev.get("public_resolver") or s.get("public_resolver")
    control = dev.get("dns_control", dnsq.CONTROL_NAME)
    try:
        return (dnsq.parse_server(local) if local else None,
                dnsq.parse_server(public) if public else None, control)
    except ValueError:
        return None, None, None


def check_resolution(rec, rtype, ts, res):
    """Ask the router and a public resolver for a published name and record
    whether the router hides the address (DNS rebind protection)."""
    local, public = res[0], res[1]
    if not local or not public:
        ts.pop("rebind", None)
        ts.pop("dns", None)
        return
    r = dnsq.rebind_check(rec["name"], rtype, local, public, control=res[2])
    was = bool(ts.get("rebind"))
    ts["dns"] = {"local": r["local"], "local_status": r["local_status"], "public": r["public"],
                 "public_status": r["public_status"], "resolver": local[0], "local_no_type": r["local_no_type"]}
    ts["rebind"] = r["rebind"]
    if r["rebind"] and not was:
        log.warn("rebind_suspected", name=rec["name"], type=rtype, resolver=local[0])
    elif was and not r["rebind"] and r["local"]:
        log.info("rebind_cleared", name=rec["name"], type=rtype, resolver=local[0])


def run(force=False, only=None):
    """One full update run. Returns the summary stored in state["last"]."""
    with RunLock():
        cfg = store.load_config()
        st = store.load_state()
        dev = store.dev_overrides()
        s = cfg["settings"]
        now = time.time()
        net = probe_network(cfg, st, dev)
        accounts = {a["id"]: a for a in cfg["accounts"]}
        provs = {}
        down = {}  # account id -> account-wide error seen in this run
        summary = {"t": int(now), "ok": 0, "changed": 0, "errors": 0, "skipped": 0}
        known = set()
        res = resolvers(s, dev) if s.get("dns_check") else (None, None, None)
        for rec in cfg["records"]:
            rid = rec["id"]
            known.add(rid)
            if not rec.get("enabled") or (only and rid not in only):
                continue
            rs = st["records"].setdefault(rid, {})
            rs["name"] = rec["name"]
            acc = accounts.get(rec["account"])
            prov, prov_error = None, None
            try:
                if acc is None:
                    raise ProviderError("account_missing", retry=False)
                if rec["account"] not in provs:
                    provs[rec["account"]] = get_provider(acc, store.load_secret(acc["id"]), dev)
                prov = provs[rec["account"]]
                prov.resolver = res[1]
            except ProviderError as e:
                prov_error = e
            plans = {rtype: plan(rec, rtype, net, rs.setdefault(rtype, {})) for rtype in ("AAAA", "A")}
            if prov is not None and not prov.CAN_DELETE and plans["A"][0] == "delete":
                # This provider cannot remove records: report instead.
                plans["A"] = ("check_kept", None, "ipv4_unreachable_cannot_remove")
            if prov is not None and prov.UPDATE_ONLY:
                prov.prepare(rec["name"], plans["A"][1] if plans["A"][0] == "set" else None,
                             plans["AAAA"][1] if plans["AAAA"][0] == "set" else None)
            for rtype in ("AAAA", "A"):
                ts = rs[rtype]
                action, value, status = plans[rtype]
                ts["desired"] = value
                if action is None:
                    ts["status"] = status
                    ts.pop("next_try", None)
                    continue
                if not force and int(ts.get("next_try", 0)) > now:
                    summary["skipped"] += 1
                    continue
                ts["_planned"] = status
                before = ts.get("changed")
                try:
                    if prov_error is not None:
                        raise prov_error
                    if rec["account"] in down:
                        raise down[rec["account"]]
                    apply_one(prov, rec, rtype, action, value, ts, s, force, now)
                    if ts.get("fails"):
                        log.info("record_recovered", name=rec["name"], type=rtype)
                    ts.pop("fails", None)
                    ts.pop("next_try", None)
                    ts.pop("error", None)
                    ts.pop("detail", None)
                    summary["ok"] += 1
                    if ts.get("changed") != before:
                        summary["changed"] += 1
                except ProviderError as e:
                    first = not ts.get("fails")
                    reused = down.get(rec["account"]) is e
                    if e.code in ACCOUNT_WIDE and not reused:
                        down[rec["account"]] = e
                    _backoff(ts, e, now)
                    ts.update({"status": "error", "error": e.code, "detail": e.detail})
                    summary["errors"] += 1
                    if not reused:  # the first error of the account is enough in the log
                        log.error("record_failed", name=rec["name"], type=rtype, error=e.code,
                                  detail=e.detail or None, retry_in=int(ts["next_try"] - now))
                    if first:
                        log.notify("update_failed", s["notify"])
                finally:
                    ts.pop("_planned", None)
                    ts["checked"] = int(now)
                if ts.get("status") == "ok" and ts.get("published"):
                    check_resolution(rec, rtype, ts, res)
                else:
                    ts.pop("rebind", None)
                    ts.pop("dns", None)
        for rid in list(st["records"]):
            if rid not in known:
                del st["records"][rid]
        st["last"] = summary
        store.save_state(st)
        return summary


def reset_record(rid):
    """Forget the cached state of a record (after it was edited), so the
    next run reads it from the provider again and retries at once."""
    with RunLock():
        st = store.load_state()
        st["records"].pop(rid, None)
        store.save_state(st)


def reset_account(account_id):
    with RunLock():
        cfg = store.load_config()
        st = store.load_state()
        for r in cfg["records"]:
            if r.get("account") == account_id:
                st["records"].pop(r["id"], None)
        store.save_state(st)
