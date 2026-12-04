"""Test doubles for the APIs of the additional providers. They work on the
same zone store as the IONOS mock (mock_server.STATE["zones"]), so the mock
DNS servers answer with what a provider wrote.

  /cf/client/v4/...      Cloudflare (Bearer STATE["key"])
  /hz/v1/...             Hetzner Cloud DNS (Bearer STATE["key"]), actions
  /desec/api/v1/...      deSEC (Token STATE["key"]), STATE["desec_min_ttl"]
  /nic/update            DynDNS2 (Basic STATE["dyn_user"]:STATE["key"]);
                         STATE["dyn_autofill"]: fill A with STATE["dyn_source4"]
                         when myip holds no IPv4 (a misbehaving service)
  /duck/update           DuckDNS (token STATE["key"]), zone duckdns.org
  /dynv6/api/update      dynv6 (token STATE["key"])

Every handled request is appended to STATE["calls"] as "<METHOD> <path>"
plus, for the update services, "via=<4|6>" (the address family it came in on).
"""

import base64
import ipaddress
import json
import re
import uuid
from urllib.parse import parse_qs


def _zone_of(zones, name):
    best = None
    for z in zones:
        if name == z or name.endswith("." + z):
            if best is None or len(z) > len(best):
                best = z
    return best


def _set(recs, name, rtype, addrs, ttl=60):
    recs[:] = [r for r in recs if not (r["name"] == name and r["type"] == rtype)]
    for a in addrs:
        recs.append({"id": uuid.uuid4().hex[:12], "name": name, "type": rtype, "content": a, "ttl": ttl,
                     "prio": 0, "disabled": False})


def _family(h):
    host = h.client_address[0]
    return "4" if ("." in host) else "6"


def handle(h, method, u, raw, state):
    """Returns True when the request was answered."""
    p = u.path
    q = parse_qs(u.query)
    for prefix, fn in (("/cf/client/v4", _cloudflare), ("/hz/v1", _hetzner), ("/desec/api/v1", _desec)):
        if p.startswith(prefix):
            state["calls"].append("%s %s" % (method, p))
            fn(h, method, p[len(prefix):], q, json.loads(raw) if raw else None, state)
            return True
    if p in ("/nic/update", "/duck/update", "/dynv6/api/update"):
        state["calls"].append("%s %s via=%s %s" % (method, p, _family(h), u.query))
        {"/nic/update": _dyndns2, "/duck/update": _duck, "/dynv6/api/update": _dynv6}[p](h, q, state)
        return True
    return False


# --- Cloudflare -----------------------------------------------------------------

def _cf_rec(zone_id, r):
    return {"id": r["id"], "zone_id": zone_id, "name": r["name"], "type": r["type"], "content": r["content"],
            "ttl": r.get("ttl", 1), "proxied": bool(r.get("proxied"))}


def _cloudflare(h, method, path, q, body, state):
    def ok(result, status=200):
        h._send(status, {"success": True, "errors": [], "result": result,
                         "result_info": {"page": 1, "total_pages": 1}})

    if h.headers.get("Authorization") != "Bearer " + state["key"]:
        return h._send(403, {"success": False, "errors": [{"code": 9109, "message": "Invalid access token"}]})
    zones = state["zones"]
    if path == "/zones" and method == "GET":
        names = [q["name"][0]] if "name" in q else list(zones)
        return ok([{"id": "z" + n.replace(".", "-"), "name": n} for n in names if n in zones])
    m = re.match(r"^/zones/z([^/]+)/dns_records(?:/([^/]+))?$", path)
    if not m:
        return h._send(404, {"success": False, "errors": [{"code": 7003, "message": "No route"}]})
    zone = m.group(1).replace("-", ".")
    if zone not in zones:
        return h._send(404, {"success": False, "errors": [{"code": 7003, "message": "Could not route"}]})
    zid = "z" + m.group(1)
    recs = zones[zone]
    rid = m.group(2)
    if rid is None and method == "GET":
        out = [r for r in recs if ("type" not in q or r["type"] == q["type"][0])
               and ("name" not in q or r["name"] == q["name"][0])]
        return ok([_cf_rec(zid, r) for r in out])
    if rid is None and method == "POST":
        r = {"id": uuid.uuid4().hex[:12], "name": body["name"], "type": body["type"], "content": body["content"],
             "ttl": body.get("ttl", 1), "proxied": body.get("proxied", False), "prio": 0, "disabled": False}
        recs.append(r)
        return ok(_cf_rec(zid, r))
    r = next((x for x in recs if x["id"] == rid), None)
    if r is None:
        return h._send(404, {"success": False, "errors": [{"code": 81044, "message": "Record not found"}]})
    if method == "PATCH":
        r.update({k: body[k] for k in ("content", "ttl", "proxied") if k in body})
        return ok(_cf_rec(zid, r))
    if method == "DELETE":
        recs.remove(r)
        return ok({"id": rid})
    return h._send(405, {"success": False, "errors": []})


# --- Hetzner ----------------------------------------------------------------------

def _hz_action(state, status="running"):
    state.setdefault("hz_actions", {})
    aid = len(state["hz_actions"]) + 1
    state["hz_actions"][str(aid)] = state.get("hz_action_result", "success")
    return {"id": aid, "command": "x", "status": status, "error": None}


def _hz_rrset(zone, recs, rel, rtype):
    full = zone if rel == "@" else "%s.%s" % (rel, zone)
    rs = [r for r in recs if r["name"] == full and r["type"] == rtype]
    if not rs:
        return None
    return {"id": "%s/%s" % (rel, rtype), "name": rel, "type": rtype, "ttl": rs[0].get("ttl"),
            "records": [{"value": r["content"], "comment": ""} for r in rs], "zone": 1}


def _hetzner(h, method, path, q, body, state):
    def err(status, code):
        h._send(status, {"error": {"code": code, "message": code}})

    if h.headers.get("Authorization") != "Bearer " + state["key"]:
        return err(401, "unauthorized")
    zones = state["zones"]
    page = {"meta": {"pagination": {"page": 1, "per_page": 50, "next_page": None}}}
    m = re.match(r"^/actions/(\d+)$", path)
    if m:
        res = state.get("hz_actions", {}).get(m.group(1))
        if res is None:
            return err(404, "not_found")
        e = {"code": "invalid_input", "message": "x"} if res == "error" else None
        return h._send(200, {"action": {"id": int(m.group(1)), "status": res, "error": e}})
    if path == "/zones" and method == "GET":
        names = [q["name"][0]] if "name" in q else list(zones)
        return h._send(200, dict(page, zones=[{"id": i + 1, "name": n} for i, n in enumerate(names) if n in zones]))
    m = re.match(r"^/zones/([^/]+)/rrsets(?:/([^/]+)/([A-Z]+)(/actions/([a-z_]+))?)?$", path)
    if not m or m.group(1) not in zones:
        return err(404, "not_found")
    zone, recs = m.group(1), zones[m.group(1)]
    rel, rtype, action = m.group(2), m.group(3), m.group(5)
    if rel is None and method == "GET":
        types = q.get("type") or ["A", "AAAA"]
        seen, out = set(), []
        for r in recs:
            key = (r["name"], r["type"])
            if r["type"] in types and key not in seen:
                seen.add(key)
                rr = "@" if r["name"] == zone else r["name"][:-(len(zone) + 1)]
                out.append(_hz_rrset(zone, recs, rr, r["type"]))
        return h._send(200, dict(page, rrsets=out))
    if rel is None and method == "POST":
        full = zone if body["name"] == "@" else "%s.%s" % (body["name"], zone)
        if _hz_rrset(zone, recs, body["name"], body["type"]):
            return err(409, "uniqueness_error")
        _set(recs, full, body["type"], [x["value"] for x in body["records"]], body.get("ttl") or 3600)
        return h._send(201, {"rrset": _hz_rrset(zone, recs, body["name"], body["type"]), "action": _hz_action(state)})
    full = zone if rel == "@" else "%s.%s" % (rel, zone)
    cur = _hz_rrset(zone, recs, rel, rtype)
    if cur is None:
        return err(404, "not_found")
    if method == "GET" and not action:
        return h._send(200, {"rrset": cur})
    if method == "DELETE" and not action:
        _set(recs, full, rtype, [])
        return h._send(201, {"action": _hz_action(state, "success")})
    if method == "POST" and action == "set_records":
        _set(recs, full, rtype, [x["value"] for x in body["records"]], cur["ttl"])
        return h._send(201, {"action": _hz_action(state)})
    if method == "POST" and action == "change_ttl":
        if body.get("ttl") is None:
            return err(422, "invalid_input")
        for r in recs:
            if r["name"] == full and r["type"] == rtype:
                r["ttl"] = body["ttl"]
        return h._send(201, {"action": _hz_action(state)})
    return err(404, "not_found")


# --- deSEC ------------------------------------------------------------------------

def _desec(h, method, path, q, body, state):
    if h.headers.get("Authorization") != "Token " + state["key"]:
        return h._send(401, {"detail": "Invalid token."})
    zones = state["zones"]
    minimum = int(state.get("desec_min_ttl", 3600))
    if path == "/domains/" and method == "GET":
        names = list(zones)
        if "owns_qname" in q:
            z = _zone_of(zones, q["owns_qname"][0])
            names = [z] if z else []
        return h._send(200, [{"name": n, "minimum_ttl": minimum} for n in names])
    m = re.match(r"^/domains/([^/]+)/rrsets/(?:([^/]+)/([A-Z]+)/)?$", path)
    if not m or m.group(1) not in zones:
        return h._send(404, {"detail": "Not found."})
    d, recs = m.group(1), zones[m.group(1)]

    def rrset(sub, rtype):
        full = "%s.%s" % (sub, d) if sub else d
        rs = [r for r in recs if r["name"] == full and r["type"] == rtype]
        if not rs:
            return None
        return {"domain": d, "subname": sub, "name": full + ".", "type": rtype, "ttl": rs[0].get("ttl"),
                "records": [r["content"] for r in rs]}

    if m.group(2) is None and method == "GET":
        t = (q.get("type") or [None])[0]
        out, seen = [], set()
        for r in recs:
            if (t is None or r["type"] == t) and (r["name"], r["type"]) not in seen:
                seen.add((r["name"], r["type"]))
                out.append(rrset("" if r["name"] == d else r["name"][:-(len(d) + 1)], r["type"]))
        return h._send(200, out)
    if m.group(2) is None and method == "POST":
        if int(body.get("ttl") or 0) < minimum:
            return h._send(400, {"ttl": ["Ensure this value is greater than or equal to %d." % minimum]})
        if rrset(body["subname"], body["type"]):
            return h._send(400, {"non_field_errors": ["Another RRset with the same subdomain and type exists."]})
        full = "%s.%s" % (body["subname"], d) if body["subname"] else d
        _set(recs, full, body["type"], body["records"], body["ttl"])
        return h._send(201, rrset(body["subname"], body["type"]))
    sub = "" if m.group(2) == "@" else m.group(2)
    rtype = m.group(3)
    full = "%s.%s" % (sub, d) if sub else d
    cur = rrset(sub, rtype)
    if method == "GET":
        return h._send(200, cur) if cur else h._send(404, {"detail": "Not found."})
    if method == "PATCH":
        if cur is None:
            return h._send(404, {"detail": "Not found."})
        ttl = int(body.get("ttl", cur["ttl"]))
        if ttl < minimum:
            return h._send(400, {"ttl": ["too low"]})
        _set(recs, full, rtype, body.get("records", cur["records"]), ttl)
        return h._send(200, rrset(sub, rtype))
    if method == "DELETE":
        _set(recs, full, rtype, [])
        return h._send(204)
    return h._send(405, {"detail": "Method not allowed."})


# --- Update-only services ---------------------------------------------------------

def _split(addrs):
    v4, v6 = [], []
    for a in addrs:
        try:
            (v6 if ipaddress.ip_address(a).version == 6 else v4).append(a)
        except ValueError:
            pass
    return v4, v6


def _dyndns2(h, q, state):
    want = "Basic " + base64.b64encode(("%s:%s" % (state.get("dyn_user", "u"), state["key"])).encode()).decode()
    if h.headers.get("Authorization") != want:
        return h._send(200, "badauth", "text/plain")
    if "AdvancedDNS/" not in (h.headers.get("User-Agent") or ""):
        return h._send(200, "badagent", "text/plain")
    name = (q.get("hostname") or [""])[0]
    zone = _zone_of(state["zones"], name)
    if not zone:
        return h._send(200, "nohost", "text/plain")
    recs = state["zones"][zone]
    myip = (q.get("myip") or [""])[0]
    v4, v6 = _split(myip.split(",")) if myip and myip != "no" else ([], [])
    myipv6 = (q.get("myipv6") or [""])[0]
    if myipv6 and myipv6 != "no":
        v6 = [myipv6]
    if not myip or (not v4 and state.get("dyn_autofill") and myip != "no"):
        v4 = [state.get("dyn_source4", "198.51.100.99")]
    if v4:
        _set(recs, name, "A", v4[:1])
    if v6:
        _set(recs, name, "AAAA", v6[:1])
    return h._send(200, "good %s" % ",".join(v4[:1] + v6[:1]), "text/plain")


def _duck(h, q, state):
    if (q.get("token") or [""])[0] != state["key"]:
        return h._send(200, "KO", "text/plain")
    name = (q.get("domains") or [""])[0] + ".duckdns.org"
    recs = state["zones"].setdefault("duckdns.org", [])
    ip = (q.get("ip") or [""])[0]
    ipv6 = (q.get("ipv6") or [""])[0]
    if not ip and not ipv6:
        ip = state.get("dyn_source4", "198.51.100.99")  # autodetection (IPv4 only)
    if ip:
        _set(recs, name, "A" if ":" not in ip else "AAAA", [ip])
    if ipv6:
        _set(recs, name, "AAAA", [ipv6])
    return h._send(200, "OK\n%s\n%s\nUPDATED" % (ip, ipv6), "text/plain")


def _dynv6(h, q, state):
    if (q.get("token") or [""])[0] != state["key"]:
        return h._send(401, "invalid authentication token", "text/plain")
    name = (q.get("zone") or [""])[0]
    if name not in state["zones"]:
        return h._send(404, "zone not found", "text/plain")
    recs = state["zones"][name]
    v4 = (q.get("ipv4") or [""])[0]
    v6 = (q.get("ipv6") or [""])[0]
    if v4 == "-":
        _set(recs, name, "A", [])
    elif v4:
        _set(recs, name, "A", [v4])
    if v6:
        _set(recs, name, "AAAA", [v6.split("/")[0]])
    return h._send(200, "addresses updated", "text/plain")
