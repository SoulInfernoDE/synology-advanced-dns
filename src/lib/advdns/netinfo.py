"""Address detection.

IPv6: the NAS's own global address, read from /proc/net/if_inet6 (no router,
no outside service involved).

IPv4: the address the internet sees (asked over IPv4 from echo services) is
compared with the WAN address the router reports over UPnP IGD. On DS-Lite
and carrier-grade NAT lines the router has no own public IPv4 (empty, a
192.0.0.0/29 DS-Lite address or 100.64.0.0/10), so the address the echo
services see belongs to the carrier and is shared: nothing gets in over it.
"""

import ipaddress
import re
import socket
import time
import xml.etree.ElementTree as ET

from . import http

IF_INET6 = "/proc/net/if_inet6"
IPV6_ROUTE = "/proc/net/ipv6_route"

# Flags in /proc/net/if_inet6 (low byte of the kernel's IFA_F_* flags).
F_TEMPORARY = 0x01
F_DADFAILED = 0x08
F_DEPRECATED = 0x20
F_TENTATIVE = 0x40
F_PERMANENT = 0x80

# Interfaces that never carry the NAS's own LAN address.
_SKIP_IFACE = re.compile(r"^(lo|docker\d*|veth.*|br-[0-9a-f]+|tun\d*|tap\d*|sit\d*|ip6tnl\d*|wg\d*|dummy\d*)$")

_DSLITE = ipaddress.ip_network("192.0.0.0/29")
_SHARED = ipaddress.ip_network("100.64.0.0/10")
_GUA = ipaddress.ip_network("2000::/3")


# --- IPv6 ---------------------------------------------------------------------

def read_if_inet6(path=IF_INET6):
    """All IPv6 addresses of the NAS as dicts (addr, iface, plen, scope, flags)."""
    out = []
    try:
        with open(path, encoding="ascii") as f:
            for line in f:
                p = line.split()
                if len(p) != 6 or len(p[0]) != 32:
                    continue
                try:
                    addr = ipaddress.IPv6Address(int(p[0], 16))
                    out.append({"addr": addr, "iface": p[5], "plen": int(p[2], 16),
                                "scope": int(p[3], 16), "flags": int(p[4], 16)})
                except ValueError:
                    continue
    except OSError:
        pass
    return out


def default_route_ifaces(path=IPV6_ROUTE):
    """Interfaces that carry an IPv6 default route (::/0)."""
    res = set()
    try:
        with open(path, encoding="ascii") as f:
            for line in f:
                p = line.split()
                if len(p) == 10 and p[0] == "0" * 32 and p[1] == "00" and p[9] != "lo":
                    res.add(p[9])
    except OSError:
        pass
    return res


def usable_ipv6(a):
    """Global unicast, not temporary (privacy), deprecated or tentative."""
    ad = a["addr"]
    if ad not in _GUA or ad.is_multicast or not ad.is_global:
        return False
    if a["flags"] & (F_TEMPORARY | F_DADFAILED | F_DEPRECATED | F_TENTATIVE):
        return False
    return not _SKIP_IFACE.match(a["iface"]) or False


def is_eui64(addr):
    b = addr.packed
    return b[11] == 0xFF and b[12] == 0xFE


def parse_iid(text):
    """Interface identifier '::211:32ff:fe12:3456' -> int (lower 64 bits) or None."""
    try:
        v = int(ipaddress.IPv6Address(text.strip()))
    except (ValueError, AttributeError):
        return None
    if v == 0 or v >> 64:
        return None
    return v


def pick_ipv6(addrs, source="auto", iface="", iid="", prefer=None, routes=None):
    """Choose the address for an AAAA record.

    Returns (address string or None, reason code). Among the usable addresses
    the one on an interface with a default route wins, then the address that
    is already published (no flapping between two valid addresses), then
    stable addresses (EUI-64 or static) before others."""
    cands = [a for a in addrs if usable_ipv6(a)] if source == "auto" else \
        [a for a in addrs if a["iface"] == iface and usable_ipv6(dict(a, iface="x"))]
    if not cands:
        return None, ("no_ipv6_on_iface" if source == "iface" else "no_global_ipv6")
    routes = routes if routes is not None else set()

    def rank(a):
        return (
            0 if a["iface"] in routes else 1,
            0 if prefer and str(a["addr"]) == prefer else 1,
            0 if (a["flags"] & F_PERMANENT or is_eui64(a["addr"])) else 1,
            0 if a["plen"] == 64 else 1,
            int(a["addr"]),
        )

    best = sorted(cands, key=rank)[0]
    addr = best["addr"]
    if iid:
        v = parse_iid(iid)
        if v is None:
            return None, "invalid_iid"
        if best["plen"] > 64:
            return None, "prefix_too_long"
        addr = ipaddress.IPv6Address((int(addr) >> 64 << 64) | v)
    return str(addr), "ok"


def list_ipv6_choices(addrs=None):
    """Interfaces and usable addresses, for the UI."""
    addrs = read_if_inet6() if addrs is None else addrs
    return [{"iface": a["iface"], "addr": str(a["addr"]), "plen": a["plen"],
             "eui64": is_eui64(a["addr"]), "static": bool(a["flags"] & F_PERMANENT)}
            for a in addrs if usable_ipv6(dict(a, iface="x"))]


# --- Echo services ------------------------------------------------------------

def echo(urls, family, timeout=8, want=2):
    """Ask echo services for our public address over one address family.

    Returns {"addr": str|None, "agree": bool, "answers": [[url, addr|error]]}.
    Stops after `want` answers. Two different answers -> agree False."""
    answers, found = [], []
    for u in urls:
        if len(found) >= want:
            break
        try:
            r = http.request("GET", u, timeout=timeout, family=family,
                             headers={"Accept": "text/plain"})
            if r.status != 200:
                answers.append([u, "http_%d" % r.status])
                continue
            txt = r.text().strip()[:64]
            ip = ipaddress.ip_address(txt)
            if (family == socket.AF_INET) != (ip.version == 4):
                answers.append([u, "wrong_family"])
                continue
            found.append(str(ip))
            answers.append([u, str(ip)])
        except http.HttpError:
            answers.append([u, "unreachable"])
        except ValueError:
            answers.append([u, "bad_answer"])
    agree = len(set(found)) <= 1
    return {"addr": found[0] if found and agree else None, "agree": agree, "answers": answers}


# --- UPnP IGD -----------------------------------------------------------------

_SSDP = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
         "MX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n").encode()
_NS = "{urn:schemas-upnp-org:device-1-0}"


def ssdp_discover(timeout=3.0):
    """Description URLs of Internet gateway devices in the LAN."""
    locs = []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(0.5)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.sendto(_SSDP, ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, _ = s.recvfrom(4096)
            except socket.timeout:
                continue
            m = re.search(rb"(?im)^location:\s*(http://\S+)", data)
            if m:
                loc = m.group(1).decode("ascii", "replace")
                if loc not in locs:
                    locs.append(loc)
            if locs:
                break
    except OSError:
        pass
    finally:
        s.close()
    return locs


def _soap(control, service, action, timeout=5):
    body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
            's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
            '<u:%s xmlns:u="%s"/></s:Body></s:Envelope>' % (action, service)).encode()
    r = http.request("POST", control, body=body, timeout=timeout, headers={
        "Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": '"%s#%s"' % (service, action)})
    if r.status != 200:
        raise http.HttpError("soap http %d" % r.status)
    return ET.fromstring(r.body)


def upnp_wan(location, timeout=5):
    """Ask the gateway at `location` for its WAN IPv4 address.

    Returns {"ok": True, "wan": "<addr or empty>", "status": "Connected"} or
    {"ok": False, "error": code}."""
    try:
        r = http.request("GET", location, timeout=timeout)
        if r.status != 200:
            return {"ok": False, "error": "upnp_http"}
        root = ET.fromstring(r.body)
    except (http.HttpError, ET.ParseError):
        return {"ok": False, "error": "upnp_unreachable"}
    m = re.match(r"(https?://[^/]+)", location)
    base = m.group(1) if m else ""
    dslite = dslite_status(root, base, timeout)
    for sv in root.iter(_NS + "service"):
        st = (sv.findtext(_NS + "serviceType") or "").strip()
        cu = (sv.findtext(_NS + "controlURL") or "").strip()
        if not re.search(r":WAN(IP|PPP)Connection:\d$", st) or not cu:
            continue
        control = cu if cu.startswith("http") else base + ("" if cu.startswith("/") else "/") + cu
        try:
            res = _soap(control, st, "GetExternalIPAddress", timeout)
            wan = ""
            for el in res.iter():
                if el.tag.endswith("NewExternalIPAddress"):
                    wan = (el.text or "").strip()
            status = ""
            try:
                for el in _soap(control, st, "GetStatusInfo", timeout).iter():
                    if el.tag.endswith("NewConnectionStatus"):
                        status = (el.text or "").strip()
            except (http.HttpError, ET.ParseError):
                pass
            res = {"ok": True, "wan": wan, "status": status}
            if dslite is not None:
                res["dslite"] = dslite
            return res
        except (http.HttpError, ET.ParseError):
            continue
    return {"ok": False, "error": "upnp_no_wan_service"}


def dslite_status(root, base, timeout=5):
    """FRITZ!Box: X_AVM_DE_GetDsliteStatus of WANCommonInterfaceConfig (no
    login needed). True: the box reaches the internet over a DS-Lite tunnel;
    None: not offered (other routers) or no answer."""
    for sv in root.iter(_NS + "service"):
        st = (sv.findtext(_NS + "serviceType") or "").strip()
        cu = (sv.findtext(_NS + "controlURL") or "").strip()
        if not re.search(r":WANCommonInterfaceConfig:\d$", st) or not cu:
            continue
        control = cu if cu.startswith("http") else base + ("" if cu.startswith("/") else "/") + cu
        try:
            for el in _soap(control, st, "X_AVM_DE_GetDsliteStatus", timeout).iter():
                if el.tag.endswith("NewX_AVM_DE_DsliteStatus"):
                    return (el.text or "").strip() == "1"
        except (http.HttpError, ET.ParseError):
            return None
    return None


def router_wan(settings, cached_location=None):
    """WAN IPv4 of the router, or an error. Also returns the location used."""
    if not settings.get("upnp"):
        return {"ok": False, "error": "upnp_off"}, None
    tried = []
    for loc in [settings.get("upnp_url") or None, cached_location]:
        if loc and loc not in tried:
            tried.append(loc)
            res = upnp_wan(loc)
            if res["ok"]:
                return res, loc
    if settings.get("upnp_url"):
        return {"ok": False, "error": "upnp_unreachable"}, None
    for loc in ssdp_discover():
        if loc in tried:
            continue
        res = upnp_wan(loc)
        if res["ok"]:
            return res, loc
    return {"ok": False, "error": "upnp_not_found"}, None


# --- IPv4 verdict -------------------------------------------------------------

def classify_ipv4(mode, outside, router, ipv6_works):
    """Decide whether the public IPv4 can be published.

    outside: echo() result for IPv4; router: router_wan() result.
    Returns (verdict, reason): verdict is "reachable", "unreachable" or
    "unknown". Only "reachable" publishes an A record; only "unreachable"
    may delete one."""
    addr = outside.get("addr")
    if mode == "unreachable":
        return "unreachable", "manual"
    if mode == "reachable":
        if addr and ipaddress.ip_address(addr).is_global:
            return "reachable", "manual"
        return "unknown", "no_public_ipv4"
    if not outside.get("agree", True):
        return "unknown", "echo_mismatch"
    if not addr:
        # No IPv4 to the internet at all while IPv6 works: IPv6-only line.
        return ("unreachable", "no_ipv4") if ipv6_works else ("unknown", "offline")
    if not ipaddress.ip_address(addr).is_global:
        return "unreachable", "outside_not_public"
    if not router.get("ok"):
        return "unknown", "no_router_info"
    if router.get("status") not in ("", "Connected"):
        return "unknown", "router_disconnected"
    if router.get("dslite") is True:
        # The router itself says so (FRITZ!Box): DS-Lite tunnel, no own IPv4.
        return "unreachable", "router_dslite_tunnel"
    wan = router.get("wan") or ""
    try:
        w = ipaddress.ip_address(wan) if wan else None
    except ValueError:
        w = None
    if w is None or w.version != 4 or int(w) == 0:
        # Connected, but the router itself has no IPv4 on its WAN side: DS-Lite.
        return "unreachable", "router_no_ipv4"
    if w in _DSLITE:
        return "unreachable", "router_dslite"
    if w in _SHARED or not w.is_global:
        return "unreachable", "router_cgnat"
    if str(w) == addr:
        return "reachable", "router_match"
    # The router has a public address, but our traffic leaves elsewhere
    # (VPN, proxy, second line): do not guess.
    return "unknown", "router_mismatch"
