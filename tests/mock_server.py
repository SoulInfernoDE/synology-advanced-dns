#!/usr/bin/env python3
"""Test double for everything Advanced DNS talks to:

  /dns/v1/...            IONOS DNS API (the endpoints Advanced DNS uses)
  /echo/ipv4, /echo/ipv6 echo services (return the configured addresses)
  /igd/desc.xml          UPnP IGD description, /igd/control SOAP endpoint
  /_mock                 GET: whole state as JSON; POST: merge JSON into it
                         ({"zones":..., "echo4":..., "echo6":..., "wan":...,
                           "fail":{"<METHOD> <path prefix>": status}, "key":...,
                           "rebind": true/false, "rebind_skip": [names],
                           "aaaa_filter": true/false})
  serve_dns(role, ...)   UDP DNS answering from the zones; role "local"
                         plays the router and, with "rebind": true, answers
                         A/AAAA without data (DNS rebind protection)

Usage: mock_server.py [--host 127.0.0.1] [--port 8053] [--dns-local P] [--dns-public P]
Only for tests; never expose it to a network you do not control.
"""

import argparse
import ipaddress
import json
import re
import socket
import struct
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import mock_providers

LOCK = threading.Lock()
STATE = {
    "key": "pub.secret",
    "zones": {"example.com": [], "example.org": []},
    "ids": {},
    "echo4": "203.0.113.7",
    "echo6": "2a02:8108:1234:5600::1",
    "wan": "",
    "wan_status": "Connected",
    "fail": {},
    "fail_headers": {},
    "calls": [],
    "rebind": False,
    "dslite": None,
}


def zone_id(name):
    return STATE["ids"].setdefault(name, str(uuid.uuid5(uuid.NAMESPACE_DNS, name)))


def zone_by_id(zid):
    for n in STATE["zones"]:
        if zone_id(n) == zid:
            return n
    return None


def rec_out(zone, r):
    d = dict(r)
    d["rootName"] = zone
    d.setdefault("changeDate", "2026-12-02T00:00:00.000Z")
    return d


DESC = """<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<serviceList><service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType><controlURL>/igd/common</controlURL></service></serviceList>
<deviceList><device><deviceList><device><serviceList>
<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/igd/control</controlURL></service>
</serviceList></device></deviceList></device></deviceList></device></root>"""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body=None, ctype="application/json", headers=None):
        data = b"" if body is None else (body if isinstance(body, bytes) else
                                         (body.encode() if isinstance(body, str) else json.dumps(body).encode()))
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        return raw

    def _handle(self, method):
        u = urlsplit(self.path)
        raw = self._body()
        with LOCK:
            if u.path == "/_mock":
                if method == "POST":
                    STATE.update(json.loads(raw or b"{}"))
                return self._send(200, STATE)
            for k, st in STATE["fail"].items():
                m, prefix = k.split(" ", 1)
                if m == method and u.path.startswith(prefix):
                    STATE["calls"].append("FAILED %s %s" % (method, u.path))
                    return self._send(st, [{"code": "MOCK_FAILURE"}], headers=STATE.get("fail_headers"))
            if u.path == "/echo/ipv4":
                return self._send(200, STATE["echo4"] or "", "text/plain")
            if u.path == "/echo/ipv6":
                return self._send(200, STATE["echo6"] or "", "text/plain")
            if u.path == "/igd/desc.xml":
                return self._send(200, DESC, "text/xml")
            if u.path == "/igd/common":
                act = self.headers.get("SOAPAction", "").strip('"').split("#")[-1]
                if act != "X_AVM_DE_GetDsliteStatus" or STATE.get("dslite") is None:
                    return self._send(500, "")
                return self._send(200, '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
                                       '<s:Body><u:%sResponse xmlns:u="urn:x"><NewX_AVM_DE_DsliteStatus>%s'
                                       '</NewX_AVM_DE_DsliteStatus></u:%sResponse></s:Body></s:Envelope>'
                                  % (act, "1" if STATE["dslite"] else "0", act), "text/xml")
            if u.path == "/igd/control":
                act = self.headers.get("SOAPAction", "").strip('"').split("#")[-1]
                if act == "GetExternalIPAddress":
                    inner = "<NewExternalIPAddress>%s</NewExternalIPAddress>" % STATE["wan"]
                elif act == "GetStatusInfo":
                    inner = "<NewConnectionStatus>%s</NewConnectionStatus>" % STATE["wan_status"]
                else:
                    return self._send(500, "")
                return self._send(200, '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
                                       '<s:Body><u:%sResponse xmlns:u="urn:x">%s</u:%sResponse></s:Body></s:Envelope>'
                                  % (act, inner, act), "text/xml")
            if mock_providers.handle(self, method, u, raw, STATE):
                return None
            if not u.path.startswith("/dns/v1/"):
                return self._send(404, [{"code": "NOT_FOUND"}])
            if self.headers.get("X-API-Key") != STATE["key"]:
                return self._send(401, [{"code": "UNAUTHORIZED", "message": "The customer is not authorized to do this operation."}])
            STATE["calls"].append("%s %s" % (method, u.path))
            path = u.path[len("/dns"):]
            q = parse_qs(u.query)
            if path == "/v1/zones" and method == "GET":
                return self._send(200, [{"name": n, "id": zone_id(n), "type": "NATIVE"} for n in STATE["zones"]])
            m = re.match(r"^/v1/zones/([^/]+)(/records(?:/([^/]+))?)?$", path)
            if not m:
                return self._send(404, [{"code": "NOT_FOUND"}])
            zone = zone_by_id(m.group(1))
            if zone is None:
                return self._send(404, [{"code": "ZONE_NOT_FOUND"}])
            recs = STATE["zones"][zone]
            rid = m.group(3)
            body = json.loads(raw) if raw else None
            if m.group(2) is None:
                if method == "GET":
                    out = recs
                    if "recordName" in q:
                        out = [r for r in out if r["name"] == q["recordName"][0]]
                    if "recordType" in q:
                        types = q["recordType"][0].split(",")
                        out = [r for r in out if r["type"] in types]
                    return self._send(200, {"id": m.group(1), "name": zone, "type": "NATIVE",
                                            "records": [rec_out(zone, r) for r in out]})
                if method == "PATCH":
                    for nr in body:
                        recs[:] = [r for r in recs if not (r["name"] == nr["name"] and r["type"] == nr["type"])]
                    for nr in body:
                        recs.append(dict(nr, id=str(uuid.uuid4())))
                    return self._send(200)
                return self._send(405)
            if rid is None and method == "POST":
                created = []
                for nr in body:
                    r = dict({"prio": 0, "disabled": False}, **nr)
                    r["id"] = str(uuid.uuid4())
                    recs.append(r)
                    created.append(rec_out(zone, r))
                return self._send(201, created)
            rec = next((r for r in recs if r["id"] == rid), None)
            if rec is None:
                return self._send(404, [{"code": "RECORD_NOT_FOUND", "message": "Record does not exist."}])
            if method == "GET":
                return self._send(200, rec_out(zone, rec))
            if method == "PUT":
                rec.update({k: body[k] for k in ("content", "ttl", "prio", "disabled") if k in body})
                return self._send(200, rec_out(zone, rec))
            if method == "DELETE":
                recs.remove(rec)
                return self._send(200)
            return self._send(405)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")

    def do_PATCH(self):
        self._handle("PATCH")

    def do_DELETE(self):
        self._handle("DELETE")


def dns_answer(query, role):
    """Answer one DNS query (bytes) from the zone records."""
    qid, _flags, qd = struct.unpack(">HHH", query[:6])
    pos, labels = 12, []
    while query[pos]:
        labels.append(query[pos + 1:pos + 1 + query[pos]].decode())
        pos += 1 + query[pos]
    qtype = struct.unpack(">H", query[pos + 1:pos + 3])[0]
    question = query[12:pos + 5]
    name = ".".join(labels).lower()
    with LOCK:
        recs = [r for z in STATE["zones"].values() for r in z if r["name"] == name and not r.get("disabled")]
        hide = role == "local" and STATE.get("rebind") and name not in STATE.get("rebind_skip", [])
        hide = hide or (role == "local" and STATE.get("aaaa_filter") and qtype == 28)
    if not recs:
        return struct.pack(">HHHHHH", qid, 0x8183, 1, 0, 0, 0) + question
    tname = {1: "A", 28: "AAAA"}.get(qtype)
    answers = b""
    count = 0
    for r in recs:
        if r["type"] != tname or hide:
            continue
        rdata = ipaddress.ip_address(r["content"]).packed
        answers += b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, int(r.get("ttl", 60)), len(rdata)) + rdata
        count += 1
    return struct.pack(">HHHHHH", qid, 0x8180, 1, count, 0, 0) + question + answers


def serve_dns(role, host="127.0.0.1", port=0):
    """UDP DNS server in a thread; returns its port."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((host, port))

    def loop():
        while True:
            data, addr = s.recvfrom(512)
            try:
                s.sendto(dns_answer(data, role), addr)
            except (IndexError, struct.error, ValueError):
                pass

    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


class DualStackServer(ThreadingHTTPServer):
    """Listens on "::" for IPv6 and IPv4 at once."""
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        ThreadingHTTPServer.server_bind(self)


def make_server(host, port):
    if ":" in host:
        return DualStackServer((host, port), H)
    return ThreadingHTTPServer((host, port), H)


def serve(host="127.0.0.1", port=8053):
    srv = make_server(host, port)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8053)
    ap.add_argument("--dns-local", type=int, default=0, help="UDP port of the mock router resolver")
    ap.add_argument("--dns-public", type=int, default=0, help="UDP port of the mock public resolver")
    a = ap.parse_args()
    if a.dns_local:
        serve_dns("local", a.host, a.dns_local)
    if a.dns_public:
        serve_dns("public", a.host, a.dns_public)
    print("mock on http://%s:%d" % (a.host, a.port), flush=True)
    make_server(a.host, a.port).serve_forever()
