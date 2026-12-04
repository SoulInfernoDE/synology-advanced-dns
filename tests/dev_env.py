#!/usr/bin/env python3
"""Development environment for the web UI (never for production).

Starts tests/mock_server.py (IONOS API, echo services, UPnP router), prepares
a data directory in .dev/var that points Advanced DNS at the mock, and serves
src/ui on http://127.0.0.1:<port> with api.cgi run like DSM runs it.
DSM authentication is replaced by tests/fake_authenticate.cgi.

  python3 tests/dev_env.py [port]          (default 8098)

The mock state can be changed at http://127.0.0.1:<mock port>/_mock, e.g.
{"rebind": true} makes the mock router hide the addresses (DNS rebind).
"""

import json
import os
import shutil
import socket
import subprocess
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
UI = os.path.join(ROOT, "src", "ui")
VAR = os.path.join(ROOT, ".dev", "var")
sys.path.insert(0, HERE)
import mock_fritz  # noqa: E402
import mock_server  # noqa: E402

NAS6 = "2a02810812345600021132fffe123456"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def prepare(mock_port):
    shutil.rmtree(os.path.dirname(VAR), ignore_errors=True)
    os.makedirs(os.path.join(VAR, "secrets"), mode=0o700)
    base = "http://127.0.0.1:%d" % mock_port
    with open(os.path.join(VAR, "if_inet6"), "w") as f:
        f.write("00000000000000000000000000000001 01 80 10 80       lo\n%s 02 40 00 00     eth0\n" % NAS6)
    with open(os.path.join(VAR, "ipv6_route"), "w") as f:
        f.write("%s 00 %s 00 fe80000000000000000000000000000100000400 00000000 00000000 00000003 eth0\n"
                % ("0" * 32, "0" * 32))
    with open(os.path.join(VAR, "dev.json"), "w") as f:
        json.dump({"ionos_api": base + "/dns", "if_inet6": os.path.join(VAR, "if_inet6"),
                   "ipv6_route": os.path.join(VAR, "ipv6_route"), "allow_http": True, "streak_gap": 0}, f)
    with open(os.path.join(VAR, "config.json"), "w") as f:
        json.dump({"settings": {"ipv4_echo": [base + "/echo/ipv4"],
                                "ipv6_echo": ["http://[::1]:%d/echo/ipv6" % mock_port],
                                "upnp_url": base + "/igd/desc.xml", "notify": False}}, f)
    with open(os.path.join(VAR, "group"), "w") as f:
        f.write("administrators:x:101:admin\n")


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=UI, **kw)

    def log_message(self, *a):
        pass

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_POST(self):
        if self.path.split("?")[0] != "/api.cgi":
            self.send_error(404)
            return
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        env = dict(os.environ)
        env.update({"REQUEST_METHOD": "POST", "CONTENT_LENGTH": str(n), "QUERY_STRING": "",
                    "HTTP_X_ADVDNS": self.headers.get("X-ADVDNS", ""),
                    "HTTP_X_SYNO_TOKEN": self.headers.get("X-SYNO-TOKEN", "") or "dev"})
        out = subprocess.run([sys.executable, "-IB", os.path.join(UI, "api.cgi")], input=body, env=env,
                             capture_output=True).stdout
        head, _, payload = out.partition(b"\r\n\r\n")
        status, headers = 200, []
        for line in head.decode().split("\r\n"):
            k, _, v = line.partition(":")
            if k.lower() == "status":
                status = int(v.strip().split()[0])
            elif k:
                headers.append((k, v.strip()))
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8098
    mock_port = free_port()
    mock_server.serve("::", mock_port)
    mock_server.STATE.update({"key": "pub.devkey", "echo4": "80.187.10.20", "echo6": "2a02:8108:1234:5600::99",
                              "zones": {"example.com": [
                                  {"id": "a1", "name": "git.example.com", "type": "A", "content": "80.187.10.20",
                                   "ttl": 60, "prio": 0, "disabled": False}],
                                  "example.org": [
                                      {"id": "c4", "name": "control.example.org", "type": "A", "content": "198.51.100.53",
                                       "ttl": 60, "prio": 0, "disabled": False},
                                      {"id": "c6", "name": "control.example.org", "type": "AAAA",
                                       "content": "2a02:8108:ffff::53", "ttl": 60, "prio": 0, "disabled": False}]},
                              "rebind_skip": ["control.example.org"]})
    dns_local = mock_server.serve_dns("local")
    dns_public = mock_server.serve_dns("public")
    prepare(mock_port)
    dev = os.path.join(VAR, "dev.json")
    with open(dev) as f:
        d = json.load(f)
    fritz_srv = mock_fritz.serve()
    fb = "http://127.0.0.1:%d" % fritz_srv.server_address[1]
    d.update({"local_resolver": "127.0.0.1:%d" % dns_local, "public_resolver": "127.0.0.1:%d" % dns_public,
              "dns_control": "control.example.org", "fritz_tr064": fb, "fritz_web": fb,
              "nas_ipv4": mock_fritz.STATE["devices"][0]["localIpv4"]})
    with open(dev, "w") as f:
        json.dump(d, f)
    rt = os.path.join(ROOT, ".dev", "rt")
    os.makedirs(rt, mode=0o700, exist_ok=True)
    os.environ.update({"ADVDNS_VAR": VAR, "ADVDNS_PKG": "AdvancedDNS", "ADVDNS_RUNTIME": rt,
                       "ADVDNS_AUTH_CGI": os.path.join(HERE, "fake_authenticate.cgi"),
                       "ADVDNS_GROUP_FILE": os.path.join(VAR, "group")})
    print("UI on http://127.0.0.1:%d  mock on http://127.0.0.1:%d/_mock  (API key: pub.devkey; FRITZ!Box: "
          "nasadmin / fritz-test-pass at %s, confirmations come after 2 polls)" % (port, mock_port, fb), flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
