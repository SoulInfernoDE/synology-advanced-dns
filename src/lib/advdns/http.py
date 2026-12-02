"""Small HTTP client on top of the standard library.

Credentials are passed in request headers inside this process only. They
never appear on a command line (no curl), so other users cannot read them
from the process list, and they are never written to a log.
"""

import http.client
import json
import socket
import ssl
import urllib.parse

USER_AGENT = "AdvancedDNS"
MAX_BODY = 4 * 1024 * 1024


class HttpError(Exception):
    """Transport problem (DNS, connect, TLS, timeout)."""


class Response:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8") or "null")
        except ValueError:
            return None

    def text(self):
        return self.body.decode("utf-8", "replace")


def _connect(host, port, family, timeout):
    """TCP connection to host:port over the given address family only."""
    err = None
    try:
        infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise HttpError("dns: %s" % e)
    for af, st, proto, _, addr in infos:
        s = socket.socket(af, st, proto)
        s.settimeout(timeout)
        try:
            s.connect(addr)
            return s
        except OSError as e:
            err = e
            s.close()
    raise HttpError("connect: %s" % (err or "no address"))


class _HTTPConn(http.client.HTTPConnection):
    family = socket.AF_UNSPEC

    def connect(self):
        self.sock = _connect(self.host, self.port, self.family, self.timeout)


class _HTTPSConn(http.client.HTTPSConnection):
    family = socket.AF_UNSPEC

    def connect(self):
        sock = _connect(self.host, self.port, self.family, self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def request(method, url, headers=None, body=None, timeout=20, family=socket.AF_UNSPEC):
    """Send one request. family=AF_INET/AF_INET6 forces IPv4/IPv6.
    Returns a Response; raises HttpError on transport errors."""
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise HttpError("bad url")
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json, text/plain, */*", "Connection": "close"}
    hdrs.update(headers or {})
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    if u.scheme == "https":
        conn = _HTTPSConn(u.hostname, u.port or 443, timeout=timeout, context=ssl.create_default_context())
    else:
        conn = _HTTPConn(u.hostname, u.port or 80, timeout=timeout)
    conn.family = family
    try:
        conn.request(method, path, body=data, headers=hdrs)
        r = conn.getresponse()
        raw = r.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            raise HttpError("response too large")
        return Response(r.status, {k.lower(): v for k, v in r.getheaders()}, raw)
    except (OSError, http.client.HTTPException, ssl.SSLError) as e:
        raise HttpError("%s: %s" % (type(e).__name__, e))
    finally:
        conn.close()
