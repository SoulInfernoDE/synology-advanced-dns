"""RFC 2136 dynamic updates with TSIG (RFC 8945) for your own name server
(BIND, Knot, PowerDNS, ...).

The account holds the server (host or address, optional :port), the TSIG key
name and algorithm (hmac-sha256 or hmac-sha512) and the base64 secret. The
zone is found by asking the server for the SOA of the name and its parents.

Reading asks the server itself (it is authoritative). An update replaces the
whole RRset of a name and type in one signed message:
    delete RRset (class ANY) + add record (class IN)
Removing an A record deletes its RRset. Every answer must carry a valid TSIG
signature; anything else counts as a failed update.
"""

import base64
import hashlib
import hmac
import ipaddress
import os
import socket
import struct
import time

from .. import dnsq
from . import Provider, ProviderError, Record

ALGORITHMS = {"hmac-sha256": hashlib.sha256, "hmac-sha512": hashlib.sha512}
T_SOA, T_TSIG, C_IN, C_ANY = 6, 250, 1, 255
TYPES = {"A": 1, "AAAA": 28}
FUDGE = 300
RCODES = {1: "formerr", 2: "servfail", 3: "nxdomain", 4: "notimp", 5: "refused", 6: "yxdomain",
          7: "yxrrset", 8: "nxrrset", 9: "notauth", 10: "notzone"}
TSIG_ERRORS = {16: "badsig", 17: "badkey", 18: "badtime"}


def wire_name(name):
    """Uncompressed, lower-case wire format (canonical, as TSIG wants it)."""
    out = b""
    for label in name.lower().rstrip(".").split("."):
        if label:
            b = label.encode("idna")
            if len(b) > 63:
                raise ProviderError("invalid_name", retry=False)
            out += bytes([len(b)]) + b
    return out + b"\0"


def _rr(name, rtype, rclass, ttl, rdata):
    return wire_name(name) + struct.pack(">HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def tsig_vars(key, alg, now, error=0, other=b""):
    return (wire_name(key) + struct.pack(">HI", C_ANY, 0) + wire_name(alg)
            + struct.pack(">HIH", now >> 32, now & 0xFFFFFFFF, FUDGE) + struct.pack(">HH", error, len(other)) + other)


def sign(msg, key, alg, secret, now=None, prior_mac=b""):
    """Append a TSIG record to `msg`; returns (signed message, MAC)."""
    now = int(time.time()) if now is None else now
    qid = msg[:2]
    data = (struct.pack(">H", len(prior_mac)) + prior_mac if prior_mac else b"") + msg + tsig_vars(key, alg, now)
    mac = hmac.new(secret, data, ALGORITHMS[alg]).digest()
    rdata = (wire_name(alg) + struct.pack(">HIH", now >> 32, now & 0xFFFFFFFF, FUDGE)
             + struct.pack(">H", len(mac)) + mac + qid + struct.pack(">HH", 0, 0))
    ar = struct.unpack(">H", msg[10:12])[0] + 1
    return msg[:10] + struct.pack(">H", ar) + msg[12:] + _rr(key, T_TSIG, C_ANY, 0, rdata), mac


def verify(resp, key, alg, secret, request_mac):
    """Check the TSIG of an answer. Returns the TSIG error code (0 = ok);
    raises ProviderError when the signature is missing or wrong."""
    _, _, qd, an, ns, ar = struct.unpack(">HHHHHH", resp[:12])
    if ar < 1:
        raise ProviderError("tsig_missing", retry=False)
    pos = 12
    for _ in range(qd):
        pos = dnsq._skip_name(resp, pos) + 4
    for _ in range(an + ns + ar - 1):
        pos = dnsq._skip_name(resp, pos)
        pos += 10 + struct.unpack(">H", resp[pos + 8:pos + 10])[0]
    tsig_start = pos
    rname, pos = dnsq._read_name(resp, pos)
    rtype, _, _, rdlen = struct.unpack(">HHIH", resp[pos:pos + 10])
    pos += 10
    if rtype != T_TSIG or rname.lower().rstrip(".") != key.lower().rstrip("."):
        raise ProviderError("tsig_missing", retry=False)
    ralg, p = dnsq._read_name(resp, pos)
    hi, lo, fudge, maclen = struct.unpack(">HIHH", resp[p:p + 10])
    mac = resp[p + 10:p + 10 + maclen]
    orig_id, error, olen = struct.unpack(">HHH", resp[p + 10 + maclen:p + 16 + maclen])
    other = resp[p + 16 + maclen:p + 16 + maclen + olen]
    if error and not mac:
        return error  # BADSIG/BADKEY answers carry no MAC
    body = struct.pack(">H", orig_id) + resp[2:10] + struct.pack(">H", ar - 1) + resp[12:tsig_start]
    signed = (hi << 32) | lo
    data = struct.pack(">H", len(request_mac)) + request_mac + body + tsig_vars(key, ralg, signed, error, other)
    want = hmac.new(secret, data, ALGORITHMS[alg]).digest()
    if not hmac.compare_digest(want, mac):
        raise ProviderError("tsig_bad_answer", retry=False)
    if abs(time.time() - signed) > fudge:
        raise ProviderError("tsig_time", retry=False, detail="clock difference")
    return error


def split_server(text):
    """'ns.example.com', 'ns.example.com:5353', '192.0.2.1', '2001:db8::1',
    '[2001:db8::1]:5353' -> (host, port)."""
    t = (text or "").strip()
    host, port = t, 53
    if t.startswith("["):
        host, _, rest = t[1:].partition("]")
        if rest.startswith(":"):
            port = rest[1:]
    elif t.count(":") == 1:
        host, port = t.split(":")
    try:
        port = int(port)
    except ValueError:
        raise ProviderError("invalid_server", retry=False)
    if not host or not 0 < port < 65536 or any(c in host for c in " /@"):
        raise ProviderError("invalid_server", retry=False)
    return host, port


class Rfc2136Provider(Provider):
    NAME = "rfc2136"
    LISTS_ZONES = False

    def __init__(self, account, secret, dev=None):
        Provider.__init__(self, account, secret, dev)
        self.host, self.port = split_server(self.account.get("server", ""))
        self.key = str(self.account.get("key_name", "")).strip()
        self.alg = str(self.account.get("algorithm") or "hmac-sha256")
        if self.alg not in ALGORITHMS or not self.key:
            raise ProviderError("invalid_tsig", retry=False)
        try:
            self.secret_bytes = base64.b64decode((self.secret or {}).get("tsig_secret", ""), validate=True)
        except (ValueError, TypeError):
            raise ProviderError("invalid_tsig", retry=False)
        if not self.secret_bytes:
            raise ProviderError("invalid_tsig", retry=False)
        self._zones = {}

    def _server(self):
        try:
            ipaddress.ip_address(self.host)
            return (self.host, self.port)
        except ValueError:
            pass
        try:
            info = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise ProviderError("network", detail=str(e)[:120])
        return (info[0][4][0], self.port)

    def _tcp(self, msg):
        ip, port = self._server()
        try:
            s = socket.create_connection((ip, port), timeout=15)
        except OSError as e:
            raise ProviderError("network", detail=str(e)[:120])
        try:
            s.sendall(struct.pack(">H", len(msg)) + msg)
            head = self._recv(s, 2)
            return self._recv(s, struct.unpack(">H", head)[0])
        except OSError as e:
            raise ProviderError("network", detail=str(e)[:120])
        finally:
            s.close()

    @staticmethod
    def _recv(s, n):
        buf = b""
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise OSError("connection closed")
            buf += chunk
        return buf

    def check(self):
        return []

    def zone_for(self, name):
        if self.account.get("zone"):
            return self.account["zone"].lower().rstrip(".")
        if name in self._zones:
            return self._zones[name]
        labels = name.rstrip(".").split(".")
        for i in range(len(labels) - 1):
            zone = ".".join(labels[i:])
            st, soa = self._query(zone, T_SOA)
            if st == "ok" and soa:
                self._zones[name] = zone
                return zone
        raise ProviderError("zone_not_found", retry=False, detail=name)

    def _query(self, name, qtype):
        """Plain query at the server: (status, [(rtype, ttl, rdata)])."""
        qid = struct.unpack(">H", os.urandom(2))[0]
        msg = struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0) + wire_name(name) + struct.pack(">HH", qtype, C_IN)
        resp = self._tcp(msg)
        try:
            rid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", resp[:12])
            if rid != qid:
                return "error", []
            rcode = flags & 0xF
            if rcode:
                return RCODES.get(rcode, "error"), []
            pos = 12
            for _ in range(qd):
                pos = dnsq._skip_name(resp, pos) + 4
            out = []
            for _ in range(an):
                pos = dnsq._skip_name(resp, pos)
                t, _, ttl, rdlen = struct.unpack(">HHIH", resp[pos:pos + 10])
                pos += 10
                out.append((t, ttl, resp[pos:pos + rdlen]))
                pos += rdlen
            return "ok", [x for x in out if x[0] == qtype]
        except (struct.error, ValueError, IndexError):
            return "error", []

    def get(self, name, rtype):
        st, rrs = self._query(name, TYPES[rtype])
        if st not in ("ok", "nxdomain"):
            raise ProviderError("server_error", detail="query %s" % st)
        out = []
        for _, ttl, rdata in rrs:
            addr = ipaddress.ip_address(rdata) if len(rdata) in (4, 16) else None
            if addr is not None:
                out.append(Record(None, name, rtype, str(addr), ttl))
        return out

    def _update(self, name, rtype, content, ttl):
        zone = self.zone_for(name)
        qid = struct.unpack(">H", os.urandom(2))[0]
        updates = [_rr(name, TYPES[rtype], C_ANY, 0, b"")]
        if content is not None:
            updates.append(_rr(name, TYPES[rtype], C_IN, ttl, ipaddress.ip_address(content).packed))
        msg = (struct.pack(">HHHHHH", qid, 5 << 11, 1, 0, len(updates), 0) + wire_name(zone)
               + struct.pack(">HH", T_SOA, C_IN) + b"".join(updates))
        signed, mac = sign(msg, self.key, self.alg, self.secret_bytes)
        resp = self._tcp(signed)
        if len(resp) < 12 or resp[:2] != signed[:2]:
            raise ProviderError("bad_response")
        rcode = struct.unpack(">H", resp[2:4])[0] & 0xF
        try:
            tsig_error = verify(resp, self.key, self.alg, self.secret_bytes, mac)
        except (struct.error, ValueError, IndexError):
            raise ProviderError("tsig_bad_answer", retry=False)
        if tsig_error:
            raise ProviderError("auth_failed", retry=False, detail="TSIG " + TSIG_ERRORS.get(tsig_error, str(tsig_error)))
        if rcode == 9:
            raise ProviderError("auth_failed", retry=False, detail="NOTAUTH")
        if rcode == 5:
            raise ProviderError("forbidden", retry=False, detail="REFUSED")
        if rcode == 2:
            raise ProviderError("server_error", detail="SERVFAIL")
        if rcode:
            raise ProviderError("rejected", retry=False, detail=RCODES.get(rcode, str(rcode)).upper())

    def set(self, name, rtype, content, ttl, current):
        self._update(name, rtype, content, ttl)
        return "replaced" if len(current) > 1 else ("updated" if current else "created")

    def delete(self, name, rtype, current):
        self._update(name, rtype, None, 0)
        return "deleted"
