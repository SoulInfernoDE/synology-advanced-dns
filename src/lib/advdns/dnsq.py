"""Minimal DNS client (UDP, standard library only) for the resolution check.

After an update Advanced DNS asks two resolvers for the published name: the
router (the resolver most devices in the home network use) and a public
resolver. Routers with DNS rebind protection (FRITZ!Box, dnsmasq with
stop-dns-rebind, Unbound with private-address) drop answers that point into
the home network - and the NAS's own global IPv6 address counts as home
network. Devices in the LAN then get an empty answer although the record is
correct on the internet.
"""

import ipaddress
import os
import socket
import struct

TYPES = {"A": 1, "AAAA": 28}

# A name outside the home network with A and AAAA records. If the router
# cannot resolve it either, an empty answer is no sign of rebind protection
# (e.g. a forwarder that filters AAAA records).
CONTROL_NAME = "one.one.one.one"


def parse_server(text, default_port=53):
    """'192.168.178.1', '192.168.178.1:5353', '[2001:db8::1]:53' -> (ip, port)."""
    text = (text or "").strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else default_port
    elif text.count(":") == 1:
        host, port = text.split(":")
        port = int(port)
    else:
        host, port = text, default_port
    ipaddress.ip_address(host)  # raises ValueError for anything else
    if not 0 < port < 65536:
        raise ValueError("port")
    return host, port


def _encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        b = label.encode("idna") if label else b""
        if not 0 < len(b) < 64:
            raise ValueError("label")
        out += bytes([len(b)]) + b
    return out + b"\0"


def _skip_name(msg, pos):
    while True:
        if pos >= len(msg):
            raise ValueError("truncated")
        n = msg[pos]
        if n == 0:
            return pos + 1
        if n & 0xC0 == 0xC0:
            return pos + 2
        pos += 1 + n


def query(server, name, rtype, timeout=3.0):
    """Ask `server` ((ip, port)) for `name`/`rtype` ("A" or "AAAA").

    Returns (status, addresses): status "ok" (addresses may be empty =
    NOERROR without data), "nxdomain", "refused", "servfail" or "error"
    (no or broken answer; addresses None)."""
    qtype = TYPES[rtype]
    qid = struct.unpack(">H", os.urandom(2))[0]
    packet = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + _encode_name(name) + struct.pack(">HH", qtype, 1)
    ip, port = server
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        s.connect((ip, port))
        s.send(packet)
        while True:
            msg = s.recv(4096)
            if len(msg) >= 12 and struct.unpack(">H", msg[:2])[0] == qid:
                break
    except OSError:
        return "error", None
    finally:
        s.close()
    try:
        _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", msg[:12])
        if not flags & 0x8000:
            return "error", None
        rcode = flags & 0x000F
        if rcode == 3:
            return "nxdomain", []
        if rcode == 2:
            return "servfail", None
        if rcode == 5:
            return "refused", None
        if rcode != 0:
            return "error", None
        pos = 12
        for _ in range(qd):
            pos = _skip_name(msg, pos) + 4
        addrs = []
        for _ in range(an):
            pos = _skip_name(msg, pos)
            atype, _, _, rdlen = struct.unpack(">HHIH", msg[pos:pos + 10])
            pos += 10
            rdata = msg[pos:pos + rdlen]
            pos += rdlen
            if atype == qtype == 1 and rdlen == 4:
                addrs.append(str(ipaddress.IPv4Address(rdata)))
            elif atype == qtype == 28 and rdlen == 16:
                addrs.append(str(ipaddress.IPv6Address(rdata)))
        return "ok", addrs
    except (struct.error, ValueError, IndexError):
        return "error", None


def default_gateway_v4(path="/proc/net/route"):
    """IPv4 address of the default gateway (the router), or None."""
    try:
        with open(path, encoding="ascii") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if len(p) >= 3 and p[1] == "00000000" and p[2] != "00000000":
                    return str(ipaddress.IPv4Address(struct.pack("<I", int(p[2], 16))))
    except (OSError, ValueError):
        pass
    return None


def rebind_check(name, rtype, local, public, timeout=3.0, control=CONTROL_NAME):
    """Compare the router's answer with a public resolver's answer.

    Returns a dict with both answers and "rebind": True when the public
    resolver knows addresses but the router answers NOERROR without any -
    the typical sign of DNS rebind protection - and the router does answer
    the same record type for a name outside the home network (control).
    "local_no_type": True when the router returns that record type for no
    name at all; then nothing can be concluded."""
    ls, la = query(local, name, rtype, timeout) if local else ("error", None)
    ps, pa = query(public, name, rtype, timeout) if public else ("error", None)
    suspect = ps == "ok" and bool(pa) and ls == "ok" and la == []
    no_type = False
    if suspect and control:
        cs, ca = query(local, control, rtype, timeout)
        no_type = not (cs == "ok" and ca)
    return {"local": la, "local_status": ls, "public": pa, "public_status": ps,
            "rebind": suspect and not no_type, "local_no_type": no_type}
