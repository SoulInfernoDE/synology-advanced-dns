"""Update-only services: the DynDNS2 protocol (with presets), DuckDNS and
dynv6.

These services only take "point this name at these addresses". The one rule
that matters here: a service must never fill in an IPv4 on its own. Many of
them use the address the request comes from when no IPv4 is given; behind
DS-Lite that is the shared address of the provider's gateway, which is
exactly what Advanced DNS must not publish. Every update therefore names the
addresses explicitly, and when no IPv4 is to be published:

* the request goes out over IPv6 only, where the server has an IPv6 address
  (then there is no IPv4 source address it could take), or
* the service has an explicit "leave IPv4 alone" value (Dynu myip=no,
  dynv6 without ipv4, DuckDNS with ipv6 set), and
* afterwards the A record is read from DNS; when an address appeared that
  was not there before, the account stops with "ipv4_filled_in".

Services that silently set a placeholder or the source address in that case
(INWX, OVH DynHost) are not offered.
"""

import base64
import socket
import urllib.parse

from .. import dnsq, http
from . import ProviderError, UpdateOnlyProvider

AGENT = "AdvancedDNS/%s (Synology DSM; https://github.com/SoulInfernoDE/synology-advanced-dns)"

# DynDNS2 presets.
#   url      update URL
#   both     how IPv4 and IPv6 go together: "comma" (myip=v4,v6),
#            "dynu" (myip / myipv6 with "no"), "split" (one request per family)
#   v6_host  the server has an IPv6 address (the IPv6-only request works)
PRESETS = {
    "strato": {"url": "https://dyndns.strato.com/nic/update", "both": "comma", "v6_host": True},
    "dynu": {"url": "https://api.dynu.com/nic/update", "both": "dynu", "v6_host": True},
    "noip": {"url": "https://dynupdate.no-ip.com/nic/update", "both": "comma", "v6_host": False},
    "selfhost": {"url": "https://carol.selfhost.de/nic/update", "both": "split", "v6_host": True},
    "spdyn": {"url": "https://update.spdyn.de/nic/update", "both": "split", "v6_host": True},
    "custom": {"url": "", "both": "comma", "v6_host": True},
}

# DynDNS2 answers. Everything except good/nochg stops the account until the
# user changes it (the protocol counts automatic retries as abuse), except
# the server errors, which wait 30 minutes.
FATAL = {"badauth": "auth_failed", "!donator": "rejected", "notfqdn": "invalid_name", "nohost": "not_found",
         "numhost": "rejected", "abuse": "rejected", "badagent": "rejected", "badsys": "rejected",
         "!yours": "forbidden", "fatal": "rejected", "unknown": "rejected", "badrequest": "rejected",
         "!active": "rejected", "nofqdn": "invalid_name"}
WAIT = {"dnserr": 1800, "911": 1800, "servererror": 600}


def version():
    from .. import paths
    try:
        return paths.version() or "dev"
    except Exception:  # noqa: BLE001 - the agent string must never fail an update
        return "dev"


class _Base(UpdateOnlyProvider):
    """Common parts: explicit addresses, the IPv4 guard and the request."""

    def _a_now(self, name):
        st, addrs = dnsq.lookup(name, "A", self.dev, getattr(self, "resolver", None))
        return set(addrs or []) if st in ("ok", "nxdomain") else None

    def send(self, name, ipv4, ipv6):
        if ipv4 is None and ipv6 is None:
            return
        before = self._a_now(name) if ipv4 is None else None
        self.update(name, ipv4, ipv6)
        if ipv4 is None and before is not None:
            after = self._a_now(name)
            if after is not None and after - before:
                raise ProviderError("ipv4_filled_in", retry=False, detail=",".join(sorted(after - before)))

    def update(self, name, ipv4, ipv6):
        raise NotImplementedError

    def _get(self, url, family, headers=None):
        hdrs = {"User-Agent": AGENT % version(), "Accept": "text/plain"}
        hdrs.update(headers or {})
        try:
            r = http.request("GET", url, headers=hdrs, timeout=30, family=family)
        except http.HttpError as e:
            if family == socket.AF_INET6:
                raise ProviderError("network_ipv6", detail=str(e)[:160])
            raise ProviderError("network", detail=str(e)[:160])
        return r.status, r.text().strip()


def _family(v6_host, ipv4):
    """IPv6-only connection when no IPv4 may be published and the server
    has an IPv6 address."""
    if ipv4 is None and v6_host:
        return socket.AF_INET6
    return socket.AF_UNSPEC


class DynDns2Provider(_Base):
    NAME = "dyndns2"

    def __init__(self, account, secret, dev=None):
        _Base.__init__(self, account, secret, dev)
        self.preset = PRESETS.get(account.get("preset") or "custom")
        if self.preset is None:
            raise ProviderError("invalid_field", retry=False, detail="preset")
        url = self.preset["url"] or str(account.get("url") or "").strip()
        if self.dev.get("dyndns_url"):
            url = self.dev["dyndns_url"]
        elif not url.startswith("https://"):
            raise ProviderError("invalid_url", retry=False)
        self.url = url
        self.v6_host = self.preset["v6_host"] or bool(self.dev.get("dyndns_v6_host"))

    def _auth(self):
        user = str(self.account.get("username") or "")
        pw = (self.secret or {}).get("password") or ""
        if not user or not pw:
            raise ProviderError("no_api_key", retry=False)
        return {"Authorization": "Basic " + base64.b64encode(("%s:%s" % (user, pw)).encode()).decode()}

    def update(self, name, ipv4, ipv6):
        style = self.preset["both"]
        if style == "split":
            if ipv6:
                self._one(name, {"myip": ipv6}, socket.AF_INET6 if self.v6_host else socket.AF_UNSPEC)
            if ipv4:
                self._one(name, {"myip": ipv4}, socket.AF_UNSPEC)
            return
        if style == "dynu":
            params = {"myip": ipv4 or "no", "myipv6": ipv6 or "no"}
        else:
            params = {"myip": ",".join(a for a in (ipv4, ipv6) if a)}
        self._one(name, params, _family(self.v6_host, ipv4))

    def _one(self, name, params, family):
        q = dict(params, hostname=name)
        url = self.url + ("&" if "?" in self.url else "?") + urllib.parse.urlencode(q)
        status, body = self._get(url, family, self._auth())
        check_answer(status, body)


def check_answer(status, body):
    """Map a DynDNS2 answer to success or a ProviderError."""
    if status == 401:
        raise ProviderError("auth_failed", retry=False, detail="HTTP 401")
    if status in (204,):
        return  # selfHOST: no change
    if status >= 500:
        raise ProviderError("server_error", retry_after=1800, detail="HTTP %d" % status)
    line = (body.splitlines() or [""])[0].strip()
    word = line.split(" ")[0].lower() if line else ""
    if status == 200 and word in ("good", "nochg"):
        rest = line[len(word):].strip()
        if rest.startswith("127.0.0.1") and word == "good":
            # The protocol answer for clients the server considers broken.
            raise ProviderError("rejected", retry=False, detail="good 127.0.0.1")
        return
    if word in FATAL:
        raise ProviderError(FATAL[word], retry=False, detail=word)
    if word in WAIT:
        raise ProviderError("server_error", retry_after=WAIT[word], detail=word)
    if status in (409, 410, 411, 412) or status >= 400:
        raise ProviderError("rejected", retry=False, detail="HTTP %d" % status)
    raise ProviderError("bad_response", retry=False, detail=line[:60])


class DuckDnsProvider(_Base):
    """https://www.duckdns.org/spec.jsp - names below duckdns.org.

    The server only has an IPv4 address. "ipv6=" switches its IPv4
    autodetection off, and "ip=" is only sent with a real address."""
    NAME = "duckdns"
    URL = "https://www.duckdns.org/update"

    def update(self, name, ipv4, ipv6):
        n = name.lower().rstrip(".")
        if not n.endswith(".duckdns.org"):
            raise ProviderError("invalid_name", retry=False, detail="duckdns.org")
        token = (self.secret or {}).get("token") or ""
        if not token:
            raise ProviderError("no_api_key", retry=False)
        sub = n[:-len(".duckdns.org")].split(".")[-1]
        q = {"domains": sub, "token": token, "verbose": "true"}
        if ipv4:
            q["ip"] = ipv4
        if ipv6:
            q["ipv6"] = ipv6
        if not ipv6 and not ipv4:
            return
        base = self.dev.get("duckdns_url") or self.URL
        status, body = self._get(base + "?" + urllib.parse.urlencode(q), socket.AF_UNSPEC)
        lines = body.splitlines()
        if status == 200 and lines and lines[0].strip() == "OK":
            return
        if status == 200 and lines and lines[0].strip() == "KO":
            raise ProviderError("auth_failed", retry=False, detail="KO")
        if status >= 500:
            raise ProviderError("server_error", detail="HTTP %d" % status)
        raise ProviderError("bad_response", retry=False, detail="HTTP %d" % status)


class Dynv6Provider(_Base):
    """https://dynv6.com/docs/apis - the update API of a dynv6 zone.

    An address that is left out stays unchanged; "ipv4=-" removes the IPv4
    address, so dynv6 can delete an unreachable A record."""
    NAME = "dynv6"
    CAN_DELETE = True
    URL = "https://dynv6.com/api/update"

    def update(self, name, ipv4, ipv6, remove_v4=False):
        token = (self.secret or {}).get("token") or ""
        if not token:
            raise ProviderError("no_api_key", retry=False)
        q = {"zone": name.lower().rstrip("."), "token": token}
        if ipv4:
            q["ipv4"] = ipv4
        elif remove_v4:
            q["ipv4"] = "-"
        if ipv6:
            q["ipv6"] = ipv6
        if len(q) == 2:
            return
        base = self.dev.get("dynv6_url") or self.URL
        status, body = self._get(base + "?" + urllib.parse.urlencode(q), socket.AF_UNSPEC)
        if status == 200:
            return
        if status in (401, 403):
            raise ProviderError("auth_failed", retry=False, detail="HTTP %d" % status)
        if status == 404:
            raise ProviderError("zone_not_found", retry=False, detail=name)
        if status >= 500:
            raise ProviderError("server_error", detail="HTTP %d" % status)
        raise ProviderError("rejected", retry=False, detail="HTTP %d %s" % (status, body[:40]))

    def delete(self, name, rtype, current):
        if rtype != "A":
            raise ProviderError("cannot_delete", retry=False)
        self.update(name, None, None, remove_v4=True)
        return "deleted"
