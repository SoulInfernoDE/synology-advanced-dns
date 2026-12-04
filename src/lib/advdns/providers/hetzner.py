"""Hetzner DNS through the Hetzner Cloud API (https://docs.hetzner.cloud/).

The old DNS Console API (dns.hetzner.com) was shut down in 2026; zones now
live in the Hetzner Console. Authentication: a project API token
("Authorization: Bearer <token>", read & write).

  GET    /zones?name=<zone>                                find the zone
  GET    /zones/{zone}/rrsets/{rr_name}/{type}             one RRset
  POST   /zones/{zone}/rrsets                              create
  POST   /zones/{zone}/rrsets/{rr}/{type}/actions/set_records
  POST   /zones/{zone}/rrsets/{rr}/{type}/actions/change_ttl
  DELETE /zones/{zone}/rrsets/{rr}/{type}                  delete
  GET    /actions/{id}                                     wait for an action

rr_name is relative to the zone ("@" for the apex). Changes run as actions;
Advanced DNS waits until an action succeeded or failed.
"""

import time

from . import Provider, ProviderError, Record
from .rest import call, q, raise_for

API = "https://api.hetzner.cloud/v1"


class HetznerProvider(Provider):
    NAME = "hetzner"

    def __init__(self, account, secret, dev=None):
        Provider.__init__(self, account, secret, dev)
        self.base = (self.dev.get("hetzner_api") or API).rstrip("/")
        self._zones = {}
        self.poll = float(self.dev.get("hetzner_poll", 1))

    def _req(self, method, path, body=None, ok=(200, 201, 204), allow_404=False):
        token = (self.secret or {}).get("api_token") or ""
        if not token:
            raise ProviderError("no_api_key", retry=False)
        st, data, h = call(self.base, method, path, {"Authorization": "Bearer " + token,
                                                     "Accept": "application/json"}, body)
        if st in ok:
            return data if isinstance(data, dict) else {}
        if st == 404 and allow_404:
            return None
        code = ""
        if isinstance(data, dict) and isinstance(data.get("error"), dict):
            code = str(data["error"].get("code", ""))[:40]
        if st == 423:
            raise ProviderError("server_error", detail="HTTP 423 %s" % code)  # an action is still running
        raise_for(st, method, path, code, h.get("retry-after"))

    def _wait(self, data):
        """Wait for the action of a change (status running -> success/error)."""
        action = (data or {}).get("action") or {}
        deadline = time.time() + 60
        while action.get("status") == "running" and time.time() < deadline:
            time.sleep(self.poll)
            action = (self._req("GET", "/actions/%s" % q(action.get("id"))) or {}).get("action") or {}
        if action.get("status") == "error":
            err = action.get("error") or {}
            raise ProviderError("rejected", retry=False, detail=str(err.get("code") or err.get("message") or "")[:80])
        if action.get("status") == "running":
            raise ProviderError("server_error", detail="action still running")

    def check(self):
        out, page = [], 1
        while page <= 40:
            data = self._req("GET", "/zones?per_page=50&page=%d" % page)
            out += [str(z.get("name", "")).lower() for z in data.get("zones") or [] if isinstance(z, dict)]
            nxt = ((data.get("meta") or {}).get("pagination") or {}).get("next_page")
            if not nxt:
                break
            page = int(nxt)
        return sorted(n for n in out if n)

    def zone_for(self, name):
        name = name.lower().rstrip(".")
        if name in self._zones:
            return self._zones[name]
        labels = name.split(".")
        for i in range(len(labels) - 1):
            zone = ".".join(labels[i:])
            data = self._req("GET", "/zones?name=" + q(zone))
            if data.get("zones"):
                self._zones[name] = zone
                return zone
        raise ProviderError("zone_not_found", retry=False, detail=name)

    @staticmethod
    def rr_name(name, zone):
        return "@" if name == zone else name[:-(len(zone) + 1)]

    def hosts(self):
        out = {}
        for zone in self.check():
            out.setdefault(zone, {"name": zone, "zone": zone, "A": [], "AAAA": []})
            page = 1
            while page <= 40:
                data = self._req("GET", "/zones/%s/rrsets?type=A&type=AAAA&per_page=50&page=%d" % (q(zone), page))
                for rr in data.get("rrsets") or []:
                    t = str(rr.get("type", "")).upper()
                    rn = str(rr.get("name", ""))
                    n = zone if rn == "@" else "%s.%s" % (rn, zone)
                    h = out.setdefault(n, {"name": n, "zone": zone, "A": [], "AAAA": []})
                    if t in h:
                        h[t] += [str(r.get("value")) for r in rr.get("records") or []]
                nxt = ((data.get("meta") or {}).get("pagination") or {}).get("next_page")
                if not nxt:
                    break
                page = int(nxt)
        return sorted(out.values(), key=lambda h: (h["zone"], h["name"] != h["zone"], h["name"]))

    def _path(self, name, rtype):
        zone = self.zone_for(name)
        return "/zones/%s/rrsets/%s/%s" % (q(zone), q(self.rr_name(name, zone)), rtype), zone

    def get(self, name, rtype):
        path, _ = self._path(name, rtype)
        data = self._req("GET", path, allow_404=True)
        if not data:
            return []
        rr = data.get("rrset") or {}
        return [Record("%s/%s" % (rr.get("name"), rtype), name, rtype, str(r.get("value", "")), rr.get("ttl"))
                for r in rr.get("records") or []]

    def set(self, name, rtype, content, ttl, current):
        path, zone = self._path(name, rtype)
        if not current:
            self._wait(self._req("POST", "/zones/%s/rrsets" % q(zone), {
                "name": self.rr_name(name, zone), "type": rtype, "ttl": ttl, "records": [{"value": content}]}))
            return "created"
        self._wait(self._req("POST", path + "/actions/set_records", {"records": [{"value": content}]}))
        if current[0].ttl != ttl:
            self._wait(self._req("POST", path + "/actions/change_ttl", {"ttl": ttl}))
        return "updated" if len(current) == 1 else "replaced"

    def delete(self, name, rtype, current):
        path, _ = self._path(name, rtype)
        data = self._req("DELETE", path, allow_404=True)
        if data:
            self._wait(data)
        return "deleted"
