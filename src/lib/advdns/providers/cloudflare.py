"""Cloudflare API v4 (https://developers.cloudflare.com/api/).

Authentication: an API token ("Authorization: Bearer <token>") with the
permissions Zone:Read and DNS:Edit for the zones.

  GET    /zones?name=<zone>                          find the zone (labels
                                                     are cut from the left)
  GET    /zones/{id}/dns_records?type=&name=<fqdn>   records of a name/type
  POST   /zones/{id}/dns_records                     create
  PATCH  /zones/{id}/dns_records/{rid}               change content/ttl
  DELETE /zones/{id}/dns_records/{rid}               delete

Records are created unproxied (proxied=false): a proxied record would
publish Cloudflare's addresses, not the NAS's. Existing proxied records are
left alone and reported. TTL 60..86400 (1 = automatic).
"""

from . import Provider, ProviderError, Record
from .rest import call, q, raise_for

API = "https://api.cloudflare.com/client/v4"


class CloudflareProvider(Provider):
    NAME = "cloudflare"

    def __init__(self, account, secret, dev=None):
        Provider.__init__(self, account, secret, dev)
        self.base = (self.dev.get("cloudflare_api") or API).rstrip("/")
        self._zones = {}

    def _req(self, method, path, body=None):
        token = (self.secret or {}).get("api_token") or ""
        if not token:
            raise ProviderError("no_api_key", retry=False)
        st, data, h = call(self.base, method, path, {"Authorization": "Bearer " + token,
                                                     "Accept": "application/json"}, body)
        if st == 200 and isinstance(data, dict) and data.get("success"):
            return data
        code = ""
        if isinstance(data, dict) and isinstance(data.get("errors"), list) and data["errors"]:
            e = data["errors"][0]
            code = str(e.get("code", "")) if isinstance(e, dict) else ""
            if code in ("9109", "10000", "1000", "6003", "6111") and st in (400, 401, 403):
                raise ProviderError("auth_failed", retry=False, detail="Cloudflare %s" % code)
        raise_for(st if st != 200 else 500, method, path, code, h.get("retry-after"))

    def check(self):
        out, page = [], 1
        while page <= 20:
            data = self._req("GET", "/zones?per_page=50&page=%d" % page)
            out += [str(z.get("name", "")).lower() for z in data.get("result") or [] if isinstance(z, dict)]
            info = data.get("result_info") or {}
            if page >= int(info.get("total_pages") or 1):
                break
            page += 1
        return sorted(n for n in out if n)

    def zone_for(self, name):
        name = name.lower().rstrip(".")
        if name in self._zones:
            return self._zones[name]
        labels = name.split(".")
        for i in range(len(labels) - 1):
            zone = ".".join(labels[i:])
            data = self._req("GET", "/zones?name=" + q(zone))
            res = data.get("result") or []
            if res and isinstance(res[0], dict) and res[0].get("id"):
                self._zones[name] = (res[0]["id"], zone)
                return self._zones[name]
        raise ProviderError("zone_not_found", retry=False, detail=name)

    def hosts(self):
        out = {}
        for zone in self.check():
            zid, _ = self.zone_for(zone)
            out.setdefault(zone, {"name": zone, "zone": zone, "A": [], "AAAA": []})
            page = 1
            while page <= 20:
                data = self._req("GET", "/zones/%s/dns_records?per_page=500&page=%d" % (q(zid), page))
                for r in data.get("result") or []:
                    t = str(r.get("type", "")).upper()
                    if t in ("A", "AAAA") and not r.get("proxied"):
                        n = str(r.get("name", "")).lower()
                        out.setdefault(n, {"name": n, "zone": zone, "A": [], "AAAA": []})[t].append(str(r.get("content")))
                info = data.get("result_info") or {}
                if page >= int(info.get("total_pages") or 1):
                    break
                page += 1
        return sorted(out.values(), key=lambda h: (h["zone"], h["name"] != h["zone"], h["name"]))

    def get(self, name, rtype):
        zid, _ = self.zone_for(name)
        data = self._req("GET", "/zones/%s/dns_records?type=%s&name=%s&per_page=100" % (q(zid), rtype, q(name)))
        out = []
        for r in data.get("result") or []:
            if str(r.get("name", "")).lower() != name or str(r.get("type", "")).upper() != rtype:
                continue
            ttl = r.get("ttl")
            # A proxied record publishes Cloudflare's addresses: treat it like
            # a record the user switched off for us.
            out.append(Record(str(r.get("id")), name, rtype, str(r.get("content", "")), ttl,
                              disabled=bool(r.get("proxied"))))
        return out

    def set(self, name, rtype, content, ttl, current):
        zid, _ = self.zone_for(name)
        body = {"type": rtype, "name": name, "content": content, "ttl": ttl, "proxied": False}
        if not current:
            self._req("POST", "/zones/%s/dns_records" % q(zid), body)
            return "created"
        self._req("PATCH", "/zones/%s/dns_records/%s" % (q(zid), q(current[0].id)), body)
        for extra in current[1:]:
            self._req("DELETE", "/zones/%s/dns_records/%s" % (q(zid), q(extra.id)))
        return "updated" if len(current) == 1 else "replaced"

    def delete(self, name, rtype, current):
        zid, _ = self.zone_for(name)
        for r in current:
            try:
                self._req("DELETE", "/zones/%s/dns_records/%s" % (q(zid), q(r.id)))
            except ProviderError as e:
                if e.code != "not_found":
                    raise
        return "deleted"
