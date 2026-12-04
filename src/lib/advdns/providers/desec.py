"""deSEC (https://desec.readthedocs.io/).

Authentication: "Authorization: Token <token>".

  GET    /domains/?owns_qname=<fqdn>          the domain that holds a name
  GET    /domains/{d}/rrsets/{sub}/{type}/    one RRset ("@" for the apex)
  POST   /domains/{d}/rrsets/                 create
  PATCH  /domains/{d}/rrsets/{sub}/{type}/    change records/ttl
  DELETE /domains/{d}/rrsets/{sub}/{type}/    delete

Each domain has a minimum TTL (often 3600); a lower TTL is raised to it.
Writes are rate limited per domain (2/s, 15/min, 100/h); 429 carries
Retry-After.
"""

from . import Provider, ProviderError, Record
from .rest import call, q, raise_for

API = "https://desec.io/api/v1"


class DesecProvider(Provider):
    NAME = "desec"

    def __init__(self, account, secret, dev=None):
        Provider.__init__(self, account, secret, dev)
        self.base = (self.dev.get("desec_api") or API).rstrip("/")
        self._domains = {}

    def _req(self, method, path, body=None, allow_404=False):
        token = (self.secret or {}).get("token") or ""
        if not token:
            raise ProviderError("no_api_key", retry=False)
        st, data, h = call(self.base, method, path, {"Authorization": "Token " + token,
                                                     "Accept": "application/json"}, body)
        if st in (200, 201, 204):
            return data
        if st == 404 and allow_404:
            return None
        code = str(data.get("code", ""))[:40] if isinstance(data, dict) else ""
        raise_for(st, method, path, code, h.get("retry-after"))

    def check(self):
        data = self._req("GET", "/domains/") or []
        return sorted(str(d.get("name", "")).lower() for d in data if isinstance(d, dict) and d.get("name"))

    def domain_for(self, name):
        name = name.lower().rstrip(".")
        if name not in self._domains:
            data = self._req("GET", "/domains/?owns_qname=" + q(name)) or []
            if not data or not isinstance(data[0], dict) or not data[0].get("name"):
                raise ProviderError("zone_not_found", retry=False, detail=name)
            self._domains[name] = (str(data[0]["name"]).lower(), int(data[0].get("minimum_ttl") or 0))
        return self._domains[name]

    def effective_ttl(self, name, ttl):
        return max(int(ttl), self.domain_for(name)[1])

    def _sub(self, name, domain):
        return "" if name == domain else name[:-(len(domain) + 1)]

    def hosts(self):
        out = {}
        for domain in self.check():
            out.setdefault(domain, {"name": domain, "zone": domain, "A": [], "AAAA": []})
            for rtype in ("A", "AAAA"):
                for rr in self._req("GET", "/domains/%s/rrsets/?type=%s" % (q(domain), rtype)) or []:
                    sub = str(rr.get("subname", ""))
                    n = "%s.%s" % (sub, domain) if sub else domain
                    out.setdefault(n, {"name": n, "zone": domain, "A": [], "AAAA": []})[rtype] += \
                        [str(x) for x in rr.get("records") or []]
        return sorted(out.values(), key=lambda h: (h["zone"], h["name"] != h["zone"], h["name"]))

    def _path(self, name, rtype):
        domain, _ = self.domain_for(name)
        sub = self._sub(name, domain)
        return "/domains/%s/rrsets/%s/%s/" % (q(domain), q(sub) if sub else "@", rtype), domain, sub

    def get(self, name, rtype):
        path, _, _ = self._path(name, rtype)
        rr = self._req("GET", path, allow_404=True)
        if not rr:
            return []
        return [Record("%s/%s" % (rr.get("subname", ""), rtype), name, rtype, str(x), rr.get("ttl"))
                for x in rr.get("records") or []]

    def set(self, name, rtype, content, ttl, current):
        path, domain, sub = self._path(name, rtype)
        ttl = self.effective_ttl(name, ttl)
        if not current:
            self._req("POST", "/domains/%s/rrsets/" % q(domain),
                      {"subname": sub, "type": rtype, "ttl": ttl, "records": [content]})
            return "created"
        self._req("PATCH", path, {"records": [content], "ttl": ttl})
        return "updated" if len(current) == 1 else "replaced"

    def delete(self, name, rtype, current):
        path, _, _ = self._path(name, rtype)
        self._req("DELETE", path, allow_404=True)
        return "deleted"
