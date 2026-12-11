"""IONOS DNS API (https://developer.hosting.ionos.de/docs/dns, API 1.0.2).

Authentication: header "X-API-Key: <prefix>.<secret>" (one key string as
shown by IONOS when the key is created).

Used endpoints:
  GET    /v1/zones                                   list zones
  GET    /v1/zones/{zoneId}?recordName=&recordType=  records of one name/type
  POST   /v1/zones/{zoneId}/records                  create (array body)
  PUT    /v1/zones/{zoneId}/records/{recordId}       update content/ttl
  PATCH  /v1/zones/{zoneId}                          replace all records of a
                                                     name and type
  DELETE /v1/zones/{zoneId}/records/{recordId}       delete

The IONOS DynDNS endpoint (POST /v1/dyndns) is deliberately not used: its
update URL is called over IPv4 and its effect on existing A records is not
documented, so it cannot guarantee that no unreachable IPv4 is published.
"""

import urllib.parse

from .. import http
from . import Provider, ProviderError, Record, parse_retry_after

API = "https://api.hosting.ionos.com/dns"


def _error_code(resp):
    """First error code from an IONOS error body ([{"code": ...}])."""
    data = resp.json()
    if isinstance(data, list) and data and isinstance(data[0], dict):
        return str(data[0].get("code") or "")[:64]
    if isinstance(data, dict):
        return str(data.get("code") or "")[:64]
    return ""


class IonosProvider(Provider):
    NAME = "ionos"
    SECRET_FIELDS = ("api_key",)

    def __init__(self, account, secret, dev=None):
        Provider.__init__(self, account, secret, dev)
        self.base = (self.dev.get("ionos_api") or API).rstrip("/")
        self._zones = None

    # --- HTTP ---------------------------------------------------------------

    def _call(self, method, path, body=None, ok=(200,)):
        key = (self.secret or {}).get("api_key") or ""
        if not key:
            raise ProviderError("no_api_key", retry=False)
        try:
            r = http.request(method, self.base + path, body=body, timeout=30, headers={
                "X-API-Key": key, "Accept": "application/json"})
        except http.HttpError as e:
            raise ProviderError("network", detail=str(e)[:200])
        if r.status in ok:
            return r
        code = _error_code(r)
        detail = "HTTP %d %s %s" % (r.status, method, path.split("?")[0])
        if code:
            detail += " " + code
        if r.status == 401:
            raise ProviderError("auth_failed", retry=False, detail=detail)
        if r.status == 403:
            raise ProviderError("forbidden", retry=False, detail=detail)
        if r.status == 404:
            raise ProviderError("not_found", retry=False, detail=detail)
        if r.status == 429:
            raise ProviderError("rate_limited", retry_after=parse_retry_after(r.headers.get("retry-after")),
                                detail=detail)
        if r.status in (400, 422):
            raise ProviderError("rejected", retry=False, detail=detail)
        if r.status >= 500:
            # IONOS sends Retry-After with its "temporarily unavailable" page.
            raise ProviderError("server_error", retry_after=parse_retry_after(r.headers.get("retry-after")),
                                detail=detail)
        raise ProviderError("http_%d" % r.status, detail=detail)

    # --- Zones --------------------------------------------------------------

    def zones(self):
        if self._zones is None:
            data = self._call("GET", "/v1/zones").json()
            if not isinstance(data, list):
                raise ProviderError("bad_response", detail="zones")
            self._zones = [(str(z.get("name", "")).lower().rstrip("."), str(z.get("id", "")))
                           for z in data if isinstance(z, dict) and z.get("id") and z.get("name")]
        return self._zones

    def check(self):
        return sorted(n for n, _ in self.zones())

    def zone_for(self, name):
        name = name.lower().rstrip(".")
        best = None
        for zname, zid in self.zones():
            if name == zname or name.endswith("." + zname):
                if best is None or len(zname) > len(best[0]):
                    best = (zname, zid)
        if best is None:
            raise ProviderError("zone_not_found", retry=False, detail=name)
        return best[1]

    # --- Records ------------------------------------------------------------

    def hosts(self):
        out = {}
        for zname, zid in self.zones():
            data = self._call("GET", "/v1/zones/%s?%s" % (
                urllib.parse.quote(zid, safe=""), urllib.parse.urlencode({"recordType": "A,AAAA"}))).json()
            if not isinstance(data, dict) or not isinstance(data.get("records", []), list):
                raise ProviderError("bad_response", detail="zone")
            # Every zone is listed, also one without A/AAAA records yet.
            out.setdefault(zname, {"name": zname, "zone": zname, "A": [], "AAAA": []})
            for r in data.get("records") or []:
                if not isinstance(r, dict):
                    continue
                rtype = str(r.get("type", "")).upper()
                name = str(r.get("name", "")).lower().rstrip(".")
                if rtype not in ("A", "AAAA") or not (name == zname or name.endswith("." + zname)):
                    continue
                h = out.setdefault(name, {"name": name, "zone": zname, "A": [], "AAAA": []})
                h[rtype].append(str(r.get("content", "")))
        return sorted(out.values(), key=lambda h: (h["zone"], h["name"] != h["zone"], h["name"]))

    def get(self, name, rtype):
        zid = self.zone_for(name)
        q = urllib.parse.urlencode({"recordName": name, "recordType": rtype})
        data = self._call("GET", "/v1/zones/%s?%s" % (urllib.parse.quote(zid, safe=""), q)).json()
        if not isinstance(data, dict) or not isinstance(data.get("records", []), list):
            raise ProviderError("bad_response", detail="zone")
        out = []
        for r in data.get("records") or []:
            if not isinstance(r, dict):
                continue
            # The API filters already; check again so a changed filter
            # behaviour can never make us touch another record.
            if str(r.get("name", "")).lower().rstrip(".") != name or str(r.get("type", "")).upper() != rtype:
                continue
            out.append(Record(str(r.get("id", "")), name, rtype, str(r.get("content", "")),
                              r.get("ttl"), bool(r.get("disabled", False))))
        return out

    def set(self, name, rtype, content, ttl, current):
        zid = urllib.parse.quote(self.zone_for(name), safe="")
        if not current:
            self._call("POST", "/v1/zones/%s/records" % zid, ok=(200, 201), body=[
                {"name": name, "type": rtype, "content": content, "ttl": ttl, "prio": 0, "disabled": False}])
            return "created"
        if len(current) == 1:
            rid = urllib.parse.quote(current[0].id, safe="")
            self._call("PUT", "/v1/zones/%s/records/%s" % (zid, rid), body={
                "content": content, "ttl": ttl, "disabled": False})
            return "updated"
        # Several records of this name and type: replace them all at once.
        self._call("PATCH", "/v1/zones/%s" % zid, body=[
            {"name": name, "type": rtype, "content": content, "ttl": ttl, "disabled": False}])
        return "replaced"

    def delete(self, name, rtype, current):
        zid = urllib.parse.quote(self.zone_for(name), safe="")
        for r in current:
            try:
                self._call("DELETE", "/v1/zones/%s/records/%s" % (zid, urllib.parse.quote(r.id, safe="")))
            except ProviderError as e:
                if e.code != "not_found":
                    raise
        return "deleted"
