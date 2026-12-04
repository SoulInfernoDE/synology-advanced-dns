"""FRITZ!Box access: check the connection, switch UPnP status information on
and manage port sharings (IPv4 and IPv6) for the NAS or other devices.

Two ways into the box, both over HTTPS with the box's own certificate pinned
by its SHA-256 fingerprint (confirmed when the login is saved):

* TR-064 (port 49443, HTTP digest login; the password never travels): device
  facts and the UPnP switch (X_AVM-DE_UPnP SetConfig).
* The web interface (port 443, login_sid.lua version 2 with PBKDF2): port
  sharings. TR-064 can only add mappings for the asking device itself and has
  no IPv6 sharings; the web interface handles all devices and both versions.
  The fields are exactly those the page script of FRITZ!OS 8 sends
  (internet/port_edit.js).

The DNS rebind exceptions are kept through the REST API of FRITZ!OS 8
(/api/v0/generic/dns_excepted_domains), as the page "Network Settings" does.

Changes may need a second factor: an authenticator code, a button on the box
or a code dialled on a telephone connected to it. The caller passes a callback
that shows the instructions and can cancel the wait.

The DS-Lite status comes from UPnP IGD (port 49000, no login; see netinfo).
The password and session IDs stay inside this module: never logged, never
returned.
"""

import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import time
import urllib.parse
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

TIMEOUT = 15
TR064_PORT = 49443
WEB_PORT = 443
SOAP_NS = "http://schemas.xmlsoap.org/soap/envelope/"
INVALID_SID = "0000000000000000"
SECOND_FACTOR_TIMEOUT = 120
# X_AVM-DE_Auth errors: confirmation required, blocked for up to an hour, another one running.
TFA_REQUIRED, TFA_BLOCKED, TFA_BUSY = 866, 867, 868
RULE_FIELDS = ("UID", "accesstype", "app", "description", "directory", "activated", "fwport", "fwendport", "port",
               "myfritzAddr", "scheme", "protocol", "rulestate", "type", "myfritzdeviceUid", "myfritzserviceUid")
IP_VERSIONS = ("ipv4", "ipv6", "ipv4_ipv6")


class FritzError(Exception):
    """Failure; `code` is translated by the UI, `detail` is short and safe to show."""

    def __init__(self, code, detail=""):
        Exception.__init__(self, code)
        self.code = code
        self.detail = detail


# --- Transport ------------------------------------------------------------------

def format_fingerprint(der):
    d = hashlib.sha256(der).hexdigest().upper()
    return ":".join(d[i:i + 2] for i in range(0, len(d), 2))


def clean_host(text):
    """'fritz.box', '192.168.178.1', '[fd00::1]' or 'https://fritz.box' -> host."""
    h = (text or "").strip()
    h = re.sub(r"^https?://", "", h).split("/")[0]
    if h.startswith("["):
        h = h[1:].split("]")[0]
    elif h.count(":") == 1:
        h = h.split(":")[0]
    if not h or not re.match(r"^[A-Za-z0-9.:-]{1,253}$", h):
        raise FritzError("fritz_invalid_host")
    return h


class Endpoint:
    """One way into the box. `base` overrides scheme/host/port (tests only)."""

    def __init__(self, host, port, fingerprint="", base="", timeout=TIMEOUT):
        self.timeout = timeout
        self.fingerprint = fingerprint
        if base:
            u = urllib.parse.urlsplit(base)
            self.scheme, self.host, self.port = u.scheme, u.hostname, u.port
        else:
            self.scheme, self.host, self.port = "https", host, port

    def label(self):
        return "%s:%s" % (self.host, self.port)


def probe_certificate(host, port=WEB_PORT, timeout=TIMEOUT):
    """SHA-256 fingerprint of the certificate the box shows now."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return format_fingerprint(tls.getpeercert(binary_form=True))
    except OSError as e:
        raise FritzError("fritz_unreachable", str(e)[:120])


class _Conn:
    """HTTP(S) connection; with a fingerprint the certificate must match it
    before a single byte of the request is sent."""

    def __init__(self, ep):
        self.ep = ep
        self.c = None

    def _open(self):
        if self.ep.scheme == "http":
            return http.client.HTTPConnection(self.ep.host, self.ep.port, timeout=self.ep.timeout)
        ctx = ssl.create_default_context()
        if self.ep.fingerprint:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(self.ep.host, self.ep.port, timeout=self.ep.timeout, context=ctx)
        conn.connect()
        if self.ep.fingerprint:
            now = format_fingerprint(conn.sock.getpeercert(binary_form=True))
            if now != self.ep.fingerprint:
                conn.close()
                raise FritzError("fritz_cert_changed", now)
        return conn

    def send(self, method, path, body=None, headers=None):
        for attempt in range(2):
            try:
                if self.c is None:
                    self.c = self._open()
                self.c.request(method, path, body=body, headers=headers or {})
                r = self.c.getresponse()
                data = r.read(4 * 1024 * 1024)
                return r.status, {k.lower(): v for k, v in r.getheaders()}, data
            except FritzError:
                self.close()
                raise
            except (http.client.HTTPException, OSError) as e:
                self.close()
                if attempt:
                    raise FritzError("fritz_unreachable", "%s: %s" % (self.ep.label(), str(e)[:100]))
        raise FritzError("fritz_unreachable", self.ep.label())

    def close(self):
        if self.c is not None:
            try:
                self.c.close()
            except OSError:
                pass
            self.c = None


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _xml(data):
    try:
        return ET.fromstring(data)
    except ET.ParseError:
        raise FritzError("fritz_bad_answer")


# --- TR-064 --------------------------------------------------------------------

class Tr064:
    def __init__(self, ep, user, password):
        self.conn = _Conn(ep)
        self.user, self.password = user, password
        self.challenge, self.count = {}, 0
        self.services = {}

    def _digest(self, method, uri):
        c = self.challenge
        self.count += 1
        nc = "%08x" % self.count
        cnonce = os.urandom(8).hex()
        ha1 = hashlib.md5(("%s:%s:%s" % (self.user, c.get("realm", ""), self.password)).encode()).hexdigest()
        ha2 = hashlib.md5(("%s:%s" % (method, uri)).encode()).hexdigest()
        if "auth" in c.get("qop", "").split(","):
            resp = hashlib.md5(("%s:%s:%s:%s:auth:%s" % (ha1, c.get("nonce", ""), nc, cnonce, ha2)).encode()).hexdigest()
            extra = ', qop=auth, nc=%s, cnonce="%s"' % (nc, cnonce)
        else:
            resp = hashlib.md5(("%s:%s:%s" % (ha1, c.get("nonce", ""), ha2)).encode()).hexdigest()
            extra = ""
        opaque = ', opaque="%s"' % c["opaque"] if "opaque" in c else ""
        user = self.user.replace("\\", "\\\\").replace('"', '\\"')
        return ('Digest username="%s", realm="%s", nonce="%s", uri="%s", algorithm=MD5, response="%s"%s%s'
                % (user, c.get("realm", ""), c.get("nonce", ""), uri, resp, opaque, extra))

    def request(self, method, path, body=None, headers=None, auth=True):
        headers = dict(headers or {})
        fresh = False
        for _ in range(3):
            if auth and self.challenge:
                headers["Authorization"] = self._digest(method, path)
            status, rh, data = self.conn.send(method, path, body, headers)
            if status == 401 and auth:
                h = rh.get("www-authenticate", "")
                c = {k.lower(): v for k, v in re.findall(r'(\w+)="?([^",]*)"?', h[7:])} if h.lower().startswith("digest ") else {}
                if c and not fresh:
                    # A cached nonce may have expired: one retry with a fresh one. A refused fresh
                    # nonce means a wrong login; never retry that (the box counts failed logins).
                    self.challenge, self.count, fresh = c, 0, True
                    continue
                self.challenge = {}
                raise FritzError("fritz_auth_failed")
            if status == 503:
                raise FritzError("fritz_busy")
            if status == 404:
                raise FritzError("fritz_no_tr064")
            if status not in (200, 500):
                raise FritzError("fritz_http", "HTTP %d" % status)
            return data
        raise FritzError("fritz_auth_failed")

    def discover(self):
        root = _xml(self.request("GET", "/tr64desc.xml", auth=False))
        services = {}
        for el in root.iter():
            if _local(el.tag) != "service":
                continue
            v = {_local(ch.tag): (ch.text or "").strip() for ch in el}
            m = re.match(r"urn:dslforum-org:service:(.+):\d+$", v.get("serviceType", ""))
            if m and v.get("controlURL") and m.group(1) not in services:
                services[m.group(1)] = (v["serviceType"], v["controlURL"])
        self.services = services
        facts = {}
        for el in root.iter():
            n = _local(el.tag)
            if n in ("Display", "modelName") and n not in facts and el.text:
                facts[n] = el.text.strip()
        return {"model": facts.get("modelName", ""), "firmware": facts.get("Display", "")}

    def call(self, service, action, args=None, header=""):
        if not self.services:
            self.discover()
        if service not in self.services:
            raise FritzError("fritz_no_service", service)
        stype, url = self.services[service]
        fields = "".join("<%s>%s</%s>" % (k, escape(str(v)), k) for k, v in (args or {}).items())
        body = ('<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="%s" '
                's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">%s<s:Body><u:%s xmlns:u="%s">%s'
                '</u:%s></s:Body></s:Envelope>' % (SOAP_NS, header, action, stype, fields, action)).encode()
        root = _xml(self.request("POST", url, body, {"Content-Type": 'text/xml; charset="utf-8"',
                                                      "SoapAction": "%s#%s" % (stype, action)}))
        fault = next((e for e in root.iter() if _local(e.tag) == "UPnPError"), None)
        if fault is not None:
            v = {_local(ch.tag): (ch.text or "").strip() for ch in fault}
            try:
                code = int(v.get("errorCode", "0"))
            except ValueError:
                code = 0
            raise FritzError("fritz_soap_%d" % code, v.get("errorDescription", "")[:120])
        resp = next((e for e in root.iter() if _local(e.tag) == action + "Response"), None)
        if resp is None:
            raise FritzError("fritz_bad_answer")
        return {_local(ch.tag): (ch.text or "") for ch in resp}

    def change(self, service, action, args, second_factor):
        """A changing call; asks for the second factor when the box wants one."""
        try:
            return self.call(service, action, args)
        except FritzError as e:
            if e.code == "fritz_soap_%d" % TFA_BLOCKED:
                raise FritzError("fritz_2fa_blocked")
            if e.code == "fritz_soap_%d" % TFA_BUSY:
                raise FritzError("fritz_2fa_busy")
            if e.code != "fritz_soap_%d" % TFA_REQUIRED:
                raise
        started = self.call("X_AVM-DE_Auth", "SetConfig", {"NewAction": "start"})
        token = escape(started.get("NewToken", ""))
        header = ('<s:Header><avm:token xmlns:avm="avm.de" s:mustUnderstand="1">%s</avm:token></s:Header>' % token)
        cancelled = second_factor(tr064_methods(started.get("NewMethods", "")))
        deadline = time.time() + SECOND_FACTOR_TIMEOUT
        while True:
            state = self.call("X_AVM-DE_Auth", "GetState", header=header).get("NewState", "")
            if state == "authenticated":
                break
            if state in ("stopped", "blocked", "failure", "disabled", "anotherauthprocess") or cancelled() \
                    or time.time() > deadline:
                if state == "waitingforauth":
                    try:
                        self.call("X_AVM-DE_Auth", "SetConfig", {"NewAction": "stop"}, header=header)
                    except FritzError:
                        pass
                raise FritzError("fritz_2fa_not_confirmed")
            time.sleep(1)
        return self.call(service, action, args, header=header)

    def close(self):
        self.conn.close()


def tr064_methods(text):
    """'button,dtmf;*11234' -> [{"m": "button"}, {"m": "dtmf", "code": "*11234"}]."""
    out = []
    for part in (p.strip() for p in (text or "").split(",")):
        if part == "button":
            out.append({"m": "button"})
        elif part.startswith("dtmf;"):
            out.append({"m": "dtmf", "code": part[5:]})
        elif part:
            out.append({"m": "other", "code": part[:40]})
    return out or [{"m": "box"}]


def web_methods(state, app_configured=True):
    """'button,dtmf,googleauth;1234' (web interface) -> the same list as
    tr064_methods; "app" means a code from an authenticator app can be
    entered (only when one is set up on the box)."""
    methods, _, code = (state or "").partition(";")
    names = {m.strip() for m in methods.split(",")}
    out = []
    if "googleauth" in names and app_configured:
        out.append({"m": "app"})
    if "button" in names:
        out.append({"m": "button"})
    if "dtmf" in names and code:
        out.append({"m": "dtmf", "code": "*1" + code})
    return out or [{"m": "box"}]


# --- Web interface -------------------------------------------------------------

def challenge_response(challenge, password):
    if challenge.startswith("2$"):
        _, i1, s1, i2, s2 = challenge.split("$")
        h1 = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(s1), int(i1))
        h2 = hashlib.pbkdf2_hmac("sha256", h1, bytes.fromhex(s2), int(i2))
        return "%s$%s" % (s2, h2.hex())
    text = "".join(c if ord(c) <= 0xFF else "." for c in "%s-%s" % (challenge, password))
    return "%s-%s" % (challenge, hashlib.md5(text.encode("utf-16-le")).hexdigest())


class Web:
    def __init__(self, ep, user, password):
        self.conn = _Conn(ep)
        self.user, self.password = user, password
        self.sid = ""

    def _post(self, path, fields):
        st, _, data = self.conn.send("POST", path, urllib.parse.urlencode(fields).encode(),
                                     {"Content-Type": "application/x-www-form-urlencoded"})
        if st not in (200, 303, 500):
            raise FritzError("fritz_http", "HTTP %d" % st)
        return data

    @staticmethod
    def _info(data):
        return {_local(ch.tag): (ch.text or "") for ch in _xml(data)}

    def users(self):
        st, _, data = self.conn.send("GET", "/login_sid.lua?version=2")
        names = []
        for el in _xml(data).iter("User"):
            if (el.text or "").strip():
                names.append(el.text.strip())
        return names

    def login(self):
        if self.sid:
            return
        st, _, data = self.conn.send("GET", "/login_sid.lua?version=2")
        info = self._info(data)
        blocked = info.get("BlockTime", "0")
        if blocked not in ("", "0"):
            raise FritzError("fritz_blocked", blocked)
        resp = challenge_response(info.get("Challenge", ""), self.password)
        info = self._info(self._post("/login_sid.lua?version=2", {"username": self.user, "response": resp}))
        sid = info.get("SID", "")
        if not sid or sid == INVALID_SID:
            raise FritzError("fritz_auth_failed")
        self.sid = sid

    def data(self, page, fields=None):
        """POST to data.lua; logs in again once when the session ended."""
        for attempt in range(2):
            self.login()
            values = {"xhr": "1", "lang": "de", "page": page, "sid": self.sid}
            values.update(fields or {})
            raw = self._post("/data.lua", values)
            ans = None
            if raw.strip():
                try:
                    ans = json.loads(raw)
                except ValueError:
                    ans = {"_html": raw.decode("utf-8", "replace")}
            if ans is None or (isinstance(ans, dict) and ans.get("sid") and ans["sid"] != self.sid):
                self.sid = ""
                if attempt == 0:
                    continue
                raise FritzError("fritz_session_ended")
            if not isinstance(ans, dict):
                raise FritzError("fritz_bad_answer")
            ans.pop("sid", None)
            return ans
        raise FritzError("fritz_session_ended")

    def post_json(self, path, fields):
        self.login()
        values = {"sid": self.sid}
        values.update(fields)
        raw = self._post(path, values)
        try:
            ans = json.loads(raw) if raw.strip() else {}
        except ValueError:
            raise FritzError("fritz_bad_answer")
        return ans if isinstance(ans, dict) else {}

    def rest(self, method, path, payload=None):
        """REST API of FRITZ!OS 8 (/api/v0/...). Returns (HTTP status,
        decoded JSON or None). An ended session is answered with a session
        error and nothing is changed: log in again and send once more."""
        body = None if payload is None else json.dumps(payload).encode()
        for attempt in range(2):
            self.login()
            headers = {"Authorization": "AVM-SID " + self.sid, "Accept": "application/json"}
            if body is not None:
                headers["Content-Type"] = "application/json"
            st, _, raw = self.conn.send(method, "/api/v0/" + path, body, headers)
            try:
                ans = json.loads(raw) if raw.strip() else None
            except ValueError:
                raise FritzError("fritz_bad_answer")
            if attempt == 0 and rest_error_code(ans) in REST_SESSION_ENDED:
                self.sid = ""
                continue
            return st, ans
        raise FritzError("fritz_session_ended")

    def close(self):
        if self.sid:
            try:
                self._post("/login_sid.lua?version=2", {"logout": "1", "sid": self.sid})
            except FritzError:
                pass
            self.sid = ""
        self.conn.close()


# REST error codes (FRITZ!OS 8, js3/error-object.js): ended session, second
# factor required, too many requests.
REST_SESSION_ENDED = {202, 3000, 3001}
REST_SECOND_FACTOR = {3008, 3009, 3010, 3011}
REST_TOO_MANY = {302, 303, 304, 3003}
_HOSTNAME = re.compile(r"^(?=.{1,253}$)(\*\.)?([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9-]{1,63}$")


def rest_error_code(answer):
    if isinstance(answer, dict) and isinstance(answer.get("errors"), list) and answer["errors"]:
        first = answer["errors"][0]
        try:
            return int(first.get("code") or 0) if isinstance(first, dict) else 0
        except (TypeError, ValueError):
            return 0
    return 0


# --- Port sharings -----------------------------------------------------------

def _range(a, b):
    a, b = str(a or "").strip(), str(b or "").strip()
    return a if not b or b == a else "%s-%s" % (a, b)


def _truthy(v):
    return v is True or str(v).lower() in ("1", "true", "on")


def parse_overview(answer):
    out = []
    for dev in (answer.get("data") or {}).get("devices") or []:
        for rule in dev.get("rules") or []:
            out.append({
                "id": str(rule.get("UID", "")), "name": str(rule.get("app") or rule.get("description") or ""),
                "protocol": str(rule.get("protocol", "")).upper(),
                "external_port": _range(rule.get("port"), rule.get("endport")),
                "internal_port": _range(rule.get("fwport"), rule.get("fwendport")),
                "ip_versions": str(rule.get("accesstype", "ipv4")), "enabled": _truthy(rule.get("activated")),
                "active": str(rule.get("state", "")) == "2", "device": str(dev.get("devicename", "")),
                "device_id": str(dev.get("UID", "")),
                "address": str(dev.get("localIpv4") or dev.get("local_ipv4") or ""),
                "kind": str(rule.get("type", "port")), "_raw": rule})
    out.sort(key=lambda s: (s["device"].lower(), s["protocol"], s["external_port"]))
    return out


def device_form(device, show_ipv6, new):
    iid = str(device.get("interfaceId") or "")
    en4 = bool(device.get("localIpv4"))
    en6 = show_ipv6 and bool(iid.strip(": "))
    f = {"helppage": "hilfe_portfreigaben_geraet_hinzufuegen" if new else "hilfe_portfreigaben_geraet_bearbeiten"}
    if show_ipv6:
        parts = [p.strip() for p in (iid or ":: : : : ").split(":") if p != ""]
        for i, p in enumerate(parts, 1):
            f["interfaceId%d" % i] = p
    if en4 or en6:
        f["allow_pcp_and_upnp"] = "1" if device.get("allow_pcp_and_upnp") else "0"
    if en4:
        f["exposed_ipv4"] = "on" if device.get("exposed_ipv4") else "off"
    if en6:
        f["ping6"] = "1" if device.get("ping6_allowed") else "0"
        f["fw_open_for_prefix"] = "1" if device.get("fw_open_for_prefix") else "0"
        f["exposed_ipv6"] = "1" if device.get("exposed_ipv6") else "0"
    return f


def rule_string(rule):
    def text(v):
        if isinstance(v, bool):
            return "true" if v else "false"
        return "" if v is None else str(v)
    values = dict(rule)
    if not values.get("description"):
        values["description"] = values.get("app", "")
    return "".join("%s=%s;" % (n, text(values.get(n))) for n in RULE_FIELDS)


def submit_fields(device, rules, exposed_count, show_ipv6, new):
    f = device_form(device, show_ipv6, new)
    f["rulecount"] = str(len(rules))
    for i, r in enumerate(rules, 1):
        f["rule%d" % i] = rule_string(r)
    f.update({"ipv4exposedhostCount": str(exposed_count or "0"),
              "exposed_ipv4_node": str(device.get("exposed_ipv4_node") or ""),
              "device": str(device.get("UID", "")), "localIpv4": str(device.get("localIpv4") or ""),
              "landevice": str(device.get("UID", "")), "ipv6_rulenode": str(device.get("ipv6_rulenode") or ""),
              "edify": ""})
    return f


def validate_name(v):
    t = " ".join(str(v or "").split())
    if not t or len(t) > 64 or any(c in t for c in ";=&"):
        raise FritzError("fritz_invalid_name")
    return t


def validate_port(v):
    try:
        p = int(str(v).strip())
    except ValueError:
        p = 0
    if not 1 <= p <= 65535:
        raise FritzError("fritz_invalid_port")
    return p


# --- The box -------------------------------------------------------------------

class Box:
    """Everything Advanced DNS does with one FRITZ!Box.

    second_factor(methods) is called when the box wants a confirmation; it
    returns a function that tells whether the user cancelled."""

    def __init__(self, host, user, password, fingerprint, dev=None, second_factor=None):
        dev = dev or {}
        # Authenticator app: code_source() returns a code the user entered
        # (or None); code_result(ok) reports whether the box accepted it.
        self.code_source = lambda: None
        self.code_result = lambda ok: None
        self.tr = Tr064(Endpoint(host, TR064_PORT, fingerprint, dev.get("fritz_tr064", "")), user, password)
        self.web = Web(Endpoint(host, WEB_PORT, fingerprint, dev.get("fritz_web", "")), user, password)
        self.second_factor = second_factor or (lambda methods: (lambda: True))

    def close(self):
        self.tr.close()
        self.web.close()

    # reading

    def check(self):
        """Login test and facts: model, firmware, UPnP status information."""
        facts = self.tr.discover()
        upnp = self.tr.call("X_AVM-DE_UPnP", "GetInfo")
        facts["upnp_status"] = upnp.get("NewEnable") == "1"
        self.web.login()
        return facts

    def sharings(self):
        return [dict((k, v) for k, v in s.items() if k != "_raw")
                for s in parse_overview(self.web.data("portoverview", {"xhrId": "all", "no_sidrenew": ""}))]

    def devices(self):
        fresh = (self.web.data("port_edit", {"xhrId": "all", "no_sidrenew": ""}).get("data") or {})
        over = (self.web.data("portoverview", {"xhrId": "all", "no_sidrenew": ""}).get("data") or {})
        found = {}
        for d in list(fresh.get("devices") or []) + list(over.get("devices") or []):
            uid = str(d.get("UID") or "")
            if uid and uid not in found:
                found[uid] = {"id": uid, "name": str(d.get("devicename", "")),
                              "address": str(d.get("localIpv4") or d.get("local_ipv4") or ""),
                              "ipv6": bool(str(d.get("interfaceId") or "").strip(": ")),
                              "interface_id": str(d.get("interfaceId") or "").strip(),
                              "active": bool(d.get("active"))}
        return sorted(found.values(), key=lambda d: (not d["active"], d["name"].lower()))

    def rebind_exceptions(self):
        """Names excepted from the DNS rebind protection: [{"uid", "name"}].
        None when the box has no REST API for it (older FRITZ!OS)."""
        st, ans = self.web.rest("GET", "generic/dns_excepted_domains")
        if st != 200 or not isinstance(ans, dict):
            return None
        out = []
        for d in ans.get("domain") or []:
            if isinstance(d, dict) and d.get("UID") and d.get("name"):
                out.append({"uid": str(d["UID"])[:64], "name": str(d["name"])[:253]})
        return sorted(out, key=lambda d: d["name"])

    # changing

    def _rest_write(self, method, path, payload=None):
        """A changing REST call; asks for the second factor when the box wants one."""
        for _ in range(3):
            st, ans = self.web.rest(method, path, payload)
            code = rest_error_code(ans)
            if st == 200 and not code:
                return ans
            if code in REST_SECOND_FACTOR:
                self._rest_second_factor()
                continue
            if code in REST_TOO_MANY:
                raise FritzError("fritz_busy")
            msg = ""
            if isinstance(ans, dict) and isinstance(ans.get("errors"), list) and ans["errors"]:
                first = ans["errors"][0]
                msg = str(first.get("message") or "")[:160] if isinstance(first, dict) else ""
            raise FritzError("fritz_not_saved", msg or ("HTTP %d" % st))
        raise FritzError("fritz_2fa_not_confirmed")

    def _rest_second_factor(self):
        """Second factor of the REST pages (js3 two-factor-auth dialog):
        PUT generic/rights twofactor_auth_start, then GET generic/rights until
        twofactor_auth_active is "1"; an authenticator code goes to
        PUT generic/boxusers/user/<uid> googleauth_check_token."""
        self.web.rest("PUT", "generic/rights", {"twofactor_auth_start": "1"})
        rights = self.web.rest("GET", "generic/rights")[1] or {}
        err = str(rights.get("twofactor_auth_start_error") or "")
        if err == "91":
            raise FritzError("fritz_2fa_busy")
        if err == "92":
            raise FritzError("fritz_2fa_blocked")
        state = str(rights.get("twofactor_auth_state") or "")
        if rights.get("twofactor_auth_active") == "1":
            return
        if not state:
            raise FritzError("fritz_2fa_not_confirmed", "no confirmation started")
        user = str(rights.get("boxuser_UID") or "")
        app = "googleauth" in state.partition(";")[0].split(",") and bool(user)
        cancelled = self.second_factor(web_methods(state, app))
        deadline = time.time() + SECOND_FACTOR_TIMEOUT
        while not cancelled() and time.time() < deadline:
            code = self.code_source() if app else None
            if code:
                st, ans = self.web.rest("PUT", "generic/boxusers/user/" + urllib.parse.quote(user, safe=""),
                                        {"googleauth_check_token": code})
                self.code_result(st == 200 and not rest_error_code(ans))
            rights = self.web.rest("GET", "generic/rights")[1] or {}
            if rights.get("twofactor_auth_active") == "1":
                return
            if not rights.get("twofactor_auth_state"):
                break
            time.sleep(1)
        try:
            self.web.rest("PUT", "generic/rights", {"twofactor_auth_cancel": "1"})
        except FritzError:
            pass
        raise FritzError("fritz_2fa_not_confirmed")

    def add_rebind_exception(self, name):
        name = str(name or "").strip().rstrip(".").lower()
        if not _HOSTNAME.match(name):
            raise FritzError("fritz_invalid_hostname")
        current = self.rebind_exceptions()
        if current is None:
            raise FritzError("fritz_no_rest")
        if any(d["name"].lower() == name for d in current):
            return
        self._rest_write("POST", "generic/dns_excepted_domains/domain", {"name": name})
        if not any(d["name"].lower() == name for d in self.rebind_exceptions() or []):
            raise FritzError("fritz_not_applied")

    def remove_rebind_exception(self, uid):
        current = self.rebind_exceptions() or []
        if not any(d["uid"] == uid for d in current):
            raise FritzError("fritz_no_exception")
        self._rest_write("DELETE", "generic/dns_excepted_domains/domain/" + urllib.parse.quote(uid, safe=""))
        if any(d["uid"] == uid for d in self.rebind_exceptions() or []):
            raise FritzError("fritz_not_applied")

    def set_upnp_status(self, enabled):
        info = self.tr.call("X_AVM-DE_UPnP", "GetInfo")
        self.tr.change("X_AVM-DE_UPnP", "SetConfig", {"NewEnable": "1" if enabled else "0",
                                                      "NewUPnPMediaServer": info.get("NewUPnPMediaServer", "0")},
                       self.second_factor)
        if (self.tr.call("X_AVM-DE_UPnP", "GetInfo").get("NewEnable") == "1") != bool(enabled):
            raise FritzError("fritz_not_applied")

    def _submit(self, fields):
        for _ in range(3):
            data = self.web.data("port_edit", fields).get("data") or {}
            state = data.get("edify")
            if state == "ok":
                return
            if state == "twofactor":
                self._web_second_factor(str(data.get("twofactor") or ""))
                fields = dict(fields, confirmed="", twofactor="")
                continue
            if state == "confirm":
                raise FritzError("fritz_confirm_needed", str(data.get("confirm") or "")[:200])
            prob = data.get("saveerror") or data.get("valerror") or {}
            msg = (prob.get("msg") or prob.get("alert") or "") if isinstance(prob, dict) else str(prob)
            raise FritzError("fritz_not_saved", (msg or str(state or ""))[:200])
        raise FritzError("fritz_not_saved")

    def _web_second_factor(self, state):
        methods, _, code = state.partition(";")
        if "starterror" in methods:
            raise FritzError("fritz_2fa_busy" if code == "91" else "fritz_2fa_blocked")
        app = False
        if "googleauth" in methods:
            try:
                info = self.web.post_json("/twofactor.lua", {"tfa_googleauth_info": ""}).get("googleauth") or {}
                app = bool(info.get("isAvailable") and info.get("isConfigured"))
            except FritzError:
                app = False
        cancelled = self.second_factor(web_methods(state, app))
        deadline = time.time() + SECOND_FACTOR_TIMEOUT
        while not cancelled() and time.time() < deadline:
            code = self.code_source() if app else None
            if code:
                ans = self.web.post_json("/twofactor.lua", {"tfa_googleauth": code})
                self.code_result(ans.get("err") != 1)
            ans = self.web.post_json("/twofactor.lua", {"tfa_active": ""})
            if ans.get("done"):
                if ans.get("active"):
                    return
                break
            time.sleep(1)
        try:
            self.web.post_json("/twofactor.lua", {"tfa_cancel": ""})
        except FritzError:
            pass
        raise FritzError("fritz_2fa_not_confirmed")

    def _find(self, sid):
        for s in parse_overview(self.web.data("portoverview", {"xhrId": "all", "no_sidrenew": ""})):
            if s["id"] == sid:
                return s
        raise FritzError("fritz_no_sharing", sid)

    def _edit(self, s, rule):
        page = self.web.data("port_edit", {"xhrId": "all", "no_sidrenew": "", "uid": s["device_id"]}).get("data") or {}
        dev = page.get("device")
        if not dev:
            raise FritzError("fritz_no_device", s["device"])
        self._submit(submit_fields(dev, [rule], page.get("ipv4exposedhostCount"), bool(page.get("showIpv6")), False))

    def set_sharing_enabled(self, sid, enabled):
        s = self._find(sid)
        if s["kind"] != "port":
            raise FritzError("fritz_myfritz_sharing")
        if s["enabled"] != bool(enabled):
            rule = {n: s["_raw"].get(n, "") for n in RULE_FIELDS}
            rule.update(activated="1" if enabled else "0", rulestate="edit", directory="", myfritzAddr="")
            self._edit(s, rule)
        now = [x for x in self.sharings() if (x["device_id"], x["protocol"], x["external_port"], x["ip_versions"])
               == (s["device_id"], s["protocol"], s["external_port"], s["ip_versions"])]
        if len(now) != 1 or now[0]["enabled"] != bool(enabled):
            raise FritzError("fritz_not_applied")

    def remove_sharing(self, sid):
        s = self._find(sid)
        rule = {n: s["_raw"].get(n, "") for n in RULE_FIELDS}
        rule["rulestate"] = "delete"
        self._edit(s, rule)
        if any(x["id"] == sid for x in self.sharings()):
            raise FritzError("fritz_not_applied")

    def add_sharing(self, device_id, name, protocol, external_port, internal_port, ip_versions, enabled=True):
        name = validate_name(name)
        protocol = str(protocol).upper()
        if protocol not in ("TCP", "UDP"):
            raise FritzError("fritz_invalid_protocol")
        ext = validate_port(external_port)
        intp = validate_port(internal_port or external_port)
        if ip_versions not in IP_VERSIONS:
            raise FritzError("fritz_invalid_ip_versions")
        if ip_versions != "ipv4" and ext != intp:
            raise FritzError("fritz_ipv6_ports_differ")
        target = next((d for d in self.devices() if d["id"] == device_id), None)
        if target is None:
            raise FritzError("fritz_no_device", device_id)
        if ip_versions != "ipv6" and not target["address"]:
            raise FritzError("fritz_device_no_ipv4", target["name"])
        if ip_versions != "ipv4" and not target["ipv6"]:
            raise FritzError("fritz_device_no_ipv6", target["name"])
        current = self.sharings()
        for s in current:
            if s["protocol"] == protocol and s["external_port"] == str(ext) and (
                    (s["ip_versions"] != "ipv6" and ip_versions != "ipv6") or
                    (s["ip_versions"] != "ipv4" and ip_versions != "ipv4" and s["device_id"] == device_id)):
                raise FritzError("fritz_port_taken", "%s %d" % (protocol, ext))
        before = {s["id"] for s in current}
        rule = {"UID": "newRule0", "accesstype": ip_versions, "app": name, "description": "other", "directory": "",
                "activated": "1" if enabled else "0", "fwport": str(intp), "fwendport": str(intp), "port": str(ext),
                "myfritzAddr": "", "scheme": "", "protocol": protocol, "rulestate": "new", "type": "port",
                "myfritzdeviceUid": "", "myfritzserviceUid": ""}
        page = self.web.data("port_edit", {"xhrId": "all", "no_sidrenew": "", "uid": device_id}).get("data") or {}
        dev = page.get("device")
        new = False
        if not dev:
            dev = next((d for d in (page.get("devices") or []) if d.get("UID") == device_id), None)
            new = True
        if not dev:
            raise FritzError("fritz_no_device", target["name"])
        self._submit(submit_fields(dev, [rule], page.get("ipv4exposedhostCount"), bool(page.get("showIpv6")), new))
        added = [s for s in self.sharings() if s["id"] not in before]
        if not added:
            raise FritzError("fritz_not_applied")
        return added
