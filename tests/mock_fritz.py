#!/usr/bin/env python3
"""Test double of a FRITZ!Box (plain HTTP, tests only): TR-064 with HTTP
digest login (X_AVM-DE_UPnP, X_AVM-DE_Auth), the web interface login
(login_sid.lua version 2, PBKDF2), port sharings (data.lua portoverview and
port_edit) and the second factor (TR-064 token and /twofactor.lua).

STATE["tfa"] = True makes every change wait for a confirmation; it is given
after STATE["tfa_polls"] polls (0 = never). POST /_mock merges JSON into STATE.
"""

import hashlib
import json
import os
import re
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()
SALT1, SALT2 = "a1b2c3d4", "e5f6a7b8"
STATE = {}


def reset():
    STATE.clear()
    STATE.update({
        "user": "nasadmin", "password": "fritz-test-pass", "users": ["nasadmin", "other"],
        "upnp": False, "tfa": True, "tfa_polls": 2, "tfa_seen": 0, "token_ok": False, "sid": "",
        "web_tfa_pending": False, "next_uid": 100, "logins_failed": 0,
        "googleauth": False, "totp": "123456", "web_tfa_ok": False,
        "excepted": [{"UID": "exc1", "name": "other.example"}], "rest_tfa_ok": False, "rest_pending": False,
        "rest_calls": [],
        "devices": [
            {"UID": "landevice1", "devicename": "nas-test", "localIpv4": "192.168.178.20",
             "interfaceId": "::211:32ff:fe12:3456", "active": True, "rules": []},
            {"UID": "landevice2", "devicename": "drucker", "localIpv4": "192.168.178.30",
             "interfaceId": "::42", "active": True,
             "rules": [{"UID": "rule1", "app": "IPP", "description": "IPP", "protocol": "TCP", "port": "631",
                        "endport": "631", "fwport": "631", "fwendport": "631", "accesstype": "ipv6",
                        "activated": "1", "state": "2", "type": "port"}]},
        ],
    })


reset()


def pbkdf2(pw):
    h1 = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(SALT1), 10)
    return hashlib.pbkdf2_hmac("sha256", h1, bytes.fromhex(SALT2), 10).hex()


def desc():
    return ('<?xml version="1.0"?><root xmlns="urn:dslforum-org:device-1-0"><device>'
            '<modelName>FRITZ!Box 6690 Cable</modelName><Display>FRITZ!OS 8.25</Display><serviceList>'
            '<service><serviceType>urn:dslforum-org:service:X_AVM-DE_UPnP:1</serviceType>'
            '<controlURL>/upnp/control/x_upnp</controlURL></service>'
            '<service><serviceType>urn:dslforum-org:service:X_AVM-DE_Auth:1</serviceType>'
            '<controlURL>/upnp/control/x_auth</controlURL></service>'
            '</serviceList></device></root>')


def soap(action, values):
    inner = "".join("<%s>%s</%s>" % (k, v, k) for k, v in values.items())
    return ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
            '<u:%sResponse xmlns:u="x">%s</u:%sResponse></s:Body></s:Envelope>' % (action, inner, action))


def fault(code):
    return ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
            '<s:Fault><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>%d</errorCode>'
            '<errorDescription>mock</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>' % code)


def parse_rule(text):
    return dict(p.split("=", 1) for p in text.split(";") if "=" in p)


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, body="", ctype="text/xml", headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode() if n else ""

    # --- TR-064 digest ---
    def _digest_ok(self, method):
        h = self.headers.get("Authorization", "")
        if not h.startswith("Digest "):
            return False
        f = dict(re.findall(r'(\w+)="?([^",]*)"?', h[7:]))
        if f.get("username") != STATE["user"]:
            return False
        ha1 = hashlib.md5(("%s:%s:%s" % (STATE["user"], "F!Box SOAP-Auth", STATE["password"])).encode()).hexdigest()
        ha2 = hashlib.md5(("%s:%s" % (method, f.get("uri", ""))).encode()).hexdigest()
        want = hashlib.md5(("%s:%s:%s:%s:auth:%s" % (ha1, f.get("nonce"), f.get("nc"), f.get("cnonce"), ha2))
                           .encode()).hexdigest()
        return want == f.get("response")

    def _rest(self, method, u, body):
        """REST API /api/v0/ (dns_excepted_domains, rights, boxusers)."""
        def send(status, obj):
            return self._send(status, json.dumps(obj), "application/json")
        if self.headers.get("Authorization") != "AVM-SID %s" % STATE["sid"] or not STATE["sid"]:
            return send(400, {"errors": [{"code": 3001, "message": "permission denied"}]})
        path = u.path[len("/api/v0/"):]
        STATE["rest_calls"].append("%s %s" % (method, path))
        data = json.loads(body) if body else {}
        if path == "generic/rights":
            if method == "PUT":
                if data.get("twofactor_auth_start") == "1":
                    STATE["rest_pending"], STATE["tfa_seen"] = True, 0
                if data.get("twofactor_auth_cancel") == "1":
                    STATE["rest_pending"] = False
                return send(200, {})
            if STATE["rest_pending"]:
                STATE["tfa_seen"] += 1
                if STATE["tfa_polls"] and STATE["tfa_seen"] >= STATE["tfa_polls"]:
                    STATE["rest_pending"], STATE["rest_tfa_ok"] = False, True
            methods = "button,dtmf,googleauth" if STATE["googleauth"] else "button,dtmf"
            return send(200, {"twofactor_auth_state": methods + ";1234" if STATE["rest_pending"] else "",
                              "twofactor_auth_active": "1" if STATE["rest_tfa_ok"] else "0",
                              "twofactor_auth_start_error": "", "boxuser_UID": "boxuser1"})
        if path == "generic/boxusers/user/boxuser1" and method == "PUT":
            if STATE["googleauth"] and STATE["rest_pending"] and data.get("googleauth_check_token") == STATE["totp"]:
                STATE["rest_pending"], STATE["rest_tfa_ok"] = False, True
                return send(200, {})
            return send(400, {"errors": [{"code": 2001, "message": "wrong token"}]})
        if path == "generic/dns_excepted_domains" and method == "GET":
            return send(200, {"domain": STATE["excepted"]})
        if path.startswith("generic/dns_excepted_domains/domain"):
            if STATE["tfa"] and not STATE["rest_tfa_ok"]:
                return send(400, {"errors": [{"code": 3008, "message": "second factor required"}]})
            STATE["rest_tfa_ok"] = False
            if method == "POST":
                STATE["next_uid"] += 1
                STATE["excepted"].append({"UID": "exc%d" % STATE["next_uid"], "name": data.get("name", "")})
                return send(200, {})
            if method == "DELETE":
                uid = path.rsplit("/", 1)[-1]
                STATE["excepted"] = [d for d in STATE["excepted"] if d["UID"] != uid]
                return send(200, {})
        return send(404, {"errors": [{"code": 404, "message": "endpoint does not exist"}]})

    def do_PUT(self):
        u = urllib.parse.urlsplit(self.path)
        body = self._body()
        with LOCK:
            return self._rest("PUT", u, body)

    def do_DELETE(self):
        u = urllib.parse.urlsplit(self.path)
        with LOCK:
            return self._rest("DELETE", u, "")

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        with LOCK:
            if u.path.startswith("/api/v0/"):
                return self._rest("GET", u, "")
            if u.path == "/tr64desc.xml":
                return self._send(200, desc())
            if u.path == "/login_sid.lua":
                users = "".join("<User>%s</User>" % n for n in STATE["users"])
                return self._send(200, "<SessionInfo><SID>0000000000000000</SID><Challenge>2$10$%s$10$%s"
                                       "</Challenge><BlockTime>0</BlockTime><Users>%s</Users></SessionInfo>"
                                  % (SALT1, SALT2, users))
        self._send(404)

    def do_POST(self):
        u = urllib.parse.urlsplit(self.path)
        body = self._body()
        with LOCK:
            if u.path.startswith("/api/v0/"):
                return self._rest("POST", u, body)
            if u.path == "/_mock":
                STATE.update(json.loads(body or "{}"))
                return self._send(200, json.dumps({k: v for k, v in STATE.items() if k != "password"}),
                                  "application/json")
            if u.path.startswith("/upnp/control/"):
                if not self._digest_ok("POST"):
                    return self._send(401, "", headers={"WWW-Authenticate": 'Digest realm="F!Box SOAP-Auth", '
                                                        'nonce="%s", algorithm=MD5, qop="auth"' % os.urandom(8).hex()})
                action = self.headers.get("SoapAction", "").split("#")[-1]
                token = re.search(r"<avm:token[^>]*>([^<]*)</avm:token>", body)
                if u.path.endswith("x_upnp"):
                    if action == "GetInfo":
                        return self._send(200, soap(action, {"NewEnable": "1" if STATE["upnp"] else "0",
                                                             "NewUPnPMediaServer": "0"}))
                    if action == "SetConfig":
                        if STATE["tfa"] and not (token and token.group(1) == "tok123" and STATE["token_ok"]):
                            return self._send(500, fault(866))
                        STATE["upnp"] = "<NewEnable>1</NewEnable>" in body
                        STATE["token_ok"] = False
                        return self._send(200, soap(action, {}))
                if u.path.endswith("x_auth"):
                    if action == "SetConfig" and "<NewAction>start</NewAction>" in body:
                        STATE["tfa_seen"], STATE["token_ok"] = 0, False
                        return self._send(200, soap(action, {"NewToken": "tok123",
                                                             "NewMethods": "button,dtmf;*11234"}))
                    if action == "SetConfig":
                        return self._send(200, soap(action, {}))
                    if action == "GetState":
                        STATE["tfa_seen"] += 1
                        ok = STATE["tfa_polls"] and STATE["tfa_seen"] >= STATE["tfa_polls"]
                        STATE["token_ok"] = bool(ok)
                        return self._send(200, soap(action, {"NewState": "authenticated" if ok else "waitingforauth"}))
                return self._send(500, fault(401))
            f = {k: v[0] for k, v in urllib.parse.parse_qs(body, keep_blank_values=True).items()}
            if u.path == "/login_sid.lua":
                if f.get("logout"):
                    STATE["sid"] = ""
                    return self._send(200, "<SessionInfo><SID>0000000000000000</SID></SessionInfo>")
                ok = f.get("username") == STATE["user"] and f.get("response") == "%s$%s" % (SALT2, pbkdf2(STATE["password"]))
                if not ok:
                    STATE["logins_failed"] += 1
                STATE["sid"] = os.urandom(8).hex() if ok else ""
                return self._send(200, "<SessionInfo><SID>%s</SID></SessionInfo>" % (STATE["sid"] or "0" * 16))
            if not STATE["sid"] or f.get("sid") != STATE["sid"]:
                return self._send(303, "")
            if u.path == "/twofactor.lua":
                if "tfa_googleauth_info" in f:
                    g = STATE["googleauth"]
                    return self._send(200, json.dumps({"googleauth": {"isAvailable": g, "isConfigured": g}}),
                                      "application/json")
                if "tfa_googleauth" in f:
                    good = STATE["googleauth"] and f["tfa_googleauth"] == STATE["totp"]
                    if good:
                        STATE["web_tfa_ok"] = True
                    return self._send(200, json.dumps({"err": 0 if good else 1}), "application/json")
                if "tfa_active" in f:
                    STATE["tfa_seen"] += 1
                    ok = STATE["web_tfa_ok"] or (STATE["tfa_polls"] and STATE["tfa_seen"] >= STATE["tfa_polls"])
                    STATE["web_tfa_ok"] = bool(ok)
                    return self._send(200, json.dumps({"done": bool(ok), "active": True}), "application/json")
                return self._send(200, "{}", "application/json")
            if u.path == "/data.lua":
                return self._send(200, json.dumps(self._data(f)), "application/json")
        self._send(404)

    def _data(self, f):
        page = f.get("page")
        devs = STATE["devices"]
        if page == "portoverview":
            return {"data": {"devices": [d for d in devs if d["rules"]]}}
        if page != "port_edit":
            return {"data": {}}
        if "edify" not in f:
            uid = f.get("uid")
            if uid:
                d = next((x for x in devs if x["UID"] == uid and x["rules"]), None)
                if d:
                    return {"data": {"device": {k: v for k, v in d.items() if k != "rules"},
                                     "ipv4exposedhostCount": "0", "showIpv6": True}}
            return {"data": {"devices": [{k: v for k, v in d.items() if k != "rules"} for d in devs if not d["rules"]],
                             "showIpv6": True, "ipv4exposedhostCount": "0"}}
        if STATE["tfa"] and "confirmed" not in f:
            STATE["tfa_seen"], STATE["web_tfa_ok"] = 0, False
            methods = "button,dtmf,googleauth;1234" if STATE["googleauth"] else "button,dtmf;1234"
            return {"data": {"edify": "twofactor", "twofactor": methods}}
        if STATE["tfa"] and not STATE.get("web_tfa_ok"):
            return {"data": {"edify": "saveerror", "saveerror": {"msg": "not confirmed"}}}
        STATE["web_tfa_ok"] = False
        dev = next((x for x in devs if x["UID"] == f.get("device")), None)
        if dev is None:
            return {"data": {"edify": "valerror", "valerror": {"msg": "no device"}}}
        for i in range(1, int(f.get("rulecount", "0")) + 1):
            r = parse_rule(f.get("rule%d" % i, ""))
            if r.get("rulestate") == "new":
                versions = ["ipv4", "ipv6"] if r["accesstype"] == "ipv4_ipv6" else [r["accesstype"]]
                for v in versions:
                    STATE["next_uid"] += 1
                    dev["rules"].append({"UID": "rule%d" % STATE["next_uid"], "app": r["app"], "description": r["app"],
                                         "protocol": r["protocol"], "port": r["port"], "endport": r["port"],
                                         "fwport": r["fwport"], "fwendport": r["fwendport"], "accesstype": v,
                                         "activated": r["activated"], "state": "2", "type": "port"})
            elif r.get("rulestate") == "edit":
                for x in dev["rules"]:
                    if x["UID"] == r.get("UID"):
                        x["activated"] = r["activated"]
            elif r.get("rulestate") == "delete":
                dev["rules"] = [x for x in dev["rules"] if x["UID"] != r.get("UID")]
        return {"data": {"edify": "ok"}}


def serve(host="127.0.0.1", port=0):
    srv = ThreadingHTTPServer((host, port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8056)
    a = ap.parse_args()
    print("mock FRITZ!Box on http://%s:%d" % (a.host, a.port), flush=True)
    ThreadingHTTPServer((a.host, a.port), H).serve_forever()
