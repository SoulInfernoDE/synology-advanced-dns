"""Tests of the additional providers (Cloudflare, Hetzner, deSEC, DynDNS2,
DuckDNS, dynv6, RFC 2136) against tests/mock_providers.py, through the real
engine. Run together with test_core.py:

  python3 -m unittest discover -s tests -v
"""

import base64
import os
import socket
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_core as tc  # noqa: E402
from advdns import engine, store  # noqa: E402
from advdns.providers import ProviderError, dyndns, rfc2136  # noqa: E402

NAS6 = tc.NAS6
KEY = tc.EngineTests.KEY


class _Base(unittest.TestCase):
    """Same environment as the engine tests (mock APIs, mock DNS, DS-Lite
    line: the router reports no IPv4)."""
    KEY = KEY
    setUpClass = tc.EngineTests.__dict__["setUpClass"]
    tearDownClass = tc.EngineTests.__dict__["tearDownClass"]
    mock = tc.EngineTests.mock
    records = tc.EngineTests.records

    def by_type(self, name="git.example.com"):
        out = {}
        for recs in self.mock()["zones"].values():
            for r in recs:
                if r["name"] == name:
                    out.setdefault(r["type"], []).append(r["content"])
        return out
    set_settings = tc.EngineTests.set_settings
    set_record = tc.EngineTests.set_record
    state = tc.EngineTests.state

    def setUp(self):
        tc.EngineTests.setUp(self)

    def use(self, provider, secret, dev=None, name="git.example.com", **account):
        dv = store.read_json(tc.paths.DEV, {})
        dv.update(dev or {})
        dv["lookup_server"] = "127.0.0.1:%d" % self.dns_public
        store.write_json(tc.paths.DEV, dv)
        cfg = store.load_config()
        cfg["accounts"] = [dict({"id": "acc000000001", "provider": provider, "name": provider}, **account)]
        cfg["records"][0]["name"] = name
        store.save_config(cfg)
        store.save_secret("acc000000001", secret)

    def calls(self, part):
        return [c for c in self.mock()["calls"] if part in c]


class RecordProviderTests(_Base):
    CASES = {
        "cloudflare": ({"api_token": KEY}, lambda b: {"cloudflare_api": b + "/cf/client/v4"}),
        "hetzner": ({"api_token": KEY}, lambda b: {"hetzner_api": b + "/hz/v1", "hetzner_poll": 0}),
        "desec": ({"token": KEY}, lambda b: {"desec_api": b + "/desec/api/v1"}),
    }

    def each(self):
        for name, (secret, dev) in self.CASES.items():
            with self.subTest(provider=name):
                self.setUp()
                self.mock(desec_min_ttl=60)
                self.use(name, secret, dev(self.base))
                yield name

    def test_dslite_sets_aaaa_and_removes_a(self):
        for _ in self.each():
            engine.run()
            self.assertEqual(self.by_type(), {"A": ["80.187.10.20"], "AAAA": [NAS6]})
            engine.run()
            engine.run()
            self.assertEqual(self.by_type(), {"AAAA": [NAS6]})
            self.assertEqual(self.state("A")["status"], "ipv4_unreachable")
            self.assertEqual(self.by_type("other.example.com"), {"A": ["198.51.100.1"]})

    def test_reachable_updates_a(self):
        for _ in self.each():
            self.mock(echo4="5.9.10.11", wan="5.9.10.11")
            engine.run()
            self.assertEqual(self.by_type(), {"A": ["5.9.10.11"], "AAAA": [NAS6]})
            self.mock(calls=[])
            engine.run()
            self.assertFalse([c for c in self.mock()["calls"] if not c.startswith("GET")])

    def test_wrong_token(self):
        for name in self.each():
            store.save_secret("acc000000001", {k: "wrong" for k in self.CASES[name][0]})
            engine.run()
            self.assertEqual(self.state("AAAA")["error"], "auth_failed")

    def test_hosts_listing(self):
        for name in self.each():
            from advdns.providers import get_provider
            cfg = store.load_config()
            prov = get_provider(cfg["accounts"][0], store.load_secret("acc000000001"), store.dev_overrides())
            self.assertIn("example.com", prov.check())
            hosts = {h["name"]: h for h in prov.hosts()}
            self.assertEqual(hosts["git.example.com"]["A"], ["80.187.10.20"])

    def test_cloudflare_proxied_left_alone(self):
        self.use("cloudflare", {"api_token": KEY}, {"cloudflare_api": self.base + "/cf/client/v4"})
        zones = self.mock()["zones"]
        zones["example.com"].append({"id": "p6", "name": "git.example.com", "type": "AAAA",
                                     "content": "2606:4700::1", "ttl": 1, "proxied": True})
        self.mock(zones=zones)
        engine.run()
        self.assertEqual(self.state("AAAA")["status"], "disabled_at_provider")
        self.assertEqual(self.by_type()["AAAA"], ["2606:4700::1"])

    def test_desec_raises_ttl_to_minimum(self):
        self.use("desec", {"token": KEY}, {"desec_api": self.base + "/desec/api/v1"})
        self.mock(desec_min_ttl=3600)
        engine.run()
        self.assertEqual(self.by_type()["AAAA"], [NAS6])
        aaaa = [r for r in self.records() if r["type"] == "AAAA"][0]
        self.assertEqual(aaaa["ttl"], 3600)
        # The raised TTL counts as the wanted one: no change on the next run.
        self.mock(calls=[])
        self.set_settings(verify_interval=300)
        engine.run(force=True)
        self.assertFalse([c for c in self.mock()["calls"] if c.startswith(("PATCH", "POST"))])

    def test_hetzner_failed_action(self):
        self.use("hetzner", {"api_token": KEY}, {"hetzner_api": self.base + "/hz/v1", "hetzner_poll": 0})
        self.mock(hz_action_result="error")
        engine.run()
        self.assertEqual(self.state("AAAA")["error"], "rejected")
        self.mock(hz_action_result="success")


class UpdateOnlyTests(_Base):
    def dyn(self, preset="custom", **kw):
        self.mock(**dict({"dyn_user": "u", "dyn_autofill": False}, **kw))
        self.use("dyndns2", {"password": KEY}, {"dyndns_url": "http://[::1]:%d/nic/update" % self.port},
                 preset=preset, username="u", url="")

    def test_dslite_sends_only_ipv6(self):
        self.dyn()
        engine.run()
        self.assertEqual(self.by_type(), {"A": ["80.187.10.20"], "AAAA": [NAS6]})
        sent = self.calls("/nic/update")
        self.assertEqual(len(sent), 1, sent)
        self.assertIn("myip=%s" % NAS6.replace(":", "%3A"), sent[0])
        self.assertNotIn("80.187", sent[0])
        self.assertIn("via=6", sent[0])  # IPv6 only: no IPv4 source address to take
        # The A record cannot be removed by this service: reported, not touched.
        for _ in range(3):
            engine.run()
        self.assertEqual(self.state("A")["status"], "ipv4_unreachable_cannot_remove")
        self.assertEqual(self.by_type()["A"], ["80.187.10.20"])
        self.assertEqual(len(self.calls("/nic/update")), 1)  # nothing changed, nothing sent

    def test_ipv4_filled_in_by_service_stops(self):
        self.dyn(dyn_autofill=True)
        engine.run()
        self.assertEqual(self.state("AAAA")["error"], "ipv4_filled_in")
        self.assertEqual(self.by_type()["A"], ["198.51.100.99"])

    def test_dynu_says_no_for_ipv4(self):
        self.dyn(preset="dynu")
        engine.run()
        sent = self.calls("/nic/update")
        self.assertIn("myip=no", sent[0])
        self.assertIn("myipv6=", sent[0])

    def test_reachable_sends_both_in_one_update(self):
        self.dyn()
        self.mock(echo4="5.9.10.11", wan="5.9.10.11")
        engine.run()
        self.assertEqual(self.by_type(), {"A": ["5.9.10.11"], "AAAA": [NAS6]})
        sent = self.calls("/nic/update")
        self.assertEqual(len(sent), 1, sent)
        self.assertIn("5.9.10.11%2C" + NAS6.replace(":", "%3A"), sent[0])

    def test_split_preset_two_updates(self):
        self.dyn(preset="selfhost")
        self.mock(echo4="5.9.10.11", wan="5.9.10.11")
        engine.run()
        self.assertEqual(self.by_type(), {"A": ["5.9.10.11"], "AAAA": [NAS6]})
        self.assertEqual(len(self.calls("/nic/update")), 2)

    def test_badauth(self):
        self.dyn()
        store.save_secret("acc000000001", {"password": "wrong"})
        engine.run()
        self.assertEqual(self.state("AAAA")["error"], "auth_failed")

    def test_duckdns(self):
        self.mock(zones=dict(self.mock()["zones"], **{"duckdns.org": [
            {"id": "d4", "name": "nas.duckdns.org", "type": "A", "content": "80.187.10.20", "ttl": 60}]}))
        self.use("duckdns", {"token": KEY}, {"duckdns_url": self.base + "/duck/update"}, name="nas.duckdns.org")
        engine.run()
        sent = self.calls("/duck/update")
        self.assertEqual(len(sent), 1)
        self.assertIn("domains=nas&", sent[0])
        self.assertNotIn("ip=&", sent[0])
        self.assertNotIn("&ip=", sent[0])
        self.assertEqual(self.by_type("nas.duckdns.org"), {"A": ["80.187.10.20"], "AAAA": [NAS6]})

    def test_duckdns_rejects_other_names(self):
        self.use("duckdns", {"token": KEY}, {"duckdns_url": self.base + "/duck/update"})
        engine.run()
        self.assertEqual(self.state("AAAA")["error"], "invalid_name")

    def test_dynv6_removes_a(self):
        self.mock(zones=dict(self.mock()["zones"], **{"home.dynv6.net": [
            {"id": "v4", "name": "home.dynv6.net", "type": "A", "content": "80.187.10.20", "ttl": 60}]}))
        self.use("dynv6", {"token": KEY}, {"dynv6_url": self.base + "/dynv6/api/update"}, name="home.dynv6.net")
        for _ in range(3):
            engine.run()
        self.assertEqual(self.by_type("home.dynv6.net"), {"AAAA": [NAS6]})
        self.assertTrue(any("ipv4=-" in c for c in self.calls("/dynv6/")))
        self.assertEqual(self.state("A")["status"], "ipv4_unreachable")


class DynDnsUnitTests(unittest.TestCase):
    def test_answers(self):
        dyndns.check_answer(200, "good 2001:db8::1")
        dyndns.check_answer(200, "nochg 2001:db8::1")
        dyndns.check_answer(204, "")
        for status, body, code, retry in ((200, "badauth", "auth_failed", False), (401, "", "auth_failed", False),
                                          (200, "nohost", "not_found", False), (200, "abuse", "rejected", False),
                                          (200, "good 127.0.0.1", "rejected", False),
                                          (200, "911", "server_error", True), (502, "", "server_error", True),
                                          (200, "<html>", "bad_response", False)):
            with self.assertRaises(ProviderError, msg=body) as cm:
                dyndns.check_answer(status, body)
            self.assertEqual((cm.exception.code, cm.exception.retry), (code, retry), body)
        with self.assertRaises(ProviderError) as cm:
            dyndns.check_answer(200, "911")
        self.assertEqual(cm.exception.retry_after, 1800)

    def test_family(self):
        self.assertEqual(dyndns._family(True, None), socket.AF_INET6)
        self.assertEqual(dyndns._family(False, None), socket.AF_UNSPEC)
        self.assertEqual(dyndns._family(True, "192.0.2.1"), socket.AF_UNSPEC)

    def test_custom_url_must_be_https(self):
        acc = {"provider": "dyndns2", "preset": "custom", "username": "u", "url": "http://x.example/nic/update"}
        with self.assertRaises(ProviderError) as cm:
            dyndns.DynDns2Provider(acc, {"password": "p"})
        self.assertEqual(cm.exception.code, "invalid_url")
        dyndns.DynDns2Provider(dict(acc, url="https://x.example/nic/update"), {"password": "p"})
        # A preset ignores the URL field.
        self.assertEqual(dyndns.DynDns2Provider(dict(acc, preset="strato"), {"password": "p"}).url,
                         dyndns.PRESETS["strato"]["url"])


class TsigTests(unittest.TestCase):
    SECRET = base64.b64decode("c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0")

    def answer(self, request, request_mac, rcode=0):
        head = request[:2] + struct.pack(">H", 0xA800 | rcode) + struct.pack(">HHHH", 1, 0, 0, 0)
        zone_end = 12 + len(rfc2136.wire_name("example.com")) + 4
        return rfc2136.sign(head + request[12:zone_end], "k.", "hmac-sha256", self.SECRET, prior_mac=request_mac)[0]

    def test_roundtrip_and_tamper(self):
        msg = struct.pack(">HHHHHH", 0x1234, 5 << 11, 1, 0, 0, 0) + rfc2136.wire_name("example.com") + \
            struct.pack(">HH", 6, 1)
        signed, mac = rfc2136.sign(msg, "k.", "hmac-sha256", self.SECRET)
        self.assertEqual(struct.unpack(">H", signed[10:12])[0], 1)  # ARCOUNT
        resp = self.answer(signed, mac)
        self.assertEqual(rfc2136.verify(resp, "k.", "hmac-sha256", self.SECRET, mac), 0)
        bad = bytearray(resp)
        bad[3] ^= 1  # change the RCODE after signing
        with self.assertRaises(ProviderError) as cm:
            rfc2136.verify(bytes(bad), "k.", "hmac-sha256", self.SECRET, mac)
        self.assertEqual(cm.exception.code, "tsig_bad_answer")
        with self.assertRaises(ProviderError):
            rfc2136.verify(resp, "k.", "hmac-sha256", b"other", mac)

    def test_unsigned_answer(self):
        msg = struct.pack(">HHHHHH", 1, 0xA805, 0, 0, 0, 0)
        with self.assertRaises(ProviderError) as cm:
            rfc2136.verify(msg, "k.", "hmac-sha256", self.SECRET, b"x" * 32)
        self.assertEqual(cm.exception.code, "tsig_missing")

    def test_server_parsing(self):
        self.assertEqual(rfc2136.split_server("ns.example.com"), ("ns.example.com", 53))
        self.assertEqual(rfc2136.split_server("192.0.2.1:5353"), ("192.0.2.1", 5353))
        self.assertEqual(rfc2136.split_server("2001:db8::1"), ("2001:db8::1", 53))
        self.assertEqual(rfc2136.split_server("[2001:db8::1]:5353"), ("2001:db8::1", 5353))
        for bad in ("", "a b", "x:99999", "x:y"):
            with self.assertRaises(ProviderError):
                rfc2136.split_server(bad)


class CgiAccountTests(unittest.TestCase):
    setUp = tc.CgiTests.setUp

    def save(self, **kw):
        return tc.cgi_call(dict({"action": "account_save"}, **kw))[1]

    def test_generic_fields(self):
        d = self.save(provider="dyndns2", name="Dyn", fields={"preset": "custom", "username": "u", "password": "p"})
        self.assertEqual((d.get("error"), d.get("field")), ("field_required", "url"))
        d = self.save(provider="dyndns2", name="Dyn",
                      fields={"preset": "custom", "username": "u", "password": "p", "url": "http://x.example/u"})
        self.assertEqual(d.get("error"), "invalid_url")
        d = self.save(provider="dyndns2", name="Dyn",
                      fields={"preset": "strato", "username": "u", "password": "geheim", "url": "ignored"})
        self.assertTrue(d["ok"], d)
        self.assertIsNone(d["zones"])
        acc = d["account"]
        self.assertEqual((acc["preset"], acc["url"]), ("strato", ""))
        with open(os.path.join(tc.TMP, "config.json")) as f:
            self.assertNotIn("geheim", f.read())
        self.assertEqual(store.load_secret(acc["id"]), {"password": "geheim"})
        # Editing without a new password keeps the stored one.
        d = self.save(id=acc["id"], name="Dyn 2", fields={"preset": "dynu", "username": "u2", "password": ""})
        self.assertTrue(d["ok"], d)
        self.assertEqual(store.load_secret(acc["id"]), {"password": "geheim"})
        d = self.save(provider="dyndns2", name="Dyn", fields={"preset": "nope", "username": "u", "password": "p"})
        self.assertEqual(d.get("error"), "invalid_field")
        _, st = tc.cgi_call({"action": "status"})
        self.assertIn("dyndns2", st["providers"])
        self.assertTrue(st["providers"]["dyndns2"]["update_only"])



class RetryAfterTests(unittest.TestCase):
    def test_parse(self):
        import email.utils
        import time
        from advdns.providers import parse_retry_after
        self.assertEqual(parse_retry_after("63"), 63)
        self.assertIsNone(parse_retry_after(""))
        self.assertIsNone(parse_retry_after(None))
        self.assertIsNone(parse_retry_after("soon"))
        later = email.utils.formatdate(time.time() + 120, usegmt=True)
        self.assertTrue(100 <= parse_retry_after(later) <= 120)
        self.assertEqual(parse_retry_after(email.utils.formatdate(time.time() - 50, usegmt=True)), 0)


class DsmWindowTests(unittest.TestCase):
    """Launch requests from other DSM apps (src/ui/AdvancedDNS.js); needs node."""

    def test_launch_handling(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        out = subprocess.run([node, os.path.join(os.path.dirname(os.path.abspath(__file__)), "dsm_window_test.js")],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)


if __name__ == "__main__":
    unittest.main()
