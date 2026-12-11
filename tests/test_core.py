#!/usr/bin/env python3
"""Unit and integration tests for Advanced DNS (standard library only).

  python3 -m unittest discover -s tests -v

The integration tests start tests/mock_server.py on a free port (IPv4 and
IPv6 loopback) and run the real engine against it with a temporary data
directory. Nothing leaves the machine.
"""

import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import atexit
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src", "lib"))
sys.path.insert(0, HERE)

TMP = tempfile.mkdtemp(prefix="advdns-test-")
atexit.register(shutil.rmtree, TMP, True)
os.environ["ADVDNS_VAR"] = TMP
RT = tempfile.mkdtemp(prefix="advdns-rt-")
os.chmod(RT, 0o700)
atexit.register(shutil.rmtree, RT, True)
os.environ["ADVDNS_RUNTIME"] = RT
os.environ["ADVDNS_PKG"] = "AdvancedDNS-test"

from advdns import engine, log, netinfo, paths, store  # noqa: E402
import mock_fritz  # noqa: E402
import mock_server  # noqa: E402

NAS6 = "2a02:8108:1234:5600:211:32ff:fe12:3456"
NAS6_HEX = ipaddress.IPv6Address(NAS6).exploded.replace(":", "")
TEMP6_HEX = ipaddress.IPv6Address("2a02:8108:1234:5600:aaaa:bbbb:cccc:dddd").exploded.replace(":", "")
DOCKER6_HEX = ipaddress.IPv6Address("2a02:8108:1234:5601::2").exploded.replace(":", "")
ULA_HEX = ipaddress.IPv6Address("fd00::211:32ff:fe12:3456").exploded.replace(":", "")
LL_HEX = ipaddress.IPv6Address("fe80::211:32ff:fe12:3456").exploded.replace(":", "")

IF_INET6 = """00000000000000000000000000000001 01 80 10 80       lo
%s 02 40 00 00     eth0
%s 02 40 00 01     eth0
%s 05 40 00 80  docker0
%s 02 40 00 00     eth0
%s 02 40 20 80     eth0
""" % (NAS6_HEX, TEMP6_HEX, DOCKER6_HEX, ULA_HEX, LL_HEX)

ROUTE6 = "%s 00 %s 00 fe80000000000000000000000000000100000400 00000000 00000000 00000003 eth0\n" % (
    "0" * 32, "0" * 32)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class NetinfoTests(unittest.TestCase):
    def setUp(self):
        f = os.path.join(TMP, "if_inet6_unit")
        with open(f, "w") as fh:
            fh.write(IF_INET6)
        self.addrs = netinfo.read_if_inet6(f)

    def test_parse(self):
        self.assertEqual(len(self.addrs), 6)
        self.assertEqual(str(self.addrs[1]["addr"]), NAS6)
        self.assertEqual(self.addrs[1]["iface"], "eth0")

    def test_pick_skips_temporary_docker_ula_linklocal(self):
        addr, why = netinfo.pick_ipv6(self.addrs, routes={"eth0"})
        self.assertEqual((addr, why), (NAS6, "ok"))

    def test_pick_iface(self):
        addr, why = netinfo.pick_ipv6(self.addrs, "iface", "docker0")
        self.assertEqual(addr, "2a02:8108:1234:5601::2")
        self.assertEqual(netinfo.pick_ipv6(self.addrs, "iface", "eth9")[1], "no_ipv6_on_iface")

    def test_pick_iid(self):
        addr, _ = netinfo.pick_ipv6(self.addrs, iid="::1234:5678:9abc:def0")
        self.assertEqual(addr, "2a02:8108:1234:5600:1234:5678:9abc:def0")
        self.assertIsNone(netinfo.parse_iid("2a02::1"))  # more than 64 bits
        self.assertIsNone(netinfo.parse_iid("nonsense"))

    def test_default_gateway(self):
        from advdns import dnsq
        f = os.path.join(TMP, "route_unit")
        with open(f, "w") as fh:
            fh.write("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
                     "eth0\t00B2A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
                     "eth0\t00000000\t01B2A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n")
        self.assertEqual(dnsq.default_gateway_v4(f), "192.168.178.1")
        self.assertIsNone(dnsq.default_gateway_v4(os.path.join(TMP, "missing")))

    def test_pick_none(self):
        self.assertEqual(netinfo.pick_ipv6([]), (None, "no_global_ipv6"))

    def test_prefer_published(self):
        other = dict(self.addrs[1], addr=ipaddress.IPv6Address("2a02:8108:1234:5600::5"), flags=0x80)
        addr, _ = netinfo.pick_ipv6(self.addrs + [other], prefer="2a02:8108:1234:5600::5")
        self.assertEqual(addr, "2a02:8108:1234:5600::5")

    def test_classify(self):
        c = netinfo.classify_ipv4
        pub = {"addr": "80.187.10.20", "agree": True}
        self.assertEqual(c("auto", pub, {"ok": True, "wan": "", "status": "Connected"}, True),
                         ("unreachable", "router_no_ipv4"))
        self.assertEqual(c("auto", pub, {"ok": True, "wan": "192.0.0.2", "status": "Connected"}, True),
                         ("unreachable", "router_dslite"))
        self.assertEqual(c("auto", pub, {"ok": True, "wan": "100.64.1.2", "status": "Connected"}, True),
                         ("unreachable", "router_cgnat"))
        self.assertEqual(c("auto", pub, {"ok": True, "wan": "10.0.0.2", "status": "Connected"}, True),
                         ("unreachable", "router_cgnat"))
        self.assertEqual(c("auto", pub, {"ok": True, "wan": "80.187.10.20", "status": "Connected"}, True),
                         ("reachable", "router_match"))
        self.assertEqual(c("auto", pub, {"ok": True, "wan": "80.187.10.1", "status": "Connected"}, True),
                         ("unknown", "router_mismatch"))
        self.assertEqual(c("auto", pub, {"ok": True, "wan": "", "status": "Disconnected"}, True),
                         ("unknown", "router_disconnected"))
        self.assertEqual(c("auto", pub, {"ok": False, "error": "upnp_off"}, True), ("unknown", "no_router_info"))
        self.assertEqual(c("auto", {"addr": "100.64.3.4", "agree": True}, {}, True),
                         ("unreachable", "outside_not_public"))
        self.assertEqual(c("auto", {"addr": None, "agree": True}, {}, True), ("unreachable", "no_ipv4"))
        self.assertEqual(c("auto", {"addr": None, "agree": True}, {}, False), ("unknown", "offline"))
        self.assertEqual(c("auto", {"addr": None, "agree": False}, {}, True), ("unknown", "echo_mismatch"))
        self.assertEqual(c("unreachable", pub, {}, True), ("unreachable", "manual"))
        self.assertEqual(c("reachable", pub, {}, True), ("reachable", "manual"))
        self.assertEqual(c("reachable", {"addr": "192.168.1.2", "agree": True}, {}, True),
                         ("unknown", "no_public_ipv4"))


class ValidationTests(unittest.TestCase):
    def test_record(self):
        cfg = {"accounts": [{"id": "abcdef123456", "provider": "ionos"}]}
        r = store.validate_record({"name": "Git.Example.com.", "account": "abcdef123456"}, cfg)
        self.assertEqual(r["name"], "git.example.com")
        for bad in ({"name": "bad name", "account": "abcdef123456"},
                    {"name": "a.example.com", "account": "nope"},
                    {"name": "a.example.com", "account": "abcdef123456", "ttl": 5},
                    {"name": "a.example.com", "account": "abcdef123456", "a": "always"},
                    {"name": "a.example.com", "account": "abcdef123456", "ipv6_iid": "2a02::1"},
                    {"name": "a.example.com", "account": "abcdef123456", "aaaa": False, "a": "off"}):
            with self.assertRaises(store.ConfigError, msg=bad):
                store.validate_record(bad, cfg)

    def test_settings(self):
        s = store.validate_settings({"interval": "120", "ipv4_echo": "https://a.example\nhttps://b.example"})
        self.assertEqual(s["interval"], 120)
        self.assertEqual(s["ipv4_echo"], ["https://a.example", "https://b.example"])
        for bad in ({"interval": 5}, {"ipv4_mode": "x"}, {"ipv4_echo": ["http://plain.example"]},
                    {"upnp_url": "https://router"}, {"ipv4_echo": ['https://x" onload=']},
                    {"local_resolver": "router.local"}, {"public_resolver": "1.1.1.1:99999"}):
            with self.assertRaises(store.ConfigError, msg=bad):
                store.validate_settings(bad)


class EngineTests(unittest.TestCase):
    KEY = "pub.supersecretvalue123"

    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.srv = mock_server.serve("::", cls.port)
        cls.base = "http://127.0.0.1:%d" % cls.port
        cls.dns_local = mock_server.serve_dns("local")
        cls.dns_public = mock_server.serve_dns("public")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def mock(self, **kw):
        req = urllib.request.Request(self.base + "/_mock", data=json.dumps(kw).encode(), method="POST")
        return json.loads(urllib.request.urlopen(req).read())

    def records(self, zone="example.com"):
        return self.mock()["zones"][zone]

    def setUp(self):
        for d in (TMP, RT):
            for f in os.listdir(d):
                p = os.path.join(d, f)
                shutil.rmtree(p) if os.path.isdir(p) else os.unlink(p)
        paths.init_dirs()
        self.mock(key=self.KEY, zones={"example.com": [
            {"id": "a1", "name": "git.example.com", "type": "A", "content": "80.187.10.20", "ttl": 60,
             "prio": 0, "disabled": False},
            {"id": "o1", "name": "other.example.com", "type": "A", "content": "198.51.100.1", "ttl": 3600,
             "prio": 0, "disabled": False}], "example.org": []},
            echo4="80.187.10.20", echo6=NAS6, wan="", wan_status="Connected", fail={}, calls=[],
            rebind=False, aaaa_filter=False, rebind_skip=["control.example.org"], dslite=None)
        # Control name outside the "home network" for the rebind check.
        zones = self.mock()["zones"]
        zones["example.org"] = [
            {"id": "c4", "name": "control.example.org", "type": "A", "content": "198.51.100.53", "ttl": 60,
             "prio": 0, "disabled": False},
            {"id": "c6", "name": "control.example.org", "type": "AAAA", "content": "2a02:8108:ffff::53", "ttl": 60,
             "prio": 0, "disabled": False}]
        self.mock(zones=zones)
        self.if6 = os.path.join(TMP, "if_inet6")
        with open(self.if6, "w") as f:
            f.write(IF_INET6)
        with open(os.path.join(TMP, "ipv6_route"), "w") as f:
            f.write(ROUTE6)
        store.write_json(paths.DEV, {"ionos_api": self.base + "/dns", "if_inet6": self.if6,
                                     "ipv6_route": os.path.join(TMP, "ipv6_route"), "streak_gap": 0,
                                     "local_resolver": "127.0.0.1:%d" % self.dns_local,
                                     "public_resolver": "127.0.0.1:%d" % self.dns_public,
                                     "dns_control": "control.example.org"})
        cfg = store.load_config()
        cfg["settings"].update({"ipv4_echo": [self.base + "/echo/ipv4"],
                                "ipv6_echo": ["http://[::1]:%d/echo/ipv6" % self.port],
                                "upnp_url": self.base + "/igd/desc.xml", "notify": False})
        cfg["accounts"] = [{"id": "acc000000001", "provider": "ionos", "name": "IONOS"}]
        cfg["records"] = [dict(store.RECORD_DEFAULTS, id="rec000000001", account="acc000000001",
                               name="git.example.com")]
        store.save_config(cfg)
        store.save_secret("acc000000001", {"api_key": self.KEY})

    def set_record(self, **kw):
        cfg = store.load_config()
        cfg["records"][0].update(kw)
        store.save_config(cfg)

    def set_settings(self, **kw):
        cfg = store.load_config()
        cfg["settings"].update(kw)
        store.save_config(cfg)

    def by_type(self, name="git.example.com"):
        out = {}
        for r in self.records():
            if r["name"] == name:
                out.setdefault(r["type"], []).append(r["content"])
        return out

    def state(self, rtype):
        return store.load_state()["records"]["rec000000001"][rtype]

    def test_dslite_creates_aaaa_and_deletes_a_after_three_checks(self):
        engine.run()
        self.assertEqual(self.by_type(), {"A": ["80.187.10.20"], "AAAA": [NAS6]})
        self.assertEqual(self.state("A")["status"], "ipv4_unreachable_waiting")
        engine.run()
        self.assertIn("A", self.by_type())
        engine.run()
        self.assertEqual(self.by_type(), {"AAAA": [NAS6]})
        self.assertEqual(self.state("A")["status"], "ipv4_unreachable")
        # The other record in the zone is untouched.
        self.assertEqual(self.by_type("other.example.com"), {"A": ["198.51.100.1"]})
        net = store.load_state()["net"]
        self.assertEqual((net["verdict"], net["reason"]), ("unreachable", "router_no_ipv4"))

    def test_keep_mode_never_deletes(self):
        self.set_record(a_unreachable="keep")
        for _ in range(4):
            engine.run()
        self.assertEqual(self.by_type()["A"], ["80.187.10.20"])
        self.assertEqual(self.state("A")["status"], "ipv4_unreachable_kept")

    def test_unknown_verdict_leaves_a_alone(self):
        self.set_settings(upnp=False)
        for _ in range(4):
            engine.run()
        self.assertEqual(self.by_type()["A"], ["80.187.10.20"])
        self.assertEqual(self.state("A")["status"], "ipv4_unknown")

    def test_reachable_publishes_a(self):
        self.mock(echo4="5.9.10.11", wan="5.9.10.11")
        engine.run()
        self.assertEqual(self.by_type(), {"A": ["5.9.10.11"], "AAAA": [NAS6]})

    def test_manual_unreachable_deletes_at_once(self):
        self.set_settings(ipv4_mode="unreachable")
        engine.run()
        self.assertNotIn("A", self.by_type())

    def test_a_off_untouched(self):
        self.set_record(a="off")
        self.set_settings(ipv4_mode="unreachable")
        engine.run()
        self.assertIn("A", self.by_type())
        self.assertEqual(self.state("A")["status"], "off")

    def test_update_only_on_change(self):
        engine.run()
        self.mock(calls=[])
        engine.run()
        calls = self.mock()["calls"]
        self.assertFalse([c for c in calls if not c.startswith("GET")], calls)
        # AAAA is cached: no request for it at all; A is still waiting.
        self.assertEqual(len([c for c in calls if c.startswith("GET /dns/v1/zones/")]), 1, calls)

    def test_prefix_change_updates(self):
        engine.run()
        with open(self.if6, "w") as f:
            f.write(IF_INET6.replace(NAS6_HEX[:16], "2a028108beef0001"))
        engine.run()
        self.assertEqual(self.by_type()["AAAA"], ["2a02:8108:beef:1:211:32ff:fe12:3456"])

    def test_missing_ipv6_keeps_aaaa(self):
        engine.run()
        with open(self.if6, "w") as f:
            f.write("")
        engine.run(force=True)
        self.assertEqual(self.by_type()["AAAA"], [NAS6])
        self.assertEqual(self.state("AAAA")["status"], "no_global_ipv6")

    def test_disabled_record_untouched(self):
        recs = self.records()
        recs.append({"id": "d1", "name": "git.example.com", "type": "AAAA", "content": "2a02::dead",
                     "ttl": 60, "prio": 0, "disabled": True})
        self.mock(zones={"example.com": recs, "example.org": []})
        engine.run()
        self.assertEqual(self.by_type()["AAAA"], ["2a02::dead"])
        self.assertEqual(self.state("AAAA")["status"], "disabled_at_provider")

    def test_multiple_aaaa_replaced(self):
        recs = self.records()
        for i, c in enumerate(("2a02::1", "2a02::2")):
            recs.append({"id": "m%d" % i, "name": "git.example.com", "type": "AAAA", "content": c,
                         "ttl": 60, "prio": 0, "disabled": False})
        self.mock(zones={"example.com": recs, "example.org": []})
        engine.run()
        self.assertEqual(self.by_type()["AAAA"], [NAS6])

    def test_auth_failure_backs_off(self):
        store.save_secret("acc000000001", {"api_key": "pub.wrong"})
        res = engine.run()
        self.assertEqual(res["errors"], 2)
        st = self.state("AAAA")
        self.assertEqual((st["status"], st["error"]), ("error", "auth_failed"))
        self.assertGreater(st["next_try"], st["checked"] + 6 * 3600 - 5)
        res = engine.run()
        self.assertEqual(res["skipped"], 2)
        store.save_secret("acc000000001", {"api_key": self.KEY})
        res = engine.run(force=True)
        self.assertEqual(res["errors"], 0)
        self.assertNotIn("error", self.state("AAAA"))

    def test_server_error_retries_soon(self):
        self.mock(fail={"POST /dns/v1/zones/": 500})
        engine.run()
        st = self.state("AAAA")
        self.assertEqual(st["error"], "server_error")
        self.assertLessEqual(st["next_try"] - st["checked"], 60)
        self.mock(fail={})
        engine.run(force=True)
        self.assertEqual(self.by_type()["AAAA"], [NAS6])

    def test_server_error_once_per_account_and_retry_after(self):
        # A second record of the same account: after IONOS fails once, it is
        # not asked again in this run, and its Retry-After is honoured.
        cfg = store.load_config()
        cfg["records"].append(dict(store.RECORD_DEFAULTS, id="rec000000002", account="acc000000001",
                                   name="other.example.com"))
        store.save_config(cfg)
        self.mock(fail={"GET /dns/v1/zones": 500}, fail_headers={"Retry-After": "300"}, calls=[])
        engine.run()
        self.mock(fail={}, fail_headers={})
        calls = [c for c in self.mock()["calls"] if "/dns/v1/zones" in c]
        self.assertEqual(calls, ["FAILED GET /dns/v1/zones"])
        st = store.load_state()["records"]
        for rid in ("rec000000001", "rec000000002"):
            for t in ("AAAA",):
                self.assertEqual(st[rid][t]["error"], "server_error")
                self.assertEqual(st[rid][t]["next_try"] - st[rid][t]["checked"], 300)
        evs = [e for e in log.tail() if e["ev"] == "record_failed"]
        self.assertEqual(len(evs), 1)

    def test_rate_limit(self):
        self.mock(fail={"GET /dns/v1/zones": 429})
        engine.run()
        self.assertEqual(self.state("AAAA")["error"], "rate_limited")

    def test_zone_not_found(self):
        self.set_record(name="git.example.net")
        engine.run()
        self.assertEqual(self.state("AAAA")["error"], "zone_not_found")

    def test_secret_never_in_files_or_status(self):
        store.save_secret("acc000000001", {"api_key": "pub.wrong"})
        engine.run()
        store.save_secret("acc000000001", {"api_key": self.KEY})
        engine.run(force=True)
        from advdns import cli
        blob = json.dumps(cli.status())
        for p in (paths.LOG, paths.STATE, paths.CONFIG):
            with open(p) as f:
                blob += f.read()
        self.assertNotIn("supersecretvalue", blob)
        self.assertNotIn("pub.wrong", blob)
        self.assertEqual(oct(os.stat(os.path.join(paths.SECRETS, "acc000000001.json")).st_mode & 0o777), "0o600")

    def test_resolution_ok(self):
        engine.run()
        st = self.state("AAAA")
        self.assertFalse(st["rebind"])
        self.assertEqual(st["dns"]["local"], [NAS6])
        self.assertEqual(st["dns"]["public"], [NAS6])

    def test_rebind_protection_detected_and_cleared(self):
        self.mock(rebind=True)
        engine.run()
        st = self.state("AAAA")
        self.assertTrue(st["rebind"])
        self.assertEqual((st["dns"]["local"], st["dns"]["public"]), ([], [NAS6]))
        self.assertIn("rebind_suspected", [e["ev"] for e in log.tail()])
        self.mock(rebind=False)
        engine.run()
        self.assertFalse(self.state("AAAA")["rebind"])
        self.assertIn("rebind_cleared", [e["ev"] for e in log.tail()])

    def test_resolver_without_aaaa_is_no_rebind(self):
        # A forwarder that returns no AAAA records at all must not be reported
        # as rebind protection (seen with the Docker gateway of Virtual DSM).
        self.mock(aaaa_filter=True)
        engine.run()
        st = self.state("AAAA")
        self.assertFalse(st["rebind"])
        self.assertTrue(st["dns"]["local_no_type"])
        self.assertNotIn("rebind_suspected", [e["ev"] for e in log.tail()])
        # From rebind to "no AAAA at all": no "answers again" message.
        self.mock(aaaa_filter=False, rebind=True)
        engine.run(force=True)
        self.assertTrue(self.state("AAAA")["rebind"])
        self.mock(aaaa_filter=True, rebind=False)
        engine.run(force=True)
        self.assertNotIn("rebind_cleared", [e["ev"] for e in log.tail()])

    def test_resolution_check_off(self):
        self.set_settings(dns_check=False)
        self.mock(rebind=True)
        engine.run()
        self.assertNotIn("rebind", self.state("AAAA"))

    def test_dns_parser_nxdomain_and_nodata(self):
        from advdns import dnsq
        srv = ("127.0.0.1", self.dns_public)
        self.assertEqual(dnsq.query(srv, "nothing.example.com", "AAAA"), ("nxdomain", []))
        self.assertEqual(dnsq.query(srv, "other.example.com", "AAAA"), ("ok", []))
        self.assertEqual(dnsq.query(srv, "other.example.com", "A"), ("ok", ["198.51.100.1"]))
        self.assertEqual(dnsq.query(("127.0.0.1", free_port()), "x.example.com", "A", timeout=0.5), ("error", None))
        self.assertEqual(dnsq.parse_server("[2001:db8::1]:5353"), ("2001:db8::1", 5353))
        with self.assertRaises(ValueError):
            dnsq.parse_server("router.local")

    def test_quiet_runs_do_not_write_the_data_volume(self):
        # Disk sleep: once nothing changes, a run writes only to RAM (runtime
        # dir); state.json, the log and the data folders stay untouched.
        self.set_settings(upnp=False)  # verdict "unknown": nothing to remove
        engine.run()
        engine.run()

        def snapshot():
            out = {}
            for root, dirs, files in os.walk(TMP):
                for n in dirs + files:
                    st = os.stat(os.path.join(root, n))
                    out[os.path.join(root, n)] = (st.st_mtime_ns, st.st_ctime_ns, st.st_size)
            st = os.stat(TMP)
            out[TMP] = (st.st_mtime_ns, st.st_ctime_ns)
            return out

        before = snapshot()
        rt_before = os.stat(os.path.join(RT, "state.json")).st_mtime_ns
        import time as _t
        _t.sleep(0.05)
        for _ in range(3):
            engine.run()
        self.assertEqual(snapshot(), before)
        self.assertNotEqual(os.stat(os.path.join(RT, "state.json")).st_mtime_ns, rt_before)
        # A real change is written to the data volume.
        with open(self.if6, "w") as f:
            f.write(IF_INET6.replace(NAS6_HEX[:16], "2a028108beef0001"))
        engine.run()
        self.assertNotEqual(snapshot()[paths.STATE], before[paths.STATE])

    def test_lasting_dslite_stops_changing_state(self):
        for _ in range(25):
            engine.run()
        self.assertEqual(store.load_state()["net"]["streak"], 20)

    def test_hosts_lists_existing_names(self):
        from advdns.providers import get_provider
        recs = self.records()
        recs.append({"id": "w6", "name": "www.example.com", "type": "AAAA", "content": "2a02:8108::1", "ttl": 60,
                     "prio": 0, "disabled": False})
        recs.append({"id": "t1", "name": "txt.example.com", "type": "TXT", "content": "x", "ttl": 60,
                     "prio": 0, "disabled": False})
        zones = self.mock()["zones"]
        zones["example.com"] = recs
        self.mock(zones=zones)
        prov = get_provider({"provider": "ionos"}, {"api_key": self.KEY}, store.dev_overrides())
        hosts = {h["name"]: h for h in prov.hosts()}
        self.assertEqual(hosts["git.example.com"]["A"], ["80.187.10.20"])
        self.assertEqual(hosts["www.example.com"]["AAAA"], ["2a02:8108::1"])
        self.assertEqual(hosts["example.com"], {"name": "example.com", "zone": "example.com", "A": [], "AAAA": []})
        self.assertNotIn("txt.example.com", hosts)
        self.assertEqual(hosts["control.example.org"]["zone"], "example.org")
        # The same through api.cgi, with the names already managed.
        _, d = cgi_call({"action": "account_hosts", "id": "acc000000001"})
        self.assertTrue(d["ok"], d)
        self.assertEqual(d["managed"], ["git.example.com"])
        self.assertIn("www.example.com", [h["name"] for h in d["hosts"]])
        self.assertEqual(d["zones"], ["example.com", "example.org"])
        self.assertNotIn(self.KEY, json.dumps(d))
        store.save_secret("acc000000001", {"api_key": "pub.wrong"})
        _, d = cgi_call({"action": "account_hosts", "id": "acc000000001"})
        self.assertEqual(d["error"], "auth_failed")

    def test_dslite_reported_by_router(self):
        # FRITZ!Box: X_AVM_DE_GetDsliteStatus = 1 is proof, even with a WAN address.
        self.mock(dslite=True, wan="80.187.10.20")
        engine.run()
        net = store.load_state()["net"]
        self.assertEqual((net["verdict"], net["reason"]), ("unreachable", "router_dslite_tunnel"))
        self.assertTrue(net["router"]["dslite"])
        self.mock(dslite=False)
        engine.run()
        self.assertEqual(store.load_state()["net"]["verdict"], "reachable")

    def test_log_events(self):
        engine.run()
        evs = [e["ev"] for e in log.tail()]
        self.assertIn("record_set", evs)
        self.assertIn("ipv4_verdict", evs)


def cgi_call(body, user="admin", csrf="1", method="POST"):
    """Run api.cgi like DSM does, with tests/fake_authenticate.cgi."""
    group = os.path.join(TMP, "group")
    if not os.path.exists(group):
        with open(group, "w") as f:
            f.write("administrators:x:101:admin\n")
    data = json.dumps(body).encode()
    env = {"PATH": os.environ.get("PATH", ""), "ADVDNS_VAR": TMP, "ADVDNS_PKG": "AdvancedDNS-test",
           "ADVDNS_RUNTIME": RT, "ADVDNS_AUTH_CGI": os.path.join(HERE, "fake_authenticate.cgi"),
           "ADVDNS_GROUP_FILE": group, "REQUEST_METHOD": method,
           "CONTENT_LENGTH": str(len(data)), "HTTP_X_ADVDNS": csrf, "HTTP_X_SYNO_TOKEN": "t",
           "HTTP_X_FAKE_USER": user, "ADVDNS_NO_SPAWN": "1"}
    out = subprocess.run([sys.executable, "-IB", os.path.join(ROOT, "src", "ui", "api.cgi")], input=data,
                         env=env, capture_output=True).stdout.decode()
    head, _, payload = out.partition("\r\n\r\n")
    return head, json.loads(payload)


class CgiTests(unittest.TestCase):
    """api.cgi run like DSM runs it, with tests/fake_authenticate.cgi."""

    def setUp(self):
        for d in (TMP, RT):
            for f in os.listdir(d):
                p = os.path.join(d, f)
                shutil.rmtree(p) if os.path.isdir(p) else os.unlink(p)
        paths.init_dirs()
        with open(os.path.join(TMP, "group"), "w") as f:
            f.write("administrators:x:101:admin\n")
        store.write_json(paths.DEV, {"if_inet6": os.path.join(TMP, "none"), "ipv6_route": os.path.join(TMP, "none")})
        cfg = store.load_config()
        cfg["accounts"] = [{"id": "acc000000001", "provider": "ionos", "name": "IONOS"}]
        store.save_config(cfg)
        store.save_secret("acc000000001", {"api_key": "pub.cgisecretvalue"})

    def call(self, body, **kw):
        return cgi_call(body, **kw)

    def test_guards(self):
        self.assertIn("403", self.call({"action": "status"}, csrf="")[0])
        self.assertEqual(self.call({"action": "status"}, user="")[1]["error"], "not_logged_in")
        self.assertEqual(self.call({"action": "status"}, user="guest")[1]["error"], "not_admin")
        self.assertEqual(self.call({"action": "status"}, method="GET")[1]["error"], "method_not_allowed")
        head, d = self.call({"action": "status"})
        self.assertTrue(d["ok"])
        self.assertNotIn("cgisecretvalue", json.dumps(d))

    def test_records_add_several(self):
        rec = {"account": "acc000000001", "aaaa": True, "a": "auto", "a_unreachable": "keep", "ttl": 120}
        _, d = self.call({"action": "records_add", "record": rec, "names": ["nas.example.com", "Git.Example.com."]})
        self.assertTrue(d["ok"], d)
        cfg = store.load_config()
        self.assertEqual(sorted(r["name"] for r in cfg["records"]), ["git.example.com", "nas.example.com"])
        self.assertTrue(all(r["ttl"] == 120 and r["a_unreachable"] == "keep" for r in cfg["records"]))
        self.assertEqual(len({r["id"] for r in cfg["records"]}), 2)
        # Already present, duplicate in the list, invalid name: nothing is saved.
        for names, err in ((["new.example.com", "nas.example.com"], "duplicate_name"),
                           (["a.example.com", "a.example.com"], "duplicate_name"),
                           (["ok.example.com", "bad name"], "invalid_name"),
                           ([], "invalid_name")):
            _, d = self.call({"action": "records_add", "record": rec, "names": names})
            self.assertEqual(d.get("error"), err, names)
        self.assertEqual(len(store.load_config()["records"]), 2)


class FritzTests(unittest.TestCase):
    """FRITZ!Box access against tests/mock_fritz.py."""

    @classmethod
    def setUpClass(cls):
        cls.srv = mock_fritz.serve()
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        mock_fritz.reset()
        for d in (TMP, RT):
            for f in os.listdir(d):
                p = os.path.join(d, f)
                shutil.rmtree(p) if os.path.isdir(p) else os.unlink(p)
        paths.init_dirs()
        store.write_json(paths.DEV, {"fritz_tr064": self.base, "fritz_web": self.base,
                                     "if_inet6": os.path.join(TMP, "none"), "ipv6_route": os.path.join(TMP, "none")})
        from advdns import fritzcfg
        fritzcfg.save("fritz.box", "nasadmin", "fritz-test-pass", "")
        self.events = []

    def box(self, password="fritz-test-pass"):
        from advdns import fritz
        seen = self.events

        def second_factor(methods):
            seen.append(methods)
            return lambda: False
        return fritz.Box("fritz.box", "nasadmin", password, "", store.dev_overrides(), second_factor)

    def test_check_and_lists(self):
        b = self.box()
        facts = b.check()
        self.assertEqual(facts["model"], "FRITZ!Box 6690 Cable")
        self.assertFalse(facts["upnp_status"])
        sh = b.sharings()
        self.assertEqual([(s["name"], s["device"], s["ip_versions"]) for s in sh], [("IPP", "drucker", "ipv6")])
        self.assertNotIn("_raw", sh[0])
        devs = {d["name"]: d for d in b.devices()}
        self.assertEqual(devs["nas-test"]["address"], "192.168.178.20")
        self.assertTrue(devs["nas-test"]["ipv6"])
        b.close()

    def test_wrong_password(self):
        from advdns import fritz
        with self.assertRaises(fritz.FritzError) as e:
            self.box("wrong").check()
        self.assertEqual(e.exception.code, "fritz_auth_failed")

    def test_upnp_status_with_second_factor(self):
        b = self.box()
        b.set_upnp_status(True)
        self.assertTrue(mock_fritz.STATE["upnp"])
        self.assertEqual(self.events, [[{"m": "button"}, {"m": "dtmf", "code": "*11234"}]])

    def test_second_factor_not_given(self):
        from advdns import fritz
        mock_fritz.STATE["tfa_polls"] = 0
        b = self.box()
        b.second_factor = lambda methods: (lambda: True)  # cancelled at once
        with self.assertRaises(fritz.FritzError) as e:
            b.set_upnp_status(True)
        self.assertEqual(e.exception.code, "fritz_2fa_not_confirmed")
        self.assertFalse(mock_fritz.STATE["upnp"])

    def test_sharing_add_switch_remove(self):
        from advdns import fritz
        b = self.box()
        added = b.add_sharing("landevice1", "HTTPS git.example.com", "TCP", 443, 443, "ipv6")
        self.assertEqual([(s["device"], s["external_port"], s["ip_versions"], s["enabled"]) for s in added],
                         [("nas-test", "443", "ipv6", True)])
        self.assertEqual(self.events[-1], [{"m": "button"}, {"m": "dtmf", "code": "*11234"}])
        with self.assertRaises(fritz.FritzError) as e:
            b.add_sharing("landevice1", "again", "TCP", 443, 443, "ipv6")
        self.assertEqual(e.exception.code, "fritz_port_taken")
        with self.assertRaises(fritz.FritzError) as e:
            b.add_sharing("landevice1", "x", "TCP", 8443, 443, "ipv6")
        self.assertEqual(e.exception.code, "fritz_ipv6_ports_differ")
        sid = added[0]["id"]
        b.set_sharing_enabled(sid, False)
        self.assertFalse(next(s for s in b.sharings() if s["id"] == sid)["enabled"])
        b.remove_sharing(sid)
        self.assertNotIn(sid, [s["id"] for s in b.sharings()])

    def test_authenticator_code(self):
        # Only the authenticator app confirms (nobody presses a button): the
        # first code is wrong, the second right.
        mock_fritz.STATE.update(googleauth=True, tfa_polls=0)
        b = self.box()
        codes = ["000000", "123456"]
        results = []
        b.code_source = lambda: codes.pop(0) if codes else None
        b.code_result = results.append
        added = b.add_sharing("landevice1", "HTTPS", "TCP", 443, 443, "ipv6")
        self.assertEqual(len(added), 1)
        self.assertEqual(results, [False, True])
        self.assertEqual(self.events[-1][0], {"m": "app"})

    def test_authenticator_through_job(self):
        from advdns import jobs
        mock_fritz.STATE.update(googleauth=True, tfa_polls=0)
        jid = jobs.create("sharing_add", {"device_id": "landevice1", "name": "HTTPS", "protocol": "TCP",
                                          "external_port": 443, "internal_port": 443, "ip_versions": "ipv6"})
        import threading
        t = threading.Thread(target=jobs.run, args=(jid,))
        t.start()
        for _ in range(50):
            if jobs.read(jid)["state"] == "waiting_2fa":
                break
            import time as _t
            _t.sleep(0.1)
        self.assertEqual(jobs.read(jid)["methods"][0], {"m": "app"})
        _, d = cgi_call({"action": "fritz_job_code", "id": jid, "code": "12345x"})
        self.assertEqual(d["error"], "fritz_invalid_code")
        _, d = cgi_call({"action": "fritz_job_code", "id": jid, "code": "123456"})
        self.assertTrue(d["ok"], d)
        t.join(30)
        j = jobs.read(jid)
        self.assertEqual(j["state"], "done", j)
        self.assertFalse(j["code_error"])
        self.assertFalse(os.path.exists(os.path.join(RT, "jobs", jid + ".code")))

    def test_rebind_exceptions_with_button(self):
        b = self.box()
        self.assertEqual(b.rebind_exceptions(), [{"uid": "exc1", "name": "other.example"}])
        b.add_rebind_exception("Git.Example.com.")
        names = [d["name"] for d in b.rebind_exceptions()]
        self.assertEqual(names, ["git.example.com", "other.example"])
        self.assertEqual(self.events[-1], [{"m": "button"}, {"m": "dtmf", "code": "*11234"}])
        b.add_rebind_exception("git.example.com")  # already there: no change, no confirmation
        self.assertEqual(len(self.events), 1)
        uid = next(d["uid"] for d in b.rebind_exceptions() if d["name"] == "git.example.com")
        b.remove_rebind_exception(uid)
        self.assertEqual([d["name"] for d in b.rebind_exceptions()], ["other.example"])
        calls = mock_fritz.STATE["rest_calls"]
        self.assertIn("PUT generic/rights", calls)
        self.assertIn("POST generic/dns_excepted_domains/domain", calls)

    def test_rebind_exception_with_authenticator(self):
        mock_fritz.STATE.update(googleauth=True, tfa_polls=0)
        b = self.box()
        codes, results = ["999999", "123456"], []
        b.code_source = lambda: codes.pop(0) if codes else None
        b.code_result = results.append
        b.add_rebind_exception("nas.example.org")
        self.assertEqual(results, [False, True])
        self.assertEqual(self.events[-1][0], {"m": "app"})
        self.assertIn("nas.example.org", [d["name"] for d in b.rebind_exceptions()])

    def test_rebind_invalid_and_not_confirmed(self):
        from advdns import fritz
        b = self.box()
        with self.assertRaises(fritz.FritzError) as e:
            b.add_rebind_exception("bad name")
        self.assertEqual(e.exception.code, "fritz_invalid_hostname")
        mock_fritz.STATE["tfa_polls"] = 0
        b.second_factor = lambda methods: (lambda: True)
        with self.assertRaises(fritz.FritzError) as e:
            b.add_rebind_exception("x.example.com")
        self.assertEqual(e.exception.code, "fritz_2fa_not_confirmed")
        self.assertNotIn("x.example.com", [d["name"] for d in b.rebind_exceptions()])
        self.assertFalse(mock_fritz.STATE["rest_pending"])  # cancelled at the box

    def test_rest_session_renewed(self):
        b = self.box()
        b.rebind_exceptions()
        mock_fritz.STATE["sid"] = "expired000000000"  # the box ended the session
        self.assertEqual(len(b.rebind_exceptions()), 1)

    def test_cgi_rebind_job(self):
        _, d = cgi_call({"action": "fritz_check"})
        self.assertEqual(d["rebind_exceptions"], [{"uid": "exc1", "name": "other.example"}])
        _, d = cgi_call({"action": "fritz_job_start", "job": "rebind_add", "params": {"name": "git.example.com"}})
        _, j = cgi_call({"action": "fritz_job", "id": d["job"]})
        self.assertEqual(j["job"]["state"], "done", j)
        self.assertIn("git.example.com", [x["name"] for x in mock_fritz.STATE["excepted"]])

    def test_cgi_job_and_secrets(self):
        _, d = cgi_call({"action": "fritz_get"})
        self.assertTrue(d["configured"])
        self.assertNotIn("fritz-test-pass", json.dumps(d))
        _, d = cgi_call({"action": "fritz_check"})
        self.assertTrue(d["ok"], d)
        self.assertEqual(len(d["devices"]), 2)
        _, d = cgi_call({"action": "fritz_job_start", "job": "sharing_add",
                         "params": {"device_id": "landevice1", "name": "HTTPS", "protocol": "TCP",
                                    "external_port": 443, "internal_port": 443, "ip_versions": "ipv6"}})
        self.assertTrue(d["ok"], d)
        _, j = cgi_call({"action": "fritz_job", "id": d["job"]})
        self.assertEqual(j["job"]["state"], "done", j)
        _, d = cgi_call({"action": "fritz_save", "host": "fritz.box", "user": "nasadmin", "password": "wrong",
                         "fingerprint": ""})
        self.assertEqual(d["error"], "fritz_auth_failed")
        # The stored login is unchanged after a failed test.
        from advdns import fritzcfg
        self.assertEqual(store.load_secret(fritzcfg.SECRET_ID)["password"], "fritz-test-pass")
        blob = ""
        for root, _, files in os.walk(TMP):
            for n in files:
                if "secrets" not in root:
                    with open(os.path.join(root, n), errors="replace") as fh:
                        blob += fh.read()
        for root, _, files in os.walk(RT):
            for n in files:
                with open(os.path.join(root, n), errors="replace") as fh:
                    blob += fh.read()
        self.assertNotIn("fritz-test-pass", blob)


if __name__ == "__main__":
    unittest.main()
