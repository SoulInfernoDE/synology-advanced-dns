#!/bin/bash
# advdns-diag.sh - read-only diagnosis of Advanced DNS on a Synology NAS.
#
# Runs on the NAS as root. Collects the package state, the event log and a
# few connection tests into a private RAM directory, masks host names, the
# user's domains and every public IP address, checks that none of them is
# left, and only then prints the report to stdout. Secrets (secrets/,
# FRITZ!Box password, API keys) are never read. Nothing on the system is
# changed; the RAM directory is deleted on exit.
#
# Usage: sudo ./advdns-diag.sh

set -u
umask 077
PATH=/usr/syno/bin:/usr/syno/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
[ "$(id -u)" = 0 ] || { echo "advdns-diag: must run as root" >&2; exit 1; }
command -v python3 >/dev/null || { echo "advdns-diag: python3 missing" >&2; exit 1; }

PKG=AdvancedDNS
VAR=/var/packages/$PKG/var
TGT=/var/packages/$PKG/target
BASE=$(mktemp -d /dev/shm/advdiag.XXXXXX)
trap 'rm -rf "$BASE"' EXIT INT TERM
RAW=$BASE/raw
mkdir -p "$RAW"

run() {  # run NAME 'command'
    timeout 60 bash -c "$2" >"$RAW/$1" 2>&1 || echo "[exit $?]" >>"$RAW/$1"
}

{ hostname; sed -n 's/^hostname="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' /etc/synoinfo.conf; } >"$BASE/hostnames" 2>/dev/null

run time 'date -R; date +%s'
run dsm 'grep -E "^(productversion|buildnumber|smallfixnumber)=" /etc.defaults/VERSION'
run package "synopkg version $PKG; synopkg status $PKG"
run package-files "ls -la --time-style=full-iso /var/packages/$PKG/ $VAR $VAR/logs"
run package-history "grep -h -i '$PKG' /var/log/synopkg.log /var/log/messages 2>/dev/null | grep -i -E 'install|upgrade|start|stop' | tail -30"
run service "p=\$(cat $VAR/service.pid 2>/dev/null); echo pid=\$p; [ -n \"\$p\" ] && ps -o pid,etime,args -p \"\$p\"; ls -la /dev/shm/ | grep advdns"
run status "$TGT/bin/advanced-dns status"
run log "cat $VAR/logs/advanced-dns.log.1 $VAR/logs/advanced-dns.log 2>/dev/null | tail -n 3000"
run python "python3 --version"
# Connection tests without any key: status code, server address family, wait hint
[ -n "${ADVDIAG_NO_HTTP:-}" ] || for fam in 4 6; do
    for u in https://api.hosting.ionos.com/dns/v1/zones https://www.ionos.de/ https://www.google.com/generate_204; do
        echo "== IPv$fam $u" >>"$RAW/http"
        timeout 30 curl -$fam -sS -o /dev/null -D - -w 'result: %{http_code} remote=%{remote_ip} time=%{time_total}\n' \
            -A AdvancedDNS-diag "$u" 2>&1 | grep -i -E '^(HTTP/|retry-after|server:|result:|curl:)' >>"$RAW/http"
    done
done

cat >"$BASE/mask.py" <<'PYEOF'
import ipaddress, json, os, re, sys, time, collections

RAW, HOSTS = sys.argv[1], sys.argv[2]
files = {f: open(os.path.join(RAW, f), encoding="utf-8", errors="replace").read() for f in sorted(os.listdir(RAW))}
secret_names, ips = set(), set()

# Names to hide: the NAS host name, every managed record and its domain.
for h in open(HOSTS, encoding="utf-8", errors="replace").read().split():
    if len(h) >= 3:
        secret_names.add(h.lower())
try:
    st = json.loads(files.get("status", "{}"))
except ValueError:
    st = {}
for r in st.get("records", []) or []:
    n = str(r.get("name", "")).lower()
    if n:
        secret_names.add(n)
        parts = n.split(".")
        if len(parts) >= 2:
            secret_names.add(".".join(parts[-2:]))
# Login names (FRITZ!Box user, DynDNS user, TSIG key name) count as secrets too.
USER_KEYS = ("user", "username", "key_name", "fritz_user")

def collect_users(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in USER_KEYS and isinstance(v, str) and len(v) >= 2:
                secret_names.add(v.lower())
            else:
                collect_users(v)
    elif isinstance(obj, list):
        for v in obj:
            collect_users(v)

collect_users(st)
for ln in files.get("log", "").splitlines():
    try:
        collect_users(json.loads(ln))
    except ValueError:
        pass
ALLOW = ("ionos.com", "ionos.de", "google.com", "cloudflare.com", "example.com", "example.org", "example.net",
         "one.one.one.one", "ipify.org", "icanhazip.com", "ident.me", "github.com", "synology.com")
DOMAIN = re.compile(r"(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])", re.I)
NOT_TLD = {"json", "jsonl", "log", "sh", "py", "conf", "pid", "cgi", "js", "css", "html", "txt", "spk", "lock",
           "tmp", "local", "box", "xml", "lua", "so", "d"}
for text in files.values():
    for m in DOMAIN.finditer(text):
        d = m.group(1).lower().rstrip(".")
        tld = d.rsplit(".", 1)[-1]
        if tld in NOT_TLD or any(d == a or d.endswith("." + a) for a in ALLOW):
            continue
        if re.fullmatch(r"[\d.]+", d):
            continue
        secret_names.add(d)

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6 = re.compile(r"(?<![\w:])(?=[0-9a-f:]*:[0-9a-f]*:)[0-9a-f:]{2,39}(?![\w:])", re.I)
names6, names4, net6 = {}, {}, {}

def ip_sub(m):
    s = m.group(0)
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return s
    if not ip.is_global:
        return s
    ips.add(s.lower())
    if ip.version == 4:
        return names4.setdefault(s, "<pub4-%d>" % (len(names4) + 1))
    net = str(ipaddress.ip_network(s + "/64", strict=False).network_address)
    n = net6.setdefault(net, len(net6) + 1)
    return names6.setdefault(s.lower(), "<pub6-net%d-%d>" % (n, len([k for k in names6]) + 1))

order = sorted(secret_names, key=len, reverse=True)
labels = {}

def mask(text):
    text = IPV4.sub(ip_sub, text)
    text = IPV6.sub(ip_sub, text)
    for n in order:
        rep = labels.setdefault(n, "<name%d>" % (len(labels) + 1))
        text = re.sub(r"(?i)(?<![\w-])" + re.escape(n) + r"(?![\w-])", rep, text)
    return text

out = []
def section(title, body):
    out.append("==== " + title)
    out.append(body.rstrip())

for f in ("time", "dsm", "package", "package-files", "package-history", "service", "python", "http"):
    if f in files:
        section(f, files[f])

# Status without the big settings noise: records and their state.
if st:
    rec_state = (st.get("state") or {}).get("records", {})
    lines = ["version: %s  service: %s" % (st.get("version"), st.get("service"))]
    lines.append("settings: " + json.dumps({k: v for k, v in (st.get("settings") or {}).items()
                                            if k in ("interval", "verify_interval", "ipv4_mode", "upnp", "delete_after", "dns_check")}))
    for a in st.get("accounts", []):
        lines.append("account %s: provider=%s has_key=%s" % (a.get("id"), a.get("provider"), a.get("has_key")))
    net = (st.get("state") or {}).get("net", {})
    lines.append("net: " + json.dumps({k: net.get(k) for k in ("verdict", "reason", "ipv4", "router")}))
    lines.append("last run: " + json.dumps((st.get("state") or {}).get("last")))
    for r in st.get("records", []):
        s = rec_state.get(r.get("id"), {})
        lines.append("record %s (%s, account %s, enabled=%s, a=%s/%s, ttl=%s)" % (
            r.get("name"), r.get("id"), r.get("account"), r.get("enabled"), r.get("a"), r.get("a_unreachable"), r.get("ttl")))
        for t in ("AAAA", "A"):
            ts = s.get(t, {})
            lines.append("   %-4s status=%s error=%s detail=%s fails=%s next_try=%s verified=%s changed=%s" % (
                t, ts.get("status"), ts.get("error"), ts.get("detail"), ts.get("fails"),
                time.strftime("%Y-%m-%d %H:%M", time.localtime(ts["next_try"])) if ts.get("next_try") else None,
                time.strftime("%Y-%m-%d %H:%M", time.localtime(ts["verified"])) if ts.get("verified") else None,
                time.strftime("%Y-%m-%d %H:%M", time.localtime(ts["changed"])) if ts.get("changed") else None))
    section("status", "\n".join(lines))
else:
    section("status (raw)", files.get("status", ""))

# Event log: counts, error timeline and the newest entries.
events = []
for ln in files.get("log", "").splitlines():
    try:
        events.append(json.loads(ln))
    except ValueError:
        pass
if events:
    c = collections.Counter((e.get("lvl"), e.get("ev")) for e in events)
    section("log: %d events from %s to %s" % (len(events), time.strftime("%Y-%m-%d %H:%M", time.localtime(events[0]["t"])),
                                              time.strftime("%Y-%m-%d %H:%M", time.localtime(events[-1]["t"]))),
            "\n".join("%6d %-5s %s" % (n, k[0], k[1]) for k, n in c.most_common()))
    fails = collections.Counter()
    first = {}
    for e in events:
        if e.get("ev") == "record_failed":
            a = e.get("a", {})
            key = "%s | %s" % (a.get("error"), a.get("detail"))
            fails[key] += 1
            first.setdefault(key, e["t"])
    section("record_failed by error | detail (first seen)",
            "\n".join("%6d %s (first %s)" % (n, k, time.strftime("%Y-%m-%d %H:%M", time.localtime(first[k])))
                      for k, n in fails.most_common()) or "none")
    per_day = collections.Counter()
    for e in events:
        per_day[(time.strftime("%Y-%m-%d", time.localtime(e["t"])), e.get("ev"))] += 1
    days = sorted({d for d, _ in per_day})[-10:]
    evs = ("record_set", "record_failed", "record_recovered", "ipv4_verdict", "service_started", "run_crashed")
    rows = ["%-10s " % "day" + " ".join("%16s" % x for x in evs)]
    for d in days:
        rows.append("%-10s " % d + " ".join("%16d" % per_day.get((d, x), 0) for x in evs))
    section("events per day", "\n".join(rows))
    section("newest 120 events", "\n".join(
        "%s %-5s %s %s" % (time.strftime("%m-%d %H:%M:%S", time.localtime(e["t"])), e.get("lvl"), e.get("ev"),
                           json.dumps(e.get("a", {}), sort_keys=True)) for e in events[-120:]))
else:
    section("log", files.get("log", "")[-4000:] or "empty")

report = mask("\n".join(out) + "\n")
# Self-check: no name or public address may be left.
low = report.lower()
left = [n for n in secret_names if re.search(r"(?<![\w-])" + re.escape(n) + r"(?![\w-])", low)]
left += [i for i in ips if i in low]
if left:
    sys.stderr.write("advdns-diag: masking incomplete (%d items), nothing printed\n" % len(left))
    sys.exit(3)
sys.stdout.write(report)
PYEOF
python3 -I "$BASE/mask.py" "$RAW" "$BASE/hostnames"
