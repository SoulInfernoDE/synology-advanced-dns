#!/usr/bin/env python3
"""Check the UI catalogs: every key the UI and the backend can produce is in
the English base catalog, and the other catalogs have exactly its keys."""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "src" / "ui"
LIB = ROOT / "src" / "lib" / "advdns"
js = (UI / "app.js").read_text(encoding="utf-8")
en = json.loads((UI / "i18n" / "en.json").read_text(encoding="utf-8"))

used = set(re.findall(r'\bt(?:Or)?\("([a-z0-9_.]+)"', js))
used = {k for k in used if not k.endswith((".", "_"))}
# Keys built at runtime.
used |= {"fritz.tfa_" + m for m in ("button", "dtmf", "app", "box", "other")}
used |= {"fritz.job_" + a for a in ("upnp_status", "sharing_add", "sharing_enable", "sharing_remove", "rebind_add",
                                     "rebind_remove")}
used |= {"fritz.versions_" + v for v in ("ipv4", "ipv6", "ipv4_ipv6")}
used |= {"tab." + x for x in re.search(r"const TABS = \[([^\]]*)\]", js).group(1).replace('"', "").replace(" ", "").split(",")}
used |= {"help.%s.%s" % (x, y) for x in re.search(r"const FAQ = \[([^\]]*)\]", js).group(1).replace('"', "").replace(" ", "").split(",") for y in "qa"}
used |= {"verdict." + v for v in ("reachable", "unreachable", "unknown")}
used |= {"log.lvl_" + v for v in ("info", "warn", "error")}
used |= {"records.unreach_%s_short" % v for v in ("delete", "keep")}

backend = "".join(p.read_text(encoding="utf-8") for p in list(LIB.rglob("*.py")) + [UI / "api.cgi"])
codes = set(re.findall(r'(?:ConfigError|ProviderError|FritzError|fail|deny)\("([a-z_0-9]+)"', backend))
codes |= set(re.findall(r'error="(fritz_[a-z_0-9]+)"', backend))
codes |= set(re.findall(r'"error":\s*"([a-z_0-9]+)"', backend))
codes |= {"network", "bad_response"}
used |= {"err." + c for c in codes}
used |= {"reason." + r for r in re.findall(r'return (?:\(?)"(?:reachable|unreachable|unknown)", "([a-z_]+)"', backend)}
used |= {"reason." + r for r in re.findall(r'\("unreachable", "([a-z_]+)"\)|\("unknown", "([a-z_]+)"\)', backend) for r in r if r}
used |= {"ev." + e for e in re.findall(r'log\.(?:info|warn|error)\(\s*"([a-z_0-9]+)"', backend)}
st = set(re.findall(r'return (?:None|"[a-z]+"), (?:None|addr|value|net\["ipv4"\]), "([a-z_0-9]+)"', backend))
st |= set(re.findall(r'return None, "([a-z_0-9]+)"', backend))
st |= set(re.findall(r'"status": "([a-z_0-9]+)"', backend)) | set(re.findall(r'\["status"\] = "([a-z_0-9]+)"', backend))
st |= {"pending", "error", "ipv4_unreachable_kept"}
used |= {"st." + s for s in st}
used |= {"change." + c for c in re.findall(r'return "(created|updated|replaced|deleted)"', backend) if c != "deleted"}

errors = []
missing = sorted(k for k in used if k not in en)
if missing:
    errors.append("missing in en.json: " + ", ".join(missing))
for cat in sorted((UI / "i18n").glob("*.json")):
    if cat.name == "en.json":
        continue
    data = json.loads(cat.read_text(encoding="utf-8"))
    extra = sorted(k for k in data if k not in en)
    absent = sorted(k for k in en if k not in data)
    if extra:
        errors.append("unknown keys in %s: %s" % (cat.name, ", ".join(extra)))
    if absent:
        errors.append("untranslated in %s: %s" % (cat.name, ", ".join(absent)))
    for k, v in data.items():
        if set(re.findall(r"\{(\w+)\}", v)) != set(re.findall(r"\{(\w+)\}", en.get(k, ""))):
            errors.append("placeholders differ in %s: %s" % (cat.name, k))
literals = set(re.findall(r'"([a-z_0-9]+)"', backend))
unused = sorted(k for k in en if k not in used and not k.startswith(("help.",))
                and not (k.split(".", 1)[0] in ("reason", "st", "ev") and k.split(".", 1)[1] in literals))
if unused:
    print("note: possibly unused keys: " + ", ".join(unused))
if errors:
    print("\n".join(errors))
    sys.exit(1)
print("i18n ok: %d keys used, %d in en.json" % (len(used), len(en)))
