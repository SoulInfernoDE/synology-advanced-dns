/* Advanced DNS web interface. Plain JavaScript, no external dependencies,
 * so it works on a NAS without internet access to CDNs. All texts come from
 * the catalogs in i18n/ (English is the base and the fallback). */
(function () {
  "use strict";

  // ---------------------------------------------------------------------------
  // i18n
  // ---------------------------------------------------------------------------

  const I18N = { lang: "en", base: {}, cat: {} };

  // Available catalogs (BCP 47 code -> language name in that language).
  const LANGS = {
    en: "English",
    de: "Deutsch"
  };

  // DSM language codes -> catalog. Unknown codes use English.
  const DSM_LANGS = { enu: "en", ger: "de" };

  function browserLang(tag) {
    const base = (tag || "en").toLowerCase().slice(0, 2);
    return LANGS[base] ? base : "en";
  }

  function detectLang() {
    const q = new URLSearchParams(location.search).get("lang");
    if (q && LANGS[q]) return q;
    try {
      const saved = localStorage.getItem("advdns.lang");
      if (saved && LANGS[saved]) return saved;
    } catch (e) { /* storage unavailable */ }
    try {
      const dsm = window.parent && window.parent.SYNO && window.parent.SYNO.SDS &&
        window.parent.SYNO.SDS.Session && window.parent.SYNO.SDS.Session.lang;
      if (dsm && dsm !== "def") return DSM_LANGS[dsm] || "en";
    } catch (e) { /* not inside DSM */ }
    return browserLang(navigator.language);
  }

  async function loadI18n() {
    I18N.lang = detectLang();
    I18N.base = await fetch("i18n/en.json", { cache: "no-store" }).then((r) => r.json());
    I18N.cat = I18N.base;
    if (I18N.lang !== "en") {
      try {
        I18N.cat = await fetch("i18n/" + I18N.lang + ".json", { cache: "no-store" }).then((r) => r.json());
      } catch (e) {
        I18N.cat = I18N.base;
      }
    }
    document.documentElement.lang = I18N.lang;
  }

  function t(key, vars) {
    let s = I18N.cat[key];
    if (s === undefined) s = I18N.base[key];
    if (s === undefined) s = key;
    if (vars) s = s.replace(/\{(\w+)\}/g, (m, k) => (vars[k] !== undefined && vars[k] !== null ? String(vars[k]) : m));
    return s;
  }

  // Translation with a fallback when the key is unknown.
  function tOr(key, fallback, vars) {
    const s = t(key, vars);
    return s === key ? fallback : s;
  }

  function fmtDate(epoch) {
    if (!epoch) return "–";
    return new Intl.DateTimeFormat(I18N.lang, { dateStyle: "medium", timeStyle: "medium" })
      .format(new Date(epoch * 1000));
  }

  function fmtAgo(epoch, now) {
    if (!epoch) return t("common.never");
    const s = Math.max(0, (now || Date.now() / 1000) - epoch);
    if (s < 90) return t("common.ago_s", { n: Math.round(s) });
    if (s < 5400) return t("common.ago_m", { n: Math.round(s / 60) });
    if (s < 129600) return t("common.ago_h", { n: Math.round(s / 3600) });
    return fmtDate(epoch);
  }

  // ---------------------------------------------------------------------------
  // DOM helpers (no innerHTML with data, everything goes through textContent)
  // ---------------------------------------------------------------------------

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === "class") node.className = v;
        else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
        else if (v === true) node.setAttribute(k, "");
        else node.setAttribute(k, v);
      }
    }
    for (const c of children.flat(Infinity)) {
      if (c === undefined || c === null || c === false) continue;
      node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
  }

  function fill(node, ...kids) {
    node.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
  }

  function button(label, opts) {
    opts = opts || {};
    return el("button", {
      type: "button",
      class: "btn " + (opts.kind || "secondary") + (opts.small ? " small" : ""),
      onclick: opts.onclick,
      disabled: opts.disabled
    }, label);
  }

  function field(label, control, help) {
    const id = "f" + Math.random().toString(36).slice(2, 9);
    control.id = id;
    return el("div", { class: "field" }, el("label", { for: id }, label), control,
      help ? el("div", { class: "help" }, help) : null);
  }

  function input(attrs) {
    return el("input", Object.assign({ type: "text", autocomplete: "off", spellcheck: "false" }, attrs));
  }

  function select(options, value) {
    const s = el("select", null, options.map(([v, label]) => el("option", { value: v }, label)));
    s.value = value;
    return s;
  }

  function check(label, checked) {
    const box = el("input", { type: "checkbox" });
    box.checked = !!checked;
    return { box: box, node: el("label", { class: "check" }, box, el("span", null, label)) };
  }

  function notice(kind, ...content) {
    return el("div", { class: "notice " + kind }, ...content);
  }

  function pill(kind, text) {
    return el("span", { class: "pill " + kind }, text);
  }

  let toastTimer = null;
  function toast(msg, kind) {
    const box = document.getElementById("toast");
    box.textContent = msg;
    box.className = "toast " + (kind || "");
    box.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { box.hidden = true; }, 4500);
  }

  // ---------------------------------------------------------------------------
  // API
  // ---------------------------------------------------------------------------

  function synoToken() {
    try {
      return window.parent.SYNO.SDS.Session.SynoToken || "";
    } catch (e) {
      return "";
    }
  }

  async function api(action, params) {
    const headers = { "X-ADVDNS": "1", "Content-Type": "application/json" };
    const token = synoToken();
    if (token) headers["X-SYNO-TOKEN"] = token;
    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), 45000);
    let res;
    try {
      res = await fetch("api.cgi", {
        method: "POST", headers: headers, credentials: "same-origin", signal: abort.signal,
        body: JSON.stringify(Object.assign({ action: action }, params || {}))
      });
    } catch (e) {
      return { ok: false, error: "network" };
    } finally {
      clearTimeout(timer);
    }
    try {
      return await res.json();
    } catch (e) {
      return { ok: false, error: "bad_response" };
    }
  }

  function errText(code, detail) {
    if (!code) return t("err.unknown");
    return tOr("err." + code, t("err.unknown_code", { code: code })) + (detail ? " (" + detail + ")" : "");
  }

  // ---------------------------------------------------------------------------
  // Anonymized view: hides addresses and names, e.g. for screenshots. Only
  // the display changes; forms always show the real values.
  // ---------------------------------------------------------------------------

  const ANON_KEY = "advdns.anon";
  const DOT = "\u2022\u2022\u2022";

  function anonOn() {
    try { return localStorage.getItem(ANON_KEY) === "1"; } catch (e) { return false; }
  }

  function anonName(name) {
    const labels = String(name).split(".");
    return labels.map((l, i) => (i === labels.length - 1 && labels.length > 1) ? l : (l.charAt(0) + DOT)).join(".");
  }

  function anonV4(a) {
    return a.split(".")[0] + "." + [DOT, DOT, DOT].join(".");
  }

  function anonV6(a) {
    return a.split(":")[0] + ":" + DOT + ":" + DOT + "::" + DOT;
  }

  // Names the view knows about (records and zones), longest first.
  function knownNames() {
    const names = new Set();
    for (const r of (S.data && S.data.records) || []) names.add(r.name);
    for (const z of S.zones || []) names.add(z);
    return [...names].sort((a, b) => b.length - a.length);
  }

  // anon(text): text with IPv4/IPv6 addresses and known names masked.
  function anon(text) {
    if (!S.anon || text === null || text === undefined) return text;
    let out = String(text);
    for (const n of knownNames()) out = out.split(n).join(anonName(n));
    out = out.replace(/(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])/g,
      (m) => ((m.match(/:/g) || []).length >= 3 || m.includes("::")) ? anonV6(m) : m);
    out = out.replace(/(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])/g, anonV4);
    return out;
  }

  function eyeIcon(hidden) {
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", "20");
    svg.setAttribute("height", "20");
    svg.setAttribute("aria-hidden", "true");
    const parts = hidden
      ? ["M3 3l18 18", "M10.6 6.2A9.8 9.8 0 0 1 12 6c5 0 9 4.5 10 6-0.5 0.8-1.6 2.2-3.1 3.5",
        "M6.4 7.6C4.4 8.9 2.8 10.8 2 12c1 1.5 5 6 10 6 1.6 0 3.1-0.5 4.4-1.2", "M9.9 9.9a3 3 0 0 0 4.2 4.2"]
      : ["M2 12c1-1.5 5-6 10-6s9 4.5 10 6c-1 1.5-5 6-10 6S3 13.5 2 12z"];
    for (const d of parts) {
      const p = document.createElementNS(NS, "path");
      p.setAttribute("d", d);
      svg.append(p);
    }
    if (!hidden) {
      const c = document.createElementNS(NS, "circle");
      c.setAttribute("cx", "12");
      c.setAttribute("cy", "12");
      c.setAttribute("r", "3");
      svg.append(c);
    }
    return svg;
  }

  // Heading with the eye button that switches the anonymized view.
  function headTitle(text) {
    const label = S.anon ? t("anon.off") : t("anon.on");
    return el("div", { class: "title-row" }, el("h1", null, text),
      el("button", {
        type: "button", class: "icon-btn" + (S.anon ? " active" : ""), title: label, "aria-label": label,
        "aria-pressed": S.anon ? "true" : "false",
        onclick: () => {
          S.anon = !S.anon;
          try { localStorage.setItem(ANON_KEY, S.anon ? "1" : "0"); } catch (e) { /* ignore */ }
          show(S.tab, true);
        }
      }, eyeIcon(S.anon)),
      S.anon ? pill("warn", t("anon.badge")) : null);
  }

  // ---------------------------------------------------------------------------
  // App state and navigation
  // ---------------------------------------------------------------------------

  const S = { data: null, tab: "overview", anon: anonOn(), zones: [] };
  const TABS = ["overview", "records", "accounts", "fritz", "settings", "log", "help"];

  async function reload() {
    const r = await api("status");
    if (!r.ok) {
      fill(document.getElementById("view"), notice("error", errText(r.error)));
      return false;
    }
    S.data = r;
    return true;
  }

  function renderTabs() {
    fill(document.getElementById("tabs"), TABS.map((k) =>
      el("button", {
        type: "button", role: "tab", class: "tab" + (S.tab === k ? " active" : ""),
        "aria-selected": S.tab === k ? "true" : "false",
        onclick: () => show(k)
      }, t("tab." + k))));
  }

  async function show(tab, noReload) {
    S.tab = tab;
    renderTabs();
    const view = document.getElementById("view");
    if (!noReload) {
      fill(view, el("p", { class: "loading" }, t("common.loading")));
      if (!(await reload())) return;
    }
    fill(view, VIEWS[tab]());
  }

  function accountName(id) {
    const a = (S.data.accounts || []).find((x) => x.id === id);
    return a ? a.name : "–";
  }

  // ---------------------------------------------------------------------------
  // Overview
  // ---------------------------------------------------------------------------

  const STATUS_KIND = {
    ok: "ok", off: "", error: "bad", disabled_at_provider: "warn",
    ipv4_unreachable: "ok", ipv4_unreachable_waiting: "warn", ipv4_unreachable_kept: "warn",
    ipv4_unknown: "warn", no_global_ipv6: "warn", no_ipv6_on_iface: "warn", prefix_too_long: "bad",
    invalid_iid: "bad"
  };

  function typeCell(rec, rtype, st) {
    const s = (st || {})[rtype] || {};
    const status = s.status || "pending";
    const kind = STATUS_KIND[status] !== undefined ? STATUS_KIND[status] : "";
    const value = s.status === "error" ? null :
      (s.published || (s.current && s.current.length ? s.current.join(", ") : null));
    return el("div", null,
      pill(kind, tOr("st." + status, status)),
      value ? el("div", { class: "mono" }, anon(value)) : null,
      s.status === "error" ? el("div", { class: "warn-text" }, errText(s.error)) : null,
      s.rebind ? el("div", { class: "warn-text" }, anon(t("overview.rebind", { resolver: (s.dns || {}).resolver || "" }))) : null,
      (s.dns || {}).local_no_type ? el("div", { class: "muted" }, anon(t("overview.local_no_type",
        { resolver: s.dns.resolver || "", type: rtype }))) : null,
      s.next_try ? el("div", { class: "muted" }, t("overview.retry_at", { time: fmtDate(s.next_try) })) : null);
  }

  function viewOverview() {
    const d = S.data;
    const st = d.state || {};
    const net = st.net || {};
    const last = st.last || {};
    const out = [];

    const runBtn = button(t("overview.update_now"), { kind: "primary", onclick: () => runNow(runBtn) });
    out.push(el("div", { class: "page-head" }, headTitle(t("overview.title")), el("div", { class: "actions" }, runBtn)));

    if (!d.service) out.push(notice("warn", t("overview.service_off")));
    if (!d.accounts.length) {
      out.push(notice("info", t("overview.start_account"), " ", button(t("accounts.add"), { small: true, onclick: () => show("accounts") })));
    } else if (!d.records.length) {
      out.push(notice("info", t("overview.start_record"), " ", button(t("records.add"), { small: true, onclick: () => show("records") })));
    }
    out.push(el("p", { class: "muted" }, t("overview.last_run", { time: fmtAgo(last.t, d.now) }),
      last.t ? " · " + t("overview.last_summary", { ok: last.ok || 0, changed: last.changed || 0, errors: last.errors || 0 }) : ""));

    // Connection
    const verdict = net.verdict || "unknown";
    const vKind = verdict === "reachable" ? "ok" : verdict === "unreachable" ? "warn" : "";
    const router = net.router || {};
    const local = (net.ipv6_local || []).map((a) => a.addr + " (" + a.iface + ")").join(", ");
    out.push(el("section", { class: "panel" },
      el("h2", null, t("overview.connection")),
      el("dl", { class: "facts" },
        el("dt", null, t("overview.ipv4_verdict")), el("dd", null,
          net.checked ? [pill(vKind, t("verdict." + verdict)), " ", tOr("reason." + net.reason, net.reason || "")] : "–"),
        el("dt", null, t("overview.router_wan")), el("dd", { class: "mono" },
          router.ok ? (anon(router.wan) || t("overview.router_no_ipv4")) : router.error ? tOr("err." + router.error, router.error) : "–"),
        el("dt", null, t("overview.ipv4_outside")), el("dd", { class: "mono" }, anon(net.ipv4) || t("overview.none")),
        el("dt", null, t("overview.ipv6_local")), el("dd", { class: "mono" }, anon(local) || t("overview.none")),
        el("dt", null, t("overview.ipv6_outside")), el("dd", { class: "mono" }, anon(net.ipv6_outside) || t("overview.none"))),
      verdict === "unknown" && net.reason === "no_router_info" ? notice("info", t("overview.hint_no_router")) : null));

    // Records
    const st2 = st.records || {};
    if (d.records.length) {
      out.push(el("section", { class: "panel" },
        el("h2", null, t("overview.records")),
        el("div", { class: "table-wrap" }, el("table", { class: "table" },
          el("thead", null, el("tr", null, el("th", null, t("records.name")), el("th", null, t("col.aaaa")), el("th", null, t("col.a")),
            el("th", null, t("overview.checked")))),
          el("tbody", null, d.records.map((r) => {
            const rs = st2[r.id] || {};
            const checked = Math.max((rs.AAAA || {}).checked || 0, (rs.A || {}).checked || 0);
            return el("tr", null,
              el("td", null, el("strong", null, anon(r.name)), r.enabled ? null : el("div", null, pill("", t("records.disabled")))),
              el("td", null, typeCell(r, "AAAA", rs)),
              el("td", null, typeCell(r, "A", rs)),
              el("td", { class: "muted" }, fmtAgo(checked, d.now)));
          }))))));
    }
    return out;
  }

  async function runNow(btn) {
    btn.disabled = true;
    const before = ((S.data.state || {}).last || {}).t || 0;
    const r = await api("run_now");
    if (!r.ok) {
      btn.disabled = false;
      toast(errText(r.error), "error");
      return;
    }
    toast(t("overview.running"));
    for (let i = 0; i < 30; i++) {
      await new Promise((res) => setTimeout(res, 2000));
      if (S.tab !== "overview") return;
      const ok = await reload();
      if (ok && ((S.data.state || {}).last || {}).t > before) break;
    }
    show("overview", true);
  }

  // ---------------------------------------------------------------------------
  // Records
  // ---------------------------------------------------------------------------

  function viewRecords() {
    const d = S.data;
    const out = [el("div", { class: "page-head" }, headTitle(t("tab.records")),
      el("div", { class: "actions" }, button(t("records.add"), {
        kind: "primary", disabled: !d.accounts.length, onclick: () => editRecord(null)
      })))];
    if (!d.accounts.length) out.push(notice("info", t("records.need_account")));
    if (!d.records.length) {
      out.push(el("div", { class: "empty" }, el("p", null, t("records.empty"))));
      return out;
    }
    out.push(el("div", { class: "table-wrap" }, el("table", { class: "table" },
      el("thead", null, el("tr", null, el("th", null, t("records.name")), el("th", null, t("records.account")),
        el("th", null, t("col.aaaa")), el("th", null, t("col.a")), el("th", null, "TTL"), el("th", null, ""))),
      el("tbody", null, d.records.map((r) => el("tr", null,
        el("td", null, el("strong", null, anon(r.name)), r.enabled ? null : el("div", null, pill("", t("records.disabled")))),
        el("td", null, accountName(r.account)),
        el("td", null, r.aaaa ? (r.ipv6_source === "iface" ? t("records.v6_iface_short", { iface: r.ipv6_iface }) : t("records.v6_auto_short")) +
          (r.ipv6_iid ? " + " + r.ipv6_iid : "") : t("records.off")),
        el("td", null, r.a === "off" ? t("records.off") : t("records.a_auto_short") + " · " + t("records.unreach_" + r.a_unreachable + "_short")),
        el("td", null, String(r.ttl)),
        el("td", { class: "actions" },
          button(t("common.edit"), { small: true, onclick: () => editRecord(r) }),
          button(t("common.remove"), { small: true, kind: "danger", onclick: () => removeRecord(r) }))))))));
    return out;
  }

  async function editRecord(rec) {
    const d = S.data;
    const r = Object.assign({ enabled: true, aaaa: true, ipv6_source: "auto", ipv6_iface: "", ipv6_iid: "",
      a: "auto", a_unreachable: "delete", ttl: 60, account: d.accounts[0].id, name: "" }, rec || {});
    const choices = await api("ipv6_choices");
    const addrs = choices.ok ? choices.addresses : [];
    const ifaces = [...new Set(addrs.map((a) => a.iface))];
    if (r.ipv6_iface && !ifaces.includes(r.ipv6_iface)) ifaces.push(r.ipv6_iface);

    // A new record accepts several names at once (one per line); they share
    // all settings and become separate records.
    const name = rec ? input({ value: r.name, placeholder: "nas.example.com", maxlength: "253" })
      : el("textarea", { rows: "3", spellcheck: "false", placeholder: "nas.example.com\ngit.example.com" });
    const account = select(d.accounts.map((a) => [a.id, a.name]), r.account);
    const enabled = check(t("records.enabled"), r.enabled);

    // New records: names that already have A/AAAA records in the DNS account
    // are listed to tick; names Advanced DNS already manages are marked.
    const picked = new Set();
    const hostBox = el("div");
    async function loadHosts() {
      picked.clear();
      fill(hostBox, el("p", { class: "loading" }, t("records.hosts_loading")));
      const res = await api("account_hosts", { id: account.value });
      if (!res.ok) {
        fill(hostBox, notice("warn", t("records.hosts_failed"), " ", errText(res.error, res.detail)));
        return;
      }
      if (res.unsupported) {
        fill(hostBox, el("p", { class: "muted" }, t("records.hosts_unsupported")));
        return;
      }
      S.zones = res.zones || [];
      const managed = new Set(res.managed || []);
      const rows = (res.hosts || []).map((h) => {
        const box = el("input", { type: "checkbox", disabled: managed.has(h.name) });
        box.addEventListener("change", () => { if (box.checked) picked.add(h.name); else picked.delete(h.name); });
        const vals = ["AAAA", "A"].filter((k) => h[k].length).map((k) => k + " " + h[k].join(", ")).join(" · ");
        // AAAA pointing somewhere else (another device): ticking it moves the
        // name to this NAS, so say so.
        const local = new Set(addrs.map((a) => a.addr));
        const elsewhere = h.AAAA.length > 0 && !h.AAAA.some((x) => local.has(x));
        return el("label", { class: "check host-row" + (managed.has(h.name) ? " managed" : "") }, box,
          el("span", null, el("strong", null, anonName2(h.name)),
            managed.has(h.name) ? [" ", pill("ok", t("records.hosts_managed"))] : null,
            el("span", { class: "mono muted" }, " " + (vals ? anon(vals) : t("records.hosts_no_address"))),
            elsewhere && !managed.has(h.name) ? el("div", { class: "warn-text" }, t("records.hosts_elsewhere")) : null));
      });
      fill(hostBox, rows.length ? el("div", { class: "host-list" }, rows) : el("p", { class: "muted" }, t("records.hosts_none")),
        S.zones.length ? el("div", { class: "help" }, t("records.hosts_zones"), " ",
          el("span", { class: "mono" }, S.zones.map(anonName2).join(", "))) : null);
    }
    if (!rec) {
      account.addEventListener("change", loadHosts);
      loadHosts();
    }
    const aaaa = check(t("records.aaaa"), r.aaaa);
    const source = select([["auto", t("records.v6_auto")]].concat(ifaces.map((i) => ["iface:" + i, t("records.v6_iface", { iface: i })])),
      r.ipv6_source === "iface" ? "iface:" + r.ipv6_iface : "auto");
    const iid = input({ value: r.ipv6_iid, placeholder: "::211:32ff:fe12:3456", maxlength: "45" });
    const aMode = select([["auto", t("records.a_auto")], ["off", t("records.a_off")]], r.a);
    const unreach = select([["delete", t("records.unreach_delete")], ["keep", t("records.unreach_keep")]], r.a_unreachable);
    const ttl = input({ type: "number", value: String(r.ttl), min: "60", max: "86400" });
    const msg = el("div");

    const addrList = el("div", { class: "help" }, addrs.length ? t("records.v6_found") + " " +
      addrs.map((a) => a.addr + " (" + a.iface + ")").join(", ") : t("records.v6_none"));

    const save = button(t("common.save"), {
      kind: "primary", onclick: async () => {
        save.disabled = true;
        const src = source.value;
        const record = {
          id: rec ? rec.id : "", account: account.value, enabled: enabled.box.checked,
          aaaa: aaaa.box.checked, ipv6_source: src === "auto" ? "auto" : "iface",
          ipv6_iface: src === "auto" ? "" : src.slice(6), ipv6_iid: iid.value.trim(),
          a: aMode.value, a_unreachable: unreach.value, ttl: parseInt(ttl.value, 10)
        };
        let res;
        if (rec) {
          record.name = name.value.trim();
          res = await api("record_save", { record: record });
        } else {
          const names = [...picked].concat(name.value.split(/[\s,;]+/).map((x) => x.trim()).filter((x) => x));
          if (!names.length) {
            save.disabled = false;
            fill(msg, notice("error", t("records.names_empty")));
            return;
          }
          res = await api("records_add", { record: record, names: names });
        }
        save.disabled = false;
        if (!res.ok) {
          fill(msg, notice("error", errText(res.error) + (res.name ? " (" + res.name + ")" : "")));
          return;
        }
        toast(rec || (res.records || []).length < 2 ? t("records.saved") : t("records.saved_n", { n: res.records.length }));
        show("overview");
      }
    });

    fill(document.getElementById("view"),
      el("div", { class: "page-head" }, el("h1", null, rec ? t("records.edit_title", { name: rec.name }) : t("records.add"))),
      el("section", { class: "panel" }, el("div", { class: "form" },
        rec ? field(t("records.name"), name, t("records.name_help")) : null,
        field(t("records.account"), account),
        rec ? null : el("div", { class: "field" }, el("label", null, t("records.hosts_title")), hostBox),
        rec ? null : field(t("records.names_more"), name, t("records.names_help")),
        enabled.node,
        el("h3", null, t("col.aaaa")),
        aaaa.node,
        field(t("records.v6_source"), source, addrList),
        el("details", { class: "advanced", open: r.ipv6_iid ? true : null },
          el("summary", null, t("common.advanced")),
          field(t("records.iid"), iid, t("records.iid_help"))),
        el("h3", null, t("col.a")),
        field(t("records.a_mode"), aMode, t("records.a_help")),
        field(t("records.unreach"), unreach, t("records.unreach_help")),
        field("TTL", ttl, t("records.ttl_help")),
        msg,
        el("div", { class: "actions" }, button(t("common.cancel"), { onclick: () => show("records") }), save))));
  }

  async function removeRecord(rec) {
    if (!window.confirm(t("records.remove_confirm", { name: rec.name }))) return;
    const res = await api("record_delete", { id: rec.id });
    if (!res.ok) {
      toast(errText(res.error), "error");
      return;
    }
    toast(t("records.removed"));
    show("records");
  }

  // ---------------------------------------------------------------------------
  // Accounts
  // ---------------------------------------------------------------------------

  function anonName2(z) {
    return S.anon ? anonName(z) : z;
  }

  function zonesNotice(zones) {
    if (!zones) return null;
    S.zones = zones;
    return notice("ok", t("accounts.key_ok", { n: zones.length }), " ",
      el("span", { class: "mono" }, zones.map(anonName2).join(", ")));
  }

  function viewAccounts() {
    const d = S.data;
    const out = [el("div", { class: "page-head" }, headTitle(t("tab.accounts")),
      el("div", { class: "actions" }, button(t("accounts.add"), { kind: "primary", onclick: () => editAccount(null) })))];
    if (!d.accounts.length) {
      out.push(el("div", { class: "empty" }, el("p", null, t("accounts.empty"))));
      return out;
    }
    out.push(el("div", { class: "cards" }, d.accounts.map((a) => {
      const box = el("div");
      return el("section", { class: "card" },
        el("div", { class: "card-head" }, el("h2", null, a.name), pill(a.has_key ? "ok" : "bad",
          a.has_key ? t("accounts.key_stored") : t("accounts.key_missing"))),
        el("p", { class: "muted" }, t("provider." + a.provider)),
        box,
        el("div", { class: "actions" },
          (S.data.providers[a.provider] || {}).lists_zones === false ? null : button(t("accounts.test"), {
            small: true, onclick: async () => {
              fill(box, el("p", { class: "loading" }, t("common.loading")));
              const r = await api("account_test", { id: a.id });
              fill(box, r.ok ? zonesNotice(r.zones) : notice("error", errText(r.error, r.detail)));
            }
          }),
          button(t("common.edit"), { small: true, onclick: () => editAccount(a) }),
          button(t("common.remove"), {
            small: true, kind: "danger", onclick: async () => {
              if (!window.confirm(t("accounts.remove_confirm", { name: a.name }))) return;
              const r = await api("account_delete", { id: a.id });
              if (!r.ok) toast(errText(r.error), "error");
              else show("accounts");
            }
          })));
    })));
    return out;
  }

  // Where users create the credentials, per provider.
  const PROVIDER_LINKS = {
    ionos: "https://developer.hosting.ionos.de/keys",
    cloudflare: "https://dash.cloudflare.com/profile/api-tokens",
    hetzner: "https://console.hetzner.com/",
    desec: "https://desec.io/tokens",
    duckdns: "https://www.duckdns.org/",
    dynv6: "https://dynv6.com/keys"
  };

  function editAccount(acc) {
    const infos = S.data.providers || {};
    const names = Object.keys(infos);
    let provider = acc ? acc.provider : (names.includes("ionos") ? "ionos" : names[0]);
    const providerSel = select(names.map((n) => [n, t("provider." + n)]), provider);
    if (acc) providerSel.disabled = true;
    const name = input({ value: acc ? acc.name : t("provider." + provider), maxlength: "60" });
    const fieldsBox = el("div", { class: "form-group" });
    const msg = el("div");
    let inputs = {};

    function renderFields() {
      const info = infos[provider] || { fields: [] };
      inputs = {};
      const rows = info.fields.map((f) => {
        let ctl;
        if (f.kind === "choice") {
          ctl = select(f.choices.map((c) => [c, tOr("pchoice." + f.key + "." + c, c)]), (acc && acc[f.key]) || f.choices[0]);
        } else if (f.kind === "secret") {
          ctl = input({ type: "password", autocomplete: "new-password", placeholder: acc ? t("accounts.key_keep") : "" });
        } else {
          ctl = input({ value: (acc && acc[f.key]) || "", placeholder: tOr("pfield." + f.key + "_placeholder", "") });
        }
        inputs[f.key] = ctl;
        const label = t("pfield." + f.key) + (f.optional && !f.show_if ? " " + t("accounts.optional") : "");
        const row = field(label, ctl, tOr("pfield." + provider + "." + f.key + "_help", tOr("pfield." + f.key + "_help", "")));
        if (f.show_if) row.dataset.showIf = JSON.stringify(f.show_if);
        return row;
      });
      // Fields that only matter for one choice (e.g. the URL of a custom
      // DynDNS2 service) are hidden otherwise.
      const applyShowIf = () => {
        for (const row of rows) {
          if (!row.dataset.showIf) continue;
          const cond = JSON.parse(row.dataset.showIf);
          row.hidden = !Object.entries(cond).every(([k, v]) => inputs[k] && inputs[k].value === v);
        }
      };
      for (const ctl of Object.values(inputs)) if (ctl.tagName === "SELECT") ctl.addEventListener("change", applyShowIf);
      const choiceHelp = el("div");
      const updateChoiceHelp = () => {
        const parts = info.fields.filter((f) => f.kind === "choice")
          .map((f) => tOr("pchoice." + f.key + "." + inputs[f.key].value + "_help", "")).filter(Boolean);
        fill(choiceHelp, parts.length ? notice("info", parts.join(" ")) : null);
      };
      for (const ctl of Object.values(inputs)) if (ctl.tagName === "SELECT") ctl.addEventListener("change", updateChoiceHelp);
      applyShowIf();
      updateChoiceHelp();
      rows.push(choiceHelp);
      const link = PROVIDER_LINKS[provider];
      fill(fieldsBox, tOr("provider." + provider + "_desc", "") ? el("p", { class: "muted" }, t("provider." + provider + "_desc")) : null,
        rows,
        link ? el("p", { class: "help" }, t("accounts.where_credentials"), " ",
          el("a", { href: link, target: "_blank", rel: "noopener noreferrer" }, link.replace(/^https:\/\//, ""))) : null,
        info.update_only ? notice("warn", t("accounts.update_only_note")) : null);
    }
    providerSel.addEventListener("change", () => {
      const old = t("provider." + provider);
      provider = providerSel.value;
      if (!name.value || name.value === old) name.value = t("provider." + provider);
      renderFields();
    });
    renderFields();

    const save = button(acc ? t("common.save") : t("accounts.save_test"), {
      kind: "primary", onclick: async () => {
        save.disabled = true;
        fill(msg, el("p", { class: "loading" }, t("accounts.testing")));
        const fields = {};
        for (const [k, ctl] of Object.entries(inputs)) fields[k] = ctl.value;
        const r = await api("account_save", { id: acc ? acc.id : "", provider: provider, name: name.value, fields: fields });
        save.disabled = false;
        for (const ctl of Object.values(inputs)) if (ctl.type === "password") ctl.value = "";
        if (!r.ok) {
          fill(msg, notice("error", errText(r.error, r.detail) + (r.field ? " (" + t("pfield." + r.field) + ")" : "")));
          return;
        }
        fill(msg, r.zones ? zonesNotice(r.zones) : notice("ok", t("accounts.saved_untested")));
        toast(t("accounts.saved"));
        if (!acc) setTimeout(() => show(S.data.records.length ? "accounts" : "records"), 1500);
      }
    });
    fill(document.getElementById("view"),
      el("div", { class: "page-head" }, el("h1", null, acc ? t("accounts.edit_title", { name: acc.name }) : t("accounts.add"))),
      el("section", { class: "panel" }, el("div", { class: "form" },
        field(t("accounts.provider"), providerSel),
        field(t("accounts.name"), name),
        fieldsBox,
        notice("info", t("accounts.key_storage")),
        msg,
        el("div", { class: "actions" }, button(t("common.cancel"), { onclick: () => show("accounts") }), save))));
  }

  // ---------------------------------------------------------------------------
  // FRITZ!Box
  // ---------------------------------------------------------------------------

  function tfaText(m) {
    return t("fritz.tfa_" + (m.m || "box"), { code: m.code || "" });
  }

  // Run a FRITZ!Box change as a background job; shows the progress and the
  // instructions for the confirmation on the box in `box`.
  async function fritzJob(box, job, params) {
    const start = await api("fritz_job_start", { job: job, params: params });
    if (!start.ok) {
      fill(box, notice("error", errText(start.error, start.detail)));
      return false;
    }
    const id = start.job;
    // The confirmation box is built once, so a half-typed code survives polling.
    let tfaBox = null;
    let codeMsg = null;
    let lastCheck = 0;
    for (let i = 0; i < 200; i++) {
      const r = await api("fritz_job", { id: id });
      const j = r.ok ? r.job : { state: "failed", error: r.error };
      if (j.state === "done") {
        fill(box, notice("ok", t("fritz.job_done", { what: t("fritz.job_" + job) })));
        return true;
      }
      if (j.state === "failed") {
        fill(box, notice("error", t("fritz.job_failed", { what: t("fritz.job_" + job) }), " ", errText(j.error, j.detail)));
        return false;
      }
      if (j.state === "waiting_2fa") {
        if (!tfaBox) {
          const methods = j.methods || [];
          const app = methods.some((m) => m.m === "app");
          codeMsg = el("div");
          let codeForm = null;
          if (app) {
            const code = input({ inputmode: "numeric", autocomplete: "one-time-code", maxlength: "6", placeholder: "123456",
              class: "code-input" });
            const send = button(t("fritz.code_confirm"), {
              kind: "primary", small: true, onclick: async () => {
                const v = code.value.replace(/\s/g, "");
                if (!/^[0-9]{6}$/.test(v)) {
                  fill(codeMsg, el("div", { class: "warn-text" }, t("err.fritz_invalid_code")));
                  return;
                }
                const res = await api("fritz_job_code", { id: id, code: v });
                code.value = "";
                fill(codeMsg, res.ok ? el("div", { class: "muted" }, t("fritz.code_sent")) : el("div", { class: "warn-text" }, errText(res.error)));
              }
            });
            code.addEventListener("keydown", (e) => { if (e.key === "Enter") send.click(); });
            codeForm = el("div", { class: "code-row" }, code, send);
            setTimeout(() => code.focus(), 0);
          }
          tfaBox = notice("warn", el("strong", null, t("fritz.tfa_title")),
            el("ul", null, methods.map((m) => el("li", null, tfaText(m), m.m === "app" ? codeForm : null))),
            codeMsg,
            button(t("common.cancel"), { small: true, onclick: () => api("fritz_job_cancel", { id: id }) }));
          fill(box, tfaBox);
        }
        if (j.code_checked && j.code_checked !== lastCheck) {
          lastCheck = j.code_checked;
          fill(codeMsg, el("div", { class: j.code_error ? "warn-text" : "muted" }, j.code_error ? t("fritz.code_wrong") : t("fritz.code_ok")));
        }
      } else {
        fill(box, el("p", { class: "loading" }, t("fritz.job_running", { what: t("fritz.job_" + job) })));
      }
      await new Promise((res) => setTimeout(res, 1500));
    }
    return false;
  }

  function fritzLoginForm(info, view) {
    const host = input({ value: info.host || info.default_host || "", placeholder: "fritz.box" });
    const step2 = el("div");
    const msg = el("div");
    let probed = null;
    const connect = button(t("fritz.connect"), {
      kind: "primary", onclick: async () => {
        connect.disabled = true;
        fill(msg, el("p", { class: "loading" }, t("common.loading")));
        const r = await api("fritz_probe", { host: host.value.trim() });
        connect.disabled = false;
        if (!r.ok) {
          fill(msg, notice("error", errText(r.error, r.detail)));
          return;
        }
        fill(msg, null);
        probed = r;
        const user = r.users.length ? select(r.users.map((u) => [u, u]), info.user && r.users.includes(info.user) ? info.user : r.users[0])
          : input({ value: info.user || "" });
        const pw = input({ type: "password", autocomplete: "new-password", placeholder: info.configured ? t("accounts.key_keep") : "" });
        const save = button(t("fritz.login_save"), {
          kind: "primary", onclick: async () => {
            save.disabled = true;
            fill(msg, el("p", { class: "loading" }, t("fritz.login_testing")));
            const res = await api("fritz_save", { host: probed.host, user: user.value, password: pw.value, fingerprint: probed.fingerprint });
            save.disabled = false;
            pw.value = "";
            if (!res.ok) {
              fill(msg, notice("error", errText(res.error, res.detail)));
              return;
            }
            toast(t("fritz.login_saved", { model: res.facts.model || "FRITZ!Box" }));
            show("fritz");
          }
        });
        fill(step2,
          r.fingerprint ? notice("info", t("fritz.cert_info"), " ", el("div", { class: "mono" }, r.fingerprint)) : null,
          field(t("fritz.user"), user, t("fritz.user_help")),
          field(t("fritz.password"), pw),
          el("div", { class: "actions" }, save));
      }
    });
    return el("section", { class: "panel" }, el("h2", null, t("fritz.login_title")),
      el("p", { class: "muted" }, t("fritz.login_intro")),
      el("div", { class: "form" }, field(t("fritz.host"), host, t("fritz.host_help")),
        el("div", { class: "actions" }, connect), step2, msg));
  }

  function viewFritz() {
    const box = el("div", null, el("p", { class: "loading" }, t("common.loading")));
    viewFritzAsync(box);
    return box;
  }

  async function viewFritzAsync(view) {
    const info = await api("fritz_get");
    const head = el("div", { class: "page-head" }, headTitle(t("tab.fritz")));
    if (!info.ok) {
      fill(view, head, notice("error", errText(info.error)));
      return;
    }
    if (!info.configured) {
      fill(view, head, fritzLoginForm(info, view));
      return;
    }
    fill(view, head, el("p", { class: "loading" }, t("fritz.reading")));
    const r = await api("fritz_check");
    const jobBox = el("div", { class: "job-banner", role: "status" });
    const loginBar = el("p", { class: "muted" }, t("fritz.logged_in", { user: info.user, host: anon(info.host) }), " ",
      button(t("fritz.login_change"), { small: true, onclick: () => fill(view, head, fritzLoginForm(info, view)) }), " ",
      button(t("fritz.login_remove"), {
        small: true, kind: "danger", onclick: async () => {
          if (!window.confirm(t("fritz.login_remove_confirm"))) return;
          await api("fritz_forget");
          show("fritz");
        }
      }));
    if (!r.ok) {
      fill(view, head, loginBar, notice("error", errText(r.error, r.detail)));
      return;
    }
    const net = r.net || {};
    const router = net.router || {};
    let line;
    const dsliteReasons = ["router_dslite_tunnel", "router_dslite", "router_no_ipv4"];
    if (router.dslite === true || dsliteReasons.includes(net.reason)) line = pill("warn", t("fritz.line_dslite"));
    else if (["router_cgnat", "outside_not_public"].includes(net.reason)) line = pill("warn", t("fritz.line_cgnat"));
    else if (net.reason === "no_ipv4") line = pill("warn", t("fritz.line_ipv6only"));
    else if (net.verdict === "reachable") line = pill("ok", t("fritz.line_dualstack"));
    else line = pill("", t("fritz.line_unknown"));
    const upnpOn = r.facts.upnp_status;

    // Connection and settings
    const rebindNames = [];
    for (const rs of Object.values((S.data.state || {}).records || {})) {
      for (const tp of ["AAAA", "A"]) if ((rs[tp] || {}).rebind) rebindNames.push(rs.name);
    }
    // DNS rebind exceptions: the names Advanced DNS manages and the ones the
    // router hides get a button; existing exceptions can be removed.
    const exc = r.rebind_exceptions;
    const excNames = new Set((exc || []).map((d) => d.name.toLowerCase()));
    const wanted = [...new Set([...rebindNames, ...(S.data.records || []).map((x) => x.name)])]
      .filter((n) => !excNames.has(n.toLowerCase())).sort();
    const rebindPanel = exc === null || exc === undefined ? notice("info", t("fritz.rebind_manual")) : el("div", null,
      el("h3", null, t("fritz.rebind_title")),
      exc.length ? el("ul", { class: "plain-list" }, exc.map((d) => el("li", null, el("span", { class: "mono" }, anon(d.name)), " ",
        button(t("common.remove"), {
          small: true, kind: "danger", onclick: async () => {
            if (!window.confirm(t("fritz.rebind_remove_confirm", { name: d.name }))) return;
            if (await fritzJob(jobBox, "rebind_remove", { id: d.uid })) show("fritz");
          }
        })))) : el("p", { class: "muted" }, t("fritz.rebind_none")),
      wanted.length ? el("div", null, el("p", { class: "help" }, t("fritz.rebind_add_help")),
        el("ul", { class: "plain-list" }, wanted.map((n) => el("li", null, el("span", { class: "mono" }, anon(n)), " ",
          rebindNames.includes(n) ? pill("warn", t("fritz.rebind_hidden")) : null, " ",
          button(t("fritz.rebind_add"), {
            small: true, kind: rebindNames.includes(n) ? "primary" : "secondary",
            onclick: async () => { if (await fritzJob(jobBox, "rebind_add", { name: n })) show("fritz"); }
          }))))) : null);
    const settingsPanel = el("section", { class: "panel" }, el("h2", null, t("fritz.box_title", { model: r.facts.model || "FRITZ!Box" })),
      el("p", { class: "muted" }, r.facts.firmware || ""),
      el("dl", { class: "facts" },
        el("dt", null, t("fritz.line")), el("dd", null, line, " ", net.reason ? tOr("reason." + net.reason, "") : ""),
        el("dt", null, t("fritz.upnp")), el("dd", null, pill(upnpOn ? "ok" : "warn", upnpOn ? t("fritz.on") : t("fritz.off")), " ",
          upnpOn ? null : button(t("fritz.upnp_enable"), { small: true, onclick: async () => { if (await fritzJob(jobBox, "upnp_status", { enabled: true })) show("fritz"); } })),
        el("dt", null, t("fritz.rebind")), el("dd", null,
          rebindNames.length ? pill("warn", t("fritz.rebind_missing", { names: anon([...new Set(rebindNames)].join(", ")) }))
            : pill("ok", t("fritz.rebind_ok")))),
      rebindPanel);

    // Sharings
    const rows = r.sharings.map((s) => el("tr", null,
      el("td", null, el("strong", null, s.name)),
      el("td", null, anon(s.device)),
      el("td", { class: "mono" }, s.protocol + " " + s.external_port + (s.internal_port !== s.external_port ? " → " + s.internal_port : "")),
      el("td", null, t("fritz.versions_" + s.ip_versions)),
      el("td", null, pill(s.enabled ? "ok" : "", s.enabled ? t("fritz.on") : t("fritz.off"))),
      el("td", { class: "actions" },
        s.kind === "port" ? button(s.enabled ? t("fritz.switch_off") : t("fritz.switch_on"), {
          small: true, onclick: async () => { if (await fritzJob(jobBox, "sharing_enable", { id: s.id, enabled: !s.enabled })) show("fritz"); }
        }) : null,
        s.kind === "port" ? button(t("common.remove"), {
          small: true, kind: "danger", onclick: async () => {
            if (!window.confirm(t("fritz.remove_confirm", { name: s.name, device: s.device }))) return;
            if (await fritzJob(jobBox, "sharing_remove", { id: s.id })) show("fritz");
          }
        }) : el("span", { class: "muted" }, t("fritz.myfritz")))));

    // New sharing
    const nas = r.devices.find((d) => d.address && d.address === r.nas_ipv4);
    const device = select(r.devices.map((d) => [d.id, (nas && d.id === nas.id ? t("fritz.this_nas") + " – " : "") + anon(d.name) +
      (d.address ? " (" + anon(d.address) + ")" : "")]), nas ? nas.id : (r.devices[0] || {}).id);
    const names = (S.data.records || []).map((x) => x.name);
    const dl = el("datalist", { id: "fritz-names" }, names.map((n) => el("option", { value: "HTTPS " + n })));
    const name = input({ value: names.length ? "HTTPS " + names[0] : "HTTPS", list: "fritz-names", maxlength: "64" });
    const proto = select([["TCP", "TCP"], ["UDP", "UDP"]], "TCP");
    const ext = input({ type: "number", min: "1", max: "65535", value: "443" });
    const intp = input({ type: "number", min: "1", max: "65535", value: "443" });
    const dslite = net.verdict === "unreachable";
    const versions = select([["ipv6", t("fritz.versions_ipv6")], ["ipv4", t("fritz.versions_ipv4")], ["ipv4_ipv6", t("fritz.versions_ipv4_ipv6")]],
      dslite ? "ipv6" : "ipv4_ipv6");
    const hint = el("div");
    const updHint = () => fill(hint, dslite && versions.value !== "ipv6" ? notice("warn", t("fritz.ipv4_on_dslite")) : null);
    versions.addEventListener("change", updHint);
    updHint();
    const add = button(t("fritz.add"), {
      kind: "primary", onclick: async () => {
        add.disabled = true;
        const ok = await fritzJob(jobBox, "sharing_add", {
          device_id: device.value, name: name.value.trim(), protocol: proto.value,
          external_port: parseInt(ext.value, 10), internal_port: parseInt(intp.value, 10), ip_versions: versions.value
        });
        add.disabled = false;
        if (ok) show("fritz");
      }
    });

    fill(view, head, loginBar, jobBox, settingsPanel,
      el("section", { class: "panel" }, el("h2", null, t("fritz.sharings")),
        rows.length ? el("div", { class: "table-wrap" }, el("table", { class: "table" },
          el("thead", null, el("tr", null, el("th", null, t("fritz.name")), el("th", null, t("fritz.device")),
            el("th", null, t("fritz.port")), el("th", null, t("fritz.ip")), el("th", null, t("fritz.state")), el("th", null, ""))),
          el("tbody", null, rows))) : el("p", { class: "muted" }, t("fritz.no_sharings"))),
      el("section", { class: "panel" }, el("h2", null, t("fritz.new_title")), el("div", { class: "form" },
        field(t("fritz.device"), device, t("fritz.device_help")),
        field(t("fritz.name"), name), dl,
        field(t("fritz.protocol"), proto),
        field(t("fritz.port_ext"), ext),
        field(t("fritz.port_int"), intp, t("fritz.port_help")),
        field(t("fritz.ip"), versions), hint,
        notice("warn", t("fritz.exposure")),
        el("div", { class: "actions" }, add))));
  }

  // ---------------------------------------------------------------------------
  // Settings
  // ---------------------------------------------------------------------------

  function viewSettings() {
    const s = S.data.settings;
    const interval = input({ type: "number", min: "1", max: "1440", value: String(Math.round(s.interval / 60)) });
    const verify = input({ type: "number", min: "5", max: "10080", value: String(Math.round(s.verify_interval / 60)) });
    const mode = select([["auto", t("settings.v4_auto")], ["reachable", t("settings.v4_reachable")],
      ["unreachable", t("settings.v4_unreachable")]], s.ipv4_mode);
    const deleteAfter = input({ type: "number", min: "1", max: "20", value: String(s.delete_after) });
    const upnp = check(t("settings.upnp"), s.upnp);
    const upnpUrl = input({ value: s.upnp_url, placeholder: "http://192.168.178.1:49000/igddesc.xml" });
    const echo4 = el("textarea", { rows: "3", spellcheck: "false" });
    echo4.value = s.ipv4_echo.join("\n");
    const echo6 = el("textarea", { rows: "3", spellcheck: "false" });
    echo6.value = s.ipv6_echo.join("\n");
    const notify = check(t("settings.notify"), s.notify);
    const dnsCheck = check(t("settings.dns_check"), s.dns_check);
    const localRes = input({ value: s.local_resolver, placeholder: t("settings.local_resolver_auto") });
    const publicRes = input({ value: s.public_resolver, placeholder: "1.1.1.1" });
    const msg = el("div");

    const save = button(t("common.save"), {
      kind: "primary", onclick: async () => {
        save.disabled = true;
        const r = await api("settings_save", {
          settings: {
            interval: parseInt(interval.value, 10) * 60, verify_interval: parseInt(verify.value, 10) * 60,
            ipv4_mode: mode.value, delete_after: parseInt(deleteAfter.value, 10), upnp: upnp.box.checked,
            upnp_url: upnpUrl.value.trim(), ipv4_echo: echo4.value, ipv6_echo: echo6.value, notify: notify.box.checked,
            dns_check: dnsCheck.box.checked, local_resolver: localRes.value.trim(), public_resolver: publicRes.value.trim()
          }
        });
        save.disabled = false;
        if (!r.ok) {
          fill(msg, notice("error", errText(r.error)));
          return;
        }
        fill(msg, null);
        toast(t("common.saved"));
        S.data.settings = r.settings;
      }
    });

    const lang = select([["auto", t("settings.lang_auto")]].concat(Object.entries(LANGS)), "auto");
    try { lang.value = localStorage.getItem("advdns.lang") || "auto"; } catch (e) { lang.value = "auto"; }
    lang.addEventListener("change", async () => {
      try {
        if (lang.value === "auto") localStorage.removeItem("advdns.lang");
        else localStorage.setItem("advdns.lang", lang.value);
      } catch (e) { /* ignore */ }
      await loadI18n();
      show("settings", true);
    });
    const theme = select([["auto", t("settings.theme_auto")], ["light", t("settings.theme_light")], ["dark", t("settings.theme_dark")]],
      window.advdnsTheme ? window.advdnsTheme.get() : "auto");
    theme.addEventListener("change", () => window.advdnsTheme && window.advdnsTheme.set(theme.value));

    return [
      el("div", { class: "page-head" }, el("h1", null, t("tab.settings"))),
      el("section", { class: "panel" }, el("h2", null, t("settings.check_title")), el("div", { class: "form" },
        field(t("settings.interval"), interval, t("settings.interval_help")),
        field(t("settings.verify"), verify, t("settings.verify_help")),
        notify.node)),
      el("section", { class: "panel" }, el("h2", null, t("settings.dns_title")), el("div", { class: "form" },
        dnsCheck.node,
        el("div", { class: "help" }, t("settings.dns_check_help")),
        el("details", { class: "advanced" }, el("summary", null, t("common.advanced")),
          field(t("settings.local_resolver"), localRes, t("settings.local_resolver_help")),
          field(t("settings.public_resolver"), publicRes)))),
      el("section", { class: "panel" }, el("h2", null, t("settings.v4_title")), el("div", { class: "form" },
        field(t("settings.v4_mode"), mode, t("settings.v4_mode_help")),
        upnp.node,
        field(t("settings.delete_after"), deleteAfter, t("settings.delete_after_help")),
        el("details", { class: "advanced" }, el("summary", null, t("common.advanced")),
          field(t("settings.upnp_url"), upnpUrl, t("settings.upnp_url_help")),
          field(t("settings.echo4"), echo4, t("settings.echo_help")),
          field(t("settings.echo6"), echo6)))),
      msg,
      el("div", { class: "actions" }, save),
      el("section", { class: "panel" }, el("h2", null, t("settings.ui_title")), el("div", { class: "form" },
        field(t("settings.lang"), lang), field(t("settings.theme"), theme)))
    ];
  }

  // ---------------------------------------------------------------------------
  // Log
  // ---------------------------------------------------------------------------

  function eventText(e) {
    const a = Object.assign({}, e.a || {});
    if (a.error) a.error = errText(a.error);
    if (a.reason) a.reason = tOr("reason." + a.reason, a.reason);
    if (a.verdict) a.verdict = t("verdict." + a.verdict);
    if (a.change) a.change = tOr("change." + a.change, a.change);
    for (const k of ["wan", "ipv4", "old"]) if (a[k] === "") a[k] = t("overview.none");
    if (typeof a.enabled === "boolean") a.enabled = a.enabled ? t("fritz.on") : t("fritz.off");
    if (a.versions) a.versions = tOr("fritz.versions_" + a.versions, a.versions);
    const base = tOr("ev." + e.ev, e.ev, a).replace(/\{\w+\}/g, "–");
    return anon(base + (a.detail ? " — " + a.detail : ""));
  }

  async function viewLogAsync(view) {
    const r = await api("log");
    if (!r.ok) {
      fill(view, notice("error", errText(r.error)));
      return;
    }
    const rows = r.events.slice().reverse();
    fill(view,
      el("div", { class: "page-head" }, headTitle(t("tab.log")),
        el("div", { class: "actions" }, button(t("log.refresh"), { onclick: () => show("log", true) }))),
      rows.length ? el("div", { class: "table-wrap" }, el("table", { class: "table" },
        el("thead", null, el("tr", null, el("th", null, t("log.time")), el("th", null, t("log.level")), el("th", null, t("log.event")))),
        el("tbody", null, rows.map((e) => el("tr", { class: "log-row" },
          el("td", { class: "muted" }, fmtDate(e.t)),
          el("td", null, pill(e.lvl === "error" ? "bad" : e.lvl === "warn" ? "warn" : "", t("log.lvl_" + e.lvl))),
          el("td", null, eventText(e)))))))
        : el("div", { class: "empty" }, el("p", null, t("log.empty"))));
  }

  function viewLog() {
    const box = el("div", null, el("p", { class: "loading" }, t("common.loading")));
    viewLogAsync(box);
    return box;
  }

  // ---------------------------------------------------------------------------
  // Help
  // ---------------------------------------------------------------------------

  const FAQ = ["how", "cgnat", "ipv6", "delete", "rebind", "key", "other_host", "update_now", "uninstall"];

  function viewHelp() {
    return [
      el("div", { class: "page-head" }, el("h1", null, t("tab.help"))),
      el("section", { class: "panel faq" }, FAQ.map((k) => el("details", null,
        el("summary", null, t("help." + k + ".q")), el("p", null, t("help." + k + ".a"))))),
      el("p", { class: "muted" }, "Advanced DNS " + (S.data.version || ""))
    ];
  }

  // ---------------------------------------------------------------------------
  // Requests from other DSM apps ("make this reachable from outside")
  // ---------------------------------------------------------------------------

  const HOST_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

  // Checks a request passed on by the DSM window. Returns the cleaned request
  // or null (then Advanced DNS just opens normally). Values are only ever
  // used as text.
  function exposeRequest(raw) {
    if (!raw || typeof raw !== "object" || raw.action !== "expose") return null;
    let name = typeof raw.name === "string" ? raw.name.trim().toLowerCase().replace(/\.$/, "") : "";
    if (name && !HOST_RE.test(name)) return null;
    const p = raw.https_port === undefined || raw.https_port === null || raw.https_port === "" ? "443" : String(raw.https_port);
    if (!/^[0-9]{1,5}$/.test(p)) return null;
    const port = parseInt(p, 10);
    if (port < 1 || port > 65535) return null;
    let requester = typeof raw.requester === "string" ? raw.requester.trim() : "";
    if (requester.length > 60 || /[\u0000-\u001f\u007f<>]/.test(requester)) requester = "";
    return { name: name, port: port, requester: requester };
  }

  async function openExpose(req) {
    S.tab = null;
    renderTabs();
    const view = document.getElementById("view");
    fill(view, el("p", { class: "loading" }, t("common.loading")));
    if (!(await reload())) return;
    const fi = await api("fritz_get");
    let fr = null;
    if (fi.ok && fi.configured) {
      fill(view, el("p", { class: "loading" }, t("fritz.reading")));
      fr = await api("fritz_check");
    }
    fill(view, viewExpose(req, fi, fr));
  }

  function viewExpose(req, fi, fr) {
    const accounts = S.data.accounts || [];
    const records = (S.data.records || []).map((x) => x.name);
    const name = input({ value: req.name, placeholder: "app.example.com", maxlength: "253" });
    const account = select(accounts.map((a) => [a.id, a.name]), (accounts[0] || {}).id);
    const port = req.port;
    const fritzOk = !!(fr && fr.ok);
    const net = fritzOk ? fr.net || {} : (S.data.state || {}).net || {};
    const versions = net.verdict === "reachable" ? "ipv4_ipv6" : "ipv6";
    const nas = fritzOk ? (fr.devices || []).find((d) => d.address && d.address === fr.nas_ipv4) : null;

    const stepDns = check(t("expose.step_dns"), accounts.length > 0);
    const stepRebind = check(t("expose.step_rebind"), fritzOk && Array.isArray(fr.rebind_exceptions));
    const stepPort = check(t("expose.step_port", { port: port, versions: t("fritz.versions_" + versions) }), fritzOk && !!nas);
    const dnsNote = el("div", { class: "help" });
    const rebindNote = el("div", { class: "help" });
    const portNote = el("div", { class: "help" });
    const jobBox = el("div", { class: "job-banner", role: "status" });
    const results = el("ul", { class: "plain-list" });
    const msg = el("div");

    if (!accounts.length) {
      stepDns.box.disabled = true;
      stepDns.box.checked = false;
      fill(dnsNote, t("expose.no_account"), " ", button(t("tab.accounts"), { small: true, onclick: () => show("accounts") }));
    }
    let fritzHint = null;
    if (!fi.ok || !fi.configured) {
      fritzHint = notice("info", t("expose.no_fritz"), " ", button(t("tab.fritz"), { small: true, onclick: () => show("fritz") }));
    } else if (!fritzOk) {
      fritzHint = notice("error", errText(fr.error, fr.detail));
    }
    if (!fritzOk) {
      stepRebind.box.disabled = stepPort.box.disabled = true;
    } else {
      if (!Array.isArray(fr.rebind_exceptions)) {
        stepRebind.box.disabled = true;
        fill(rebindNote, t("fritz.rebind_manual"));
      }
      if (!nas) {
        stepPort.box.disabled = true;
        fill(portNote, t("expose.no_nas_device"));
      } else {
        const existing = (fr.sharings || []).find((s) => s.kind === "port" && s.protocol === "TCP" &&
          Number(s.external_port) === port && s.device === nas.name);
        if (existing) {
          stepPort.box.checked = false;
          fill(portNote, t("expose.port_exists", { name: existing.name }));
        } else {
          fill(portNote, t("expose.port_target", { device: anon(nas.name), address: anon(nas.address) }));
        }
      }
    }
    if (versions === "ipv6") portNote.append(" ", t("expose.port_ipv6_only"));

    // Hints that depend on the name.
    const updName = () => {
      const n = name.value.trim().toLowerCase().replace(/\.$/, "");
      if (accounts.length) {
        const managed = records.includes(n);
        stepDns.box.checked = !managed && stepDns.box.checked;
        fill(dnsNote, managed ? t("expose.dns_exists") : t("expose.dns_help"));
      }
      if (fritzOk && Array.isArray(fr.rebind_exceptions)) {
        const has = fr.rebind_exceptions.some((d) => String(d.name).toLowerCase() === n);
        if (has) stepRebind.box.checked = false;
        fill(rebindNote, has ? t("expose.rebind_exists") : t("expose.rebind_help"));
      }
    };
    name.addEventListener("change", updName);
    name.addEventListener("input", updName);
    updName();

    const addResult = (ok, text) => results.append(el("li", null, pill(ok ? "ok" : "bad", ok ? t("expose.ok") : t("expose.failed")), " ", text));

    const run = button(t("expose.run"), {
      kind: "primary", onclick: async () => {
        const n = name.value.trim().toLowerCase().replace(/\.$/, "");
        if (!HOST_RE.test(n)) {
          fill(msg, notice("error", t("err.invalid_name")));
          return;
        }
        if (!stepDns.box.checked && !stepRebind.box.checked && !stepPort.box.checked) {
          fill(msg, notice("error", t("expose.nothing")));
          return;
        }
        fill(msg, null);
        run.disabled = name.disabled = account.disabled = true;
        for (const c of [stepDns, stepRebind, stepPort]) c.box.disabled = true;
        fill(results);
        if (stepDns.box.checked) {
          const r = await api("records_add", {
            record: { account: account.value, enabled: true, aaaa: true, a: "auto", a_unreachable: "delete" }, names: [n]
          });
          addResult(r.ok, r.ok ? t("expose.dns_done", { name: n }) : errText(r.error));
        }
        if (stepRebind.box.checked) {
          const ok = await fritzJob(jobBox, "rebind_add", { name: n });
          addResult(ok, t("expose.step_rebind"));
        }
        if (stepPort.box.checked) {
          const ok = await fritzJob(jobBox, "sharing_add", {
            device_id: nas.id, name: ("HTTPS " + n).slice(0, 64), protocol: "TCP",
            external_port: port, internal_port: port, ip_versions: versions, enabled: true
          });
          addResult(ok, t("expose.step_port", { port: port, versions: t("fritz.versions_" + versions) }));
        }
        actionsRow.remove();
        fill(msg, notice("info", t("expose.finished")),
          el("div", { class: "actions" }, button(t("expose.to_overview"), { kind: "primary", onclick: () => show("overview") })));
      }
    });

    const actionsRow = el("div", { class: "actions" }, button(t("common.cancel"), { onclick: () => show("overview") }), run);
    return [
      el("div", { class: "page-head" }, el("h1", null, t("expose.title"))),
      el("section", { class: "panel" },
        el("p", null, req.requester ? t("expose.intro_from", { app: req.requester }) : t("expose.intro")),
        el("div", { class: "form" },
          field(t("expose.name"), name, req.name ? null : t("expose.name_help")),
          accounts.length ? field(t("expose.account"), account) : null,
          el("fieldset", { class: "form" }, el("legend", null, t("expose.steps")),
            el("div", null, stepDns.node, dnsNote),
            el("div", null, stepRebind.node, rebindNote),
            el("div", null, stepPort.node, portNote)),
          fritzHint,
          notice("warn", t("expose.confirm_note")),
          jobBox, results, msg, actionsRow))
    ];
  }

  const VIEWS = {
    overview: viewOverview, records: viewRecords, accounts: viewAccounts, fritz: viewFritz,
    settings: viewSettings, log: viewLog, help: viewHelp
  };

  // ---------------------------------------------------------------------------
  // Start
  // ---------------------------------------------------------------------------

  (async function start() {
    try {
      await loadI18n();
    } catch (e) {
      document.getElementById("view").textContent = "Failed to load language files.";
      return;
    }
    document.title = t("app.title");
    await show("overview");
    // Requests from other DSM apps arrive from the DSM window (see
    // AdvancedDNS.js) once this page says it is ready.
    window.addEventListener("message", (e) => {
      if (e.origin !== location.origin || e.source !== window.parent) return;
      const d = e.data;
      if (!d || d.advdns !== "launch") return;
      const req = exposeRequest(d.request);
      if (req) openExpose(req);
    });
    if (window.parent !== window) window.parent.postMessage({ advdns: "ready" }, location.origin);
  })();
})();
