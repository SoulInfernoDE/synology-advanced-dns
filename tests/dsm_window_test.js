// Checks the launch handling of src/ui/AdvancedDNS.js with a minimal stand-in
// for DSM's Ext classes (run by test_core.py when node is installed).
"use strict";
const fs = require("fs");
const path = require("path");
const assert = require("assert");

const classes = {};
const listeners = [];
const posted = [];
const origin = "https://nas.example:5001";
global.window = {
  location: { origin: origin },
  addEventListener: (type, fn) => listeners.push(fn),
  removeEventListener: (type, fn) => listeners.splice(listeners.indexOf(fn), 1)
};
function Base() {}
Base.prototype.onOpen = function () {};
Base.prototype.onRequest = function () {};
Base.prototype.onClose = function () { return true; };
Base.prototype.doClose = function () {};
global.SYNO = { SDS: {} };
global.Ext = {
  namespace: () => {},
  apply: (a, b) => Object.assign(a, b),
  define: (name, def) => {
    const parent = def.extend === "SYNO.SDS.AppWindow" ? Base : function () {};
    function C(config) { if (def.constructor !== Object) def.constructor.call(this, config || {}); }
    C.prototype = Object.create(parent.prototype);
    C.superclass = parent.prototype;
    Object.assign(C.prototype, def);
    C.prototype.callParent = function () {};
    classes[name] = C;
    const parts = name.split(".");
    let o = global;
    parts.slice(0, -1).forEach((p) => { o[p] = o[p] || {}; o = o[p]; });
    o[parts[parts.length - 1]] = C;
  }
};
Base.prototype.constructor = function () {};

eval(fs.readFileSync(path.join(__dirname, "..", "src", "ui", "AdvancedDNS.js"), "utf8"));

const W = classes["SYNO.SDS.AdvancedDNS.MainWindow"];
const w = Object.create(W.prototype);
const frameWin = { postMessage: (msg, target) => posted.push({ msg, target }) };
w.body = { dom: { querySelector: () => ({ contentWindow: frameWin }) } };
const send = (data, source, from) => listeners.forEach((fn) => fn({ data, source: source || frameWin, origin: from || origin }));

// First start with a request: nothing is posted before the page is ready.
w.onOpen({ action: "expose", name: "pakete.example.com", https_port: 443, requester: "SPK Feed", extra: { x: 1 } });
assert.strictEqual(listeners.length, 1);
assert.strictEqual(posted.length, 0);
// A "ready" from another window or origin is ignored.
send({ advdns: "ready" }, {});
send({ advdns: "ready" }, frameWin, "https://evil.example");
assert.strictEqual(posted.length, 0);
send({ advdns: "ready" });
assert.strictEqual(posted.length, 1);
assert.deepStrictEqual(posted[0].msg, {
  advdns: "launch",
  request: { action: "expose", name: "pakete.example.com", https_port: "443", requester: "SPK Feed" }
});
assert.strictEqual(posted[0].target, origin);

// Already running: the request is passed on at once; other actions and
// non-plain values are dropped.
w.onRequest({ action: "expose", name: { toString: () => "x" }, https_port: [443] });
assert.deepStrictEqual(posted[1].msg.request, { action: "expose", name: "", https_port: "", requester: "" });
w.onRequest({ action: "delete" });
w.onRequest(undefined);
w.onRequest("expose");
assert.strictEqual(posted.length, 2);

// Opening without a request posts nothing, closing removes the listener.
const w2 = Object.create(W.prototype);
w2.body = w.body;
w2.onOpen({});
send({ advdns: "ready" });
assert.strictEqual(posted.length, 2);
w.onClose();
w2.onClose();
assert.strictEqual(listeners.length, 0);
console.log("dsm window ok");
