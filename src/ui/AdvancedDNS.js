// DSM desktop integration: opens the Advanced DNS web interface in a DSM window.
Ext.namespace("SYNO.SDS.AdvancedDNS");

Ext.define("SYNO.SDS.AdvancedDNS.Application", {
  extend: "SYNO.SDS.AppInstance",
  appWindowName: "SYNO.SDS.AdvancedDNS.MainWindow",
  constructor: function () {
    this.callParent(arguments);
  }
});

Ext.define("SYNO.SDS.AdvancedDNS.MainWindow", {
  extend: "SYNO.SDS.AppWindow",
  constructor: function (config) {
    this.appInstance = config.appInstance;
    // DSM sets jsConfig (from ui/config) on the prototype of every class listed
    // there; jsBaseURL is the package's UI folder, webman/3rdparty/<package
    // name>. The package name differs between builds.
    var base = (this.jsConfig && this.jsConfig.jsBaseURL) || "webman/3rdparty/AdvancedDNS";
    SYNO.SDS.AdvancedDNS.MainWindow.superclass.constructor.call(this, Ext.apply({
      layout: "fit",
      resizable: true,
      cls: "syno-app-win",
      maximizable: true,
      minimizable: true,
      width: 1000,
      height: 720,
      // The timestamp prevents the browser from showing a cached page after updates.
      html: '<iframe src="' + base + '/index.html?v=' + Date.now() +
        '" style="width:100%;height:100%;border:none;margin:0" title="Advanced DNS"></iframe>'
    }, config));
  },
  // Other DSM apps can open Advanced DNS with a request, e.g.
  //   SYNO.SDS.AppLaunch("SYNO.SDS.AdvancedDNS.Application",
  //     { action: "expose", name: "app.example.com", https_port: 443, requester: "Some App" })
  // DSM calls onOpen (first start) or onRequest (already running) with that
  // object. Only plain values are passed on to the page in the iframe, which
  // validates them again and asks the user before anything is changed.
  onOpen: function (param) {
    // Listen before the page has loaded, so its "ready" message is not missed.
    this.listenToPage();
    SYNO.SDS.AdvancedDNS.MainWindow.superclass.onOpen.apply(this, arguments);
    this.queueLaunch(param);
  },
  onRequest: function (param) {
    SYNO.SDS.AdvancedDNS.MainWindow.superclass.onRequest.apply(this, arguments);
    this.queueLaunch(param);
  },
  queueLaunch: function (param) {
    if (!param || typeof param !== "object" || param.action !== "expose") {
      return;
    }
    var port = param.https_port;
    this.pendingLaunch = {
      action: "expose",
      name: typeof param.name === "string" ? param.name.slice(0, 260) : "",
      https_port: typeof port === "number" || typeof port === "string" ? String(port).slice(0, 8) : "",
      requester: typeof param.requester === "string" ? param.requester.slice(0, 80) : ""
    };
    this.listenToPage();
    this.deliverLaunch();
  },
  listenToPage: function () {
    if (this.messageHandler) {
      return;
    }
    var me = this;
    this.messageHandler = function (e) {
      var frame = me.getFrame();
      if (!frame || e.source !== frame.contentWindow || e.origin !== window.location.origin) {
        return;
      }
      if (e.data && e.data.advdns === "ready") {
        me.pageReady = true;
        me.deliverLaunch();
      }
    };
    window.addEventListener("message", this.messageHandler);
  },
  getFrame: function () {
    return this.body && this.body.dom ? this.body.dom.querySelector("iframe") : null;
  },
  deliverLaunch: function () {
    var frame = this.getFrame();
    if (!this.pendingLaunch || !this.pageReady || !frame || !frame.contentWindow) {
      return;
    }
    frame.contentWindow.postMessage({ advdns: "launch", request: this.pendingLaunch }, window.location.origin);
    this.pendingLaunch = null;
  },
  onClose: function () {
    if (this.messageHandler) {
      window.removeEventListener("message", this.messageHandler);
      this.messageHandler = null;
    }
    SYNO.SDS.AdvancedDNS.MainWindow.superclass.onClose.apply(this, arguments);
    this.doClose();
    return true;
  }
});
