"""DNS provider interface.

A provider manages the A and AAAA records of one account. The engine asks
for the current records of a name and type and then sets or deletes them;
every provider implements the same small interface, so new providers only
add a module here and an entry in REGISTRY.

Two kinds of providers:

* Record providers (IONOS, Cloudflare, Hetzner, deSEC, RFC 2136) read, set and
  delete single records through an API.
* Update-only providers (DynDNS2 services, DuckDNS) can only "point this name
  at these addresses". They have no way to read or delete records: the
  current state is read from DNS, both addresses of a name go out in one
  update, and an A record that must go away is reported instead of removed
  (see UpdateOnlyProvider).
"""


class ProviderError(Exception):
    """A provider call failed.

    code      short error code (the UI translates it)
    retry     True when trying again later may help (network, 5xx, 429)
    retry_after  seconds the provider asked us to wait (429), or None
    detail    short technical text for the log, never containing secrets
    """

    def __init__(self, code, retry=True, retry_after=None, detail=""):
        Exception.__init__(self, code)
        self.code = code
        self.retry = retry
        self.retry_after = retry_after
        self.detail = detail


def parse_retry_after(value):
    """Seconds from a Retry-After header (seconds or HTTP date), else None."""
    v = str(value or "").strip()
    if not v:
        return None
    if v.isdigit():
        return int(v)
    try:
        import email.utils
        import time
        when = email.utils.parsedate_to_datetime(v)
        return max(0, int(when.timestamp() - time.time()))
    except (TypeError, ValueError, OverflowError):
        return None


class Record:
    def __init__(self, rid, name, rtype, content, ttl, disabled=False):
        self.id = rid
        self.name = name
        self.type = rtype
        self.content = content
        self.ttl = ttl
        self.disabled = disabled

    def as_dict(self):
        return {"id": self.id, "name": self.name, "type": self.type, "content": self.content,
                "ttl": self.ttl, "disabled": self.disabled}


class Provider:
    """Base class of record providers."""

    NAME = ""
    # Capabilities (the engine and the UI read them).
    CAN_DELETE = True       # can remove an A record
    MANAGES_TTL = True      # the record TTL is set by Advanced DNS
    LISTS_ZONES = True      # check() returns zones, hosts() lists names
    UPDATE_ONLY = False

    def __init__(self, account, secret, dev=None):
        self.account = account
        self.secret = secret or {}
        self.dev = dev or {}

    def check(self):
        """Verify the credentials. Returns a list of zone names."""
        raise NotImplementedError

    def hosts(self):
        """Names that already have A or AAAA records, for the add form:
        a list of {"name", "zone", "A": [...], "AAAA": [...]}."""
        raise NotImplementedError

    def get(self, name, rtype):
        """Current records of `name` and `rtype` as a list of Record."""
        raise NotImplementedError

    def set(self, name, rtype, content, ttl, current):
        """Make `content` the only record of `name`/`rtype`. `current` is
        the result of get(). Returns a short description of the change."""
        raise NotImplementedError

    def delete(self, name, rtype, current):
        """Delete all records in `current`."""
        raise NotImplementedError


class UpdateOnlyProvider(Provider):
    """Base class of providers that can only set the addresses of a name.

    prepare(name, ipv4, ipv6) is called by the engine before a record is
    handled, with the addresses that should be published (None = no such
    record). set() then sends ONE update with both, at most once per run.
    Subclasses implement send(name, ipv4, ipv6) and must make sure that an
    IPv4 is never filled in by the server when ipv4 is None.
    """

    CAN_DELETE = False
    MANAGES_TTL = False
    LISTS_ZONES = False
    UPDATE_ONLY = True

    def __init__(self, account, secret, dev=None):
        Provider.__init__(self, account, secret, dev)
        self._want = {}
        self._sent = set()

    def prepare(self, name, ipv4, ipv6):
        self._want[name] = (ipv4, ipv6)

    def check(self):
        return []

    def hosts(self):
        return []

    def get(self, name, rtype):
        """Read the published addresses from DNS (the authoritative servers
        when they can be found, else the configured public resolver)."""
        from .. import dnsq
        status, addrs = dnsq.lookup(name, rtype, self.dev, getattr(self, "resolver", None))
        if status == "error":
            raise ProviderError("dns_lookup_failed", detail="%s %s" % (name, rtype))
        return [Record(None, name, rtype, a, None) for a in addrs or []]

    def set(self, name, rtype, content, ttl, current):
        ipv4, ipv6 = self._want.get(name, (None, None))
        if rtype == "A":
            ipv4 = content
        else:
            ipv6 = content
        if name in self._sent:
            return "updated"
        self.send(name, ipv4, ipv6)
        self._sent.add(name)
        return "updated"

    def delete(self, name, rtype, current):
        raise ProviderError("cannot_delete", retry=False)

    def send(self, name, ipv4, ipv6):
        raise NotImplementedError


# Provider registry: module, class and the fields of the account form.
# Field kinds: "secret" (stored in secrets/, never shown again), "text",
# "choice" (with "choices"). "optional": may stay empty.
REGISTRY = {
    "ionos": {"module": "ionos", "cls": "IonosProvider",
              "fields": [{"key": "api_key", "kind": "secret"}]},
    "cloudflare": {"module": "cloudflare", "cls": "CloudflareProvider",
                   "fields": [{"key": "api_token", "kind": "secret"}]},
    "hetzner": {"module": "hetzner", "cls": "HetznerProvider",
                "fields": [{"key": "api_token", "kind": "secret"}]},
    "desec": {"module": "desec", "cls": "DesecProvider",
              "fields": [{"key": "token", "kind": "secret"}]},
    "dyndns2": {"module": "dyndns", "cls": "DynDns2Provider",
                "fields": [{"key": "preset", "kind": "choice",
                            "choices": ["strato", "dynu", "noip", "selfhost", "spdyn", "custom"]},
                           {"key": "url", "kind": "text", "optional": True, "show_if": {"preset": "custom"}},
                           {"key": "username", "kind": "text"},
                           {"key": "password", "kind": "secret"}]},
    "duckdns": {"module": "dyndns", "cls": "DuckDnsProvider",
                "fields": [{"key": "token", "kind": "secret"}]},
    "dynv6": {"module": "dyndns", "cls": "Dynv6Provider",
              "fields": [{"key": "token", "kind": "secret"}]},
    "rfc2136": {"module": "rfc2136", "cls": "Rfc2136Provider",
                "fields": [{"key": "server", "kind": "text"},
                           {"key": "key_name", "kind": "text"},
                           {"key": "algorithm", "kind": "choice", "choices": ["hmac-sha256", "hmac-sha512"]},
                           {"key": "tsig_secret", "kind": "secret"},
                           {"key": "zone", "kind": "text", "optional": True}]},
}


def provider_info():
    """Registry data for the UI (no module names)."""
    out = {}
    for name, r in REGISTRY.items():
        cls = _class(name)
        out[name] = {"fields": r["fields"], "update_only": cls.UPDATE_ONLY, "can_delete": cls.CAN_DELETE,
                     "manages_ttl": cls.MANAGES_TTL, "lists_zones": cls.LISTS_ZONES}
    return out


def _class(name):
    import importlib
    r = REGISTRY[name]
    return getattr(importlib.import_module("." + r["module"], __name__), r["cls"])


def get_provider(account, secret, dev=None):
    name = account.get("provider")
    if name not in REGISTRY:
        raise ProviderError("unknown_provider", retry=False)
    return _class(name)(account, secret, dev)
