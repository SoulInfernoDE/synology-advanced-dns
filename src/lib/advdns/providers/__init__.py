"""DNS provider interface.

A provider manages the A and AAAA records of one account. The engine asks
for the current records of a name and type and then sets or deletes them;
every provider implements the same small interface, so new providers only
add a module here and an entry in PROVIDERS.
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
    """Base class. Subclasses set NAME and SECRET_FIELDS and implement the
    methods below."""

    NAME = ""
    # Fields of the stored secret, for the UI (never sent back to it).
    SECRET_FIELDS = ()

    def __init__(self, account, secret, dev=None):
        self.account = account
        self.secret = secret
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


def get_provider(account, secret, dev=None):
    name = account.get("provider")
    if name == "ionos":
        from .ionos import IonosProvider
        return IonosProvider(account, secret, dev)
    raise ProviderError("unknown_provider", retry=False)
