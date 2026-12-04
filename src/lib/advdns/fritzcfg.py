"""Stored FRITZ!Box login: address, user and the pinned certificate in
config.json ("fritz"), the password in secrets/fritz.json."""

from . import fritz, store

SECRET_ID = "fritzbox0001"


def settings():
    cfg = store.load_config()
    f = cfg.get("fritz") or {}
    return {"host": f.get("host", ""), "user": f.get("user", ""), "fingerprint": f.get("fingerprint", "")}


def configured():
    s = settings()
    return bool(s["host"] and s["user"] and store.load_secret(SECRET_ID).get("password"))


def open_box(second_factor=None):
    s = settings()
    pw = store.load_secret(SECRET_ID).get("password", "")
    if not (s["host"] and s["user"] and pw):
        raise fritz.FritzError("fritz_not_configured")
    return fritz.Box(s["host"], s["user"], pw, s["fingerprint"], store.dev_overrides(), second_factor)


def save(host, user, password, fingerprint):
    cfg = store.load_config()
    cfg["fritz"] = {"host": host, "user": user, "fingerprint": fingerprint}
    store.save_config(cfg)
    if password:
        store.save_secret(SECRET_ID, {"password": password})


def forget():
    cfg = store.load_config()
    cfg.pop("fritz", None)
    store.save_config(cfg)
    store.delete_secret(SECRET_ID)
