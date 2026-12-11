"""Shared helper for JSON REST providers."""

import urllib.parse

from .. import http
from . import ProviderError, parse_retry_after


def call(base, method, path, headers, body=None, timeout=30):
    """One JSON request. Returns (status, decoded JSON or None, response headers).
    Transport problems raise ProviderError("network")."""
    try:
        r = http.request(method, base + path, body=body, timeout=timeout, headers=headers)
    except http.HttpError as e:
        raise ProviderError("network", detail=str(e)[:200])
    return r.status, r.json(), r.headers


def raise_for(status, method, path, code="", retry_after=None):
    """Map an HTTP error to a ProviderError (the detail never holds secrets)."""
    detail = "HTTP %d %s %s%s" % (status, method, path.split("?")[0], (" " + code) if code else "")
    if status == 401:
        raise ProviderError("auth_failed", retry=False, detail=detail)
    if status == 403:
        raise ProviderError("forbidden", retry=False, detail=detail)
    if status == 404:
        raise ProviderError("not_found", retry=False, detail=detail)
    if status == 429:
        raise ProviderError("rate_limited", retry_after=parse_retry_after(retry_after), detail=detail)
    if status in (400, 409, 422):
        raise ProviderError("rejected", retry=False, detail=detail)
    if status >= 500:
        raise ProviderError("server_error", retry_after=parse_retry_after(retry_after), detail=detail)
    raise ProviderError("http_%d" % status, detail=detail)


def q(value):
    return urllib.parse.quote(str(value), safe="")
