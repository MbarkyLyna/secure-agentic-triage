"""Shared HTTP safety rules: URL policy, no redirects (the API key must never follow one), capped reads."""

from __future__ import annotations

import ipaddress
import threading
import time
import urllib.error
import urllib.request
from typing import IO, Any
from urllib.parse import urlparse

MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class ConfigError(Exception):
    """Bad configuration; the CLI prints it and exits 2."""


class RedirectRefused(urllib.error.URLError):
    """A server answered with a redirect; we never follow one (urllib would forward Authorization)."""


class ResponseTooLarge(Exception):
    """The response body exceeded MAX_RESPONSE_BYTES."""


def _is_loopback(host: str | None) -> bool:
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_url(url: str, what: str) -> str:
    """Accept https://, or http:// only for loopback hosts (a key over cleartext http is a leak). Else ConfigError."""
    parsed = urlparse(url)
    if parsed.scheme == "https" and parsed.hostname:
        return url
    if parsed.scheme == "http" and _is_loopback(parsed.hostname):
        return url
    raise ConfigError(f"{what} must be https://, or http:// to a loopback host; got {url!r}")


class RateLimiter:
    """Client-side request spacing, shared by every thread that holds the same instance. `rpm <= 0` disables it."""

    def __init__(self, rpm: float) -> None:
        self.interval = 60.0 / rpm if rpm > 0 else 0.0
        self._next = 0.0
        self._lock = threading.Lock()
        self._clock = time.monotonic
        self._sleep = time.sleep

    def wait(self) -> None:
        if not self.interval:
            return
        with self._lock:
            now = self._clock()
            start = max(now, self._next)
            self._next = start + self.interval
        if start > now:
            self._sleep(start - now)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        raise RedirectRefused("redirect refused")


_OPENER = urllib.request.build_opener(_NoRedirect)


def open_url(req: urllib.request.Request, timeout: float) -> Any:
    """urlopen replacement that refuses every redirect."""
    return _OPENER.open(req, timeout=timeout)


def read_capped(resp: IO[bytes], limit: int = MAX_RESPONSE_BYTES) -> bytes:
    data = resp.read(limit + 1)
    if len(data) > limit:
        raise ResponseTooLarge(f"response larger than {limit} bytes")
    return data
