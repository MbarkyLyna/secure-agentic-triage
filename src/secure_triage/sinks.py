"""Decision sinks: where `auto_close | human_queue | page_human` records actually go.

Records are pseudonymized (no vault contents). Writing a vendor integration is ~30 lines: implement
`emit(record)` -- see ARCHITECTURE.md for an example.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Protocol

from .netutil import RedirectRefused, open_url, validate_url


class Sink(Protocol):
    def emit(self, record: dict[str, Any]) -> None: ...


class JsonlSink:
    """Append-only JSONL, one file per decision type: <dir>/<decision>.jsonl."""

    def __init__(self, directory: Path) -> None:
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def emit(self, record: dict[str, Any]) -> None:
        path = self.dir / f"{record['decision']}.jsonl"
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
            fh.flush()


class StdoutSink:
    """Print one JSON line per decision."""

    def emit(self, record: dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(record, sort_keys=True) + "\n")
        sys.stdout.flush()


class WebhookSink:
    """POST JSON with an HMAC-SHA256 signature header; retry with backoff; dead-letter on exhaustion."""

    def __init__(
        self,
        url: str,
        secret: bytes,
        dead_letter: Path,
        retries: int = 3,
        backoff_s: float = 0.5,
        timeout_s: float = 10.0,
    ) -> None:
        self.url, self.secret, self.dead_letter = validate_url(url, "--webhook"), secret, Path(dead_letter)
        self.retries, self.backoff_s, self.timeout_s = retries, backoff_s, timeout_s
        self.dead_letter.parent.mkdir(parents=True, exist_ok=True)

    def sign(self, body: bytes) -> str:
        return "sha256=" + hmac.new(self.secret, body, hashlib.sha256).hexdigest()

    def emit(self, record: dict[str, Any]) -> None:
        body = json.dumps(record, sort_keys=True).encode()
        headers = {"Content-Type": "application/json", "X-Triage-Signature": self.sign(body)}
        last = ""
        for attempt in range(self.retries + 1):
            try:
                req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")
                with open_url(req, self.timeout_s) as resp:
                    if 200 <= resp.status < 300:
                        return
                    last = f"status {resp.status}"
            except RedirectRefused as exc:
                last = str(exc)
                break  # a redirect will not change on retry
            except (urllib.error.URLError, OSError) as exc:
                last = str(exc)
            if attempt < self.retries:
                time.sleep(self.backoff_s * (2**attempt))
        with open(self.dead_letter, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"record": record, "error": last, "ts": time.time()}, sort_keys=True) + "\n")


class MultiSink:
    """Fan out to several sinks; a failing sink never blocks the others or the pipeline."""

    def __init__(self, sinks: list[Sink]) -> None:
        self.sinks = sinks
        self.errors = 0

    def emit(self, record: dict[str, Any]) -> None:
        for s in self.sinks:
            try:
                s.emit(record)
            except Exception as exc:
                self.errors += 1
                print(f"sink error ({type(s).__name__}): {exc}", file=sys.stderr)
