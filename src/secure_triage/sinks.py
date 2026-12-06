"""Decision sinks: where `auto_close | human_queue | page_human` records actually go.

Records are pseudonymized (no vault contents). Writing a vendor integration is ~30 lines: implement
`emit(record)` -- see ARCHITECTURE.md for an example.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Protocol

from .netutil import RedirectRefused, open_url, validate_url


def _private_dir(path: Path) -> None:
    """Create `path` as 0700 (POSIX; on Windows rely on the parent's NTFS ACLs, see ARCHITECTURE.md)."""
    existed = path.exists()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not existed and os.name == "posix":
        os.chmod(path, 0o700)  # mkdir's mode is masked by the umask


def _append_private(path: Path, text: str) -> None:
    """Append `text`, creating the file 0600 regardless of the umask."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()


class Sink(Protocol):
    def emit(self, record: dict[str, Any]) -> None: ...


class JsonlSink:
    """Append-only JSONL, one file per decision type: <dir>/<decision>.jsonl."""

    def __init__(self, directory: Path) -> None:
        self.dir = Path(directory)
        _private_dir(self.dir)

    def emit(self, record: dict[str, Any]) -> None:
        _append_private(self.dir / f"{record['decision']}.jsonl", json.dumps(record, sort_keys=True) + "\n")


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
        _private_dir(self.dead_letter.parent)

    def sign(self, timestamp: str, body: bytes) -> str:
        """HMAC-SHA256 over `timestamp + "." + body`: the timestamp is signed so receivers can reject replays."""
        return "sha256=" + hmac.new(self.secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()

    def emit(self, record: dict[str, Any]) -> None:
        body = json.dumps(record, sort_keys=True).encode()
        last = ""
        for attempt in range(self.retries + 1):
            ts = str(int(time.time()))  # fresh per attempt, so a slow retry is not rejected as stale
            headers = {
                "Content-Type": "application/json",
                "X-Triage-Timestamp": ts,
                "X-Triage-Signature": self.sign(ts, body),
            }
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
        _append_private(
            self.dead_letter, json.dumps({"record": record, "error": last, "ts": time.time()}, sort_keys=True) + "\n"
        )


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
