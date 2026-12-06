"""H4: sink files are private; webhook signatures bind a timestamp so receivers can reject replays."""

from __future__ import annotations

import hashlib
import hmac
import os
import stat
import sys
import time
from pathlib import Path

import pytest

from secure_triage.sinks import JsonlSink, WebhookSink

sys.path.insert(0, str(Path(__file__).parent))
from test_b5_http import make_server, reply  # noqa: E402

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits; on Windows use NTFS ACLs")


@posix_only
def test_jsonl_sink_dir_0700_and_files_0600(tmp_path: Path) -> None:
    old = os.umask(0o000)  # a permissive umask must not weaken the result
    try:
        sink = JsonlSink(tmp_path / "decisions")
        sink.emit({"id": "A", "decision": "page_human"})
        sink.emit({"id": "B", "decision": "page_human"})
    finally:
        os.umask(old)
    assert stat.S_IMODE((tmp_path / "decisions").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "decisions" / "page_human.jsonl").stat().st_mode) == 0o600
    assert len((tmp_path / "decisions" / "page_human.jsonl").read_text().splitlines()) == 2


@posix_only
def test_dead_letter_file_is_0600(tmp_path: Path) -> None:
    sink = WebhookSink("http://127.0.0.1:1/hook", b"s", tmp_path / "dl" / "dead.jsonl", retries=0)
    sink.emit({"id": "A", "decision": "page_human"})
    assert stat.S_IMODE((tmp_path / "dl" / "dead.jsonl").stat().st_mode) == 0o600


def test_webhook_signs_timestamp_and_body(tmp_path: Path) -> None:
    srv, url, seen = make_server(lambda h, n, hd: reply(h, 200, "ok"))
    before = int(time.time())
    WebhookSink(url, b"s3cret", tmp_path / "dl.jsonl", retries=0).emit({"id": "A", "decision": "page_human"})
    srv.shutdown()
    h, body = seen[0]["headers"], seen[0]["body"]
    ts = h["X-Triage-Timestamp"]
    assert before <= int(ts) <= int(time.time()) + 1
    assert (
        h["X-Triage-Signature"]
        == "sha256=" + hmac.new(b"s3cret", ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    )
    # a replay with a fresh timestamp but the old signature must NOT verify
    forged = "sha256=" + hmac.new(b"s3cret", str(int(ts) + 100).encode() + b"." + body, hashlib.sha256).hexdigest()
    assert forged != h["X-Triage-Signature"]
