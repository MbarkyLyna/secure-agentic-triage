"""B5: HTTP handling of ThinBackend / sinks / models. Local http.server fixtures only (no real network)."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from secure_triage import cli
from secure_triage.agents.thin import ThinBackend
from secure_triage.models import FailureReason

GOOD = '{"category":"malware","severity":"critical","confidence":0.9,"rationale":"r"}'


def make_server(handler_fn: Any) -> tuple[HTTPServer, str, list[dict[str, Any]]]:
    """handler_fn(handler, n, headers) is called for each request; it must send the response itself."""
    seen: list[dict[str, Any]] = []

    class H(BaseHTTPRequestHandler):
        def _go(self) -> None:
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            seen.append({"path": self.path, "headers": dict(self.headers), "body": body})
            handler_fn(self, len(seen), self.headers)

        do_POST = _go  # noqa: N815
        do_GET = _go  # noqa: N815

        def log_message(self, *a: Any) -> None:
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}", seen


def reply(h: BaseHTTPRequestHandler, code: int, text: str = "", headers: dict[str, str] | None = None) -> None:
    payload = (
        json.dumps({"choices": [{"message": {"content": text}}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}})
        if code == 200
        else text
    )
    h.send_response(code)
    for k, v in (headers or {}).items():
        h.send_header(k, v)
    h.end_headers()
    h.wfile.write(payload.encode())


def thin(url: str, **kw: Any) -> ThinBackend:
    kw.setdefault("timeout_s", 5)
    kw.setdefault("backoff_s", 0.01)
    return ThinBackend(url, "SECRET-KEY", "m1", "m2", **kw)


# ---- (a) wasteful retries ----


@pytest.mark.parametrize("code", [400, 401, 403, 404, 422])
def test_non_retryable_status_is_called_once(code: int) -> None:
    srv, url, seen = make_server(lambda h, n, hd: reply(h, code, "nope"))
    r = asyncio.run(thin(url).triage("a"))
    srv.shutdown()
    assert r.failure is FailureReason.HTTP and len(seen) == 1


@pytest.mark.parametrize("code", [408, 425, 429, 500, 502, 503, 504])
def test_retryable_status_is_retried_then_succeeds(code: int) -> None:
    srv, url, seen = make_server(lambda h, n, hd: reply(h, code if n == 1 else 200, "x" if n == 1 else GOOD))
    r = asyncio.run(thin(url).triage("a"))
    srv.shutdown()
    assert r.failure is None and len(seen) == 2


def test_retry_after_is_honoured_and_capped() -> None:
    sleeps: list[float] = []
    srv, url, _ = make_server(
        lambda h, n, hd: reply(
            h, 429 if n <= 2 else 200, "x" if n <= 2 else GOOD, {"Retry-After": "7" if n == 1 else "99999"}
        )
    )
    be = thin(url, max_retries=3)
    be._sleep = sleeps.append  # type: ignore[attr-defined]
    be._rand = lambda: 0.0  # type: ignore[attr-defined]  # no jitter: isolate Retry-After
    r = asyncio.run(be.triage("a"))
    srv.shutdown()
    assert r.failure is None
    assert sleeps[0] >= 7 and sleeps[1] <= 60  # honoured, then capped (cap documented as 60 s)


def test_full_jitter_is_applied() -> None:
    sleeps: list[float] = []
    srv, url, _ = make_server(lambda h, n, hd: reply(h, 503 if n < 3 else 200, "x" if n < 3 else GOOD))
    be = thin(url, backoff_s=2.0)
    be._sleep = sleeps.append  # type: ignore[attr-defined]
    be._rand = lambda: 0.5  # type: ignore[attr-defined]
    asyncio.run(be.triage("a"))
    srv.shutdown()
    assert sleeps == [1.0, 2.0]  # uniform(0, backoff * 2**attempt) with rand=0.5


# ---- (b) json_mode poisoning ----


def test_unrelated_400_does_not_disable_json_mode() -> None:
    srv, url, seen = make_server(lambda h, n, hd: reply(h, 400, "model not found"))
    be = thin(url)
    asyncio.run(be.triage("a"))
    srv.shutdown()
    assert be.json_mode is True and len(seen) == 1


def test_response_format_400_downgrades_per_call_not_per_instance() -> None:
    srv, url, seen = make_server(
        lambda h, n, hd: reply(h, 400 if n == 1 else 200, "response_format unsupported" if n == 1 else GOOD)
    )
    be = thin(url)
    r = asyncio.run(be.triage("a"))
    srv.shutdown()
    assert r.failure is None and b"response_format" not in seen[1]["body"] and be.json_mode is True


# ---- (c) retry budget vs worker timeout ----


def test_deadline_stops_retries() -> None:
    srv, url, seen = make_server(lambda h, n, hd: (time.sleep(0.4), reply(h, 503, "slow"))[1])
    be = thin(url, timeout_s=2, max_retries=10, backoff_s=0.3, deadline_s=1.2)
    t0 = time.monotonic()
    r = asyncio.run(be.triage("a"))
    elapsed = time.monotonic() - t0
    srv.shutdown()
    assert r.failure is FailureReason.HTTP
    assert elapsed < 2.5 and len(seen) < 10, (elapsed, len(seen))


def test_default_deadline_is_below_the_worker_timeout() -> None:
    from secure_triage.agents import make_backend

    be = make_backend("thin")
    assert isinstance(be, ThinBackend) and be.deadline_s is not None and be.deadline_s <= 110


# ---- (d) key leak on redirect (VERIFIED repro, verbatim shape) ----


def test_redirect_does_not_forward_authorization() -> None:
    target, turl, tseen = make_server(lambda h, n, hd: reply(h, 200, GOOD))
    origin, ourl, _ = make_server(lambda h, n, hd: reply(h, 302, "", {"Location": f"{turl}/x"}))
    r = asyncio.run(thin(ourl).triage("a"))
    origin.shutdown()
    target.shutdown()
    assert r.failure is FailureReason.HTTP
    assert all("SECRET-KEY" not in json.dumps(s["headers"]) for s in tseen)
    assert tseen == []  # the redirect was refused, the target was never contacted


def test_redirect_refused_for_webhook_and_models(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from secure_triage.sinks import WebhookSink

    target, turl, tseen = make_server(lambda h, n, hd: reply(h, 200, "ok"))
    origin, ourl, oseen = make_server(lambda h, n, hd: reply(h, 307, "", {"Location": f"{turl}/hook"}))
    sink = WebhookSink(ourl, b"s", tmp_path / "dl.jsonl", retries=0)
    sink.emit({"id": "A", "decision": "human_queue"})
    assert tseen == [] and (tmp_path / "dl.jsonl").exists()
    monkeypatch.setenv("LLM_BASE_URL", ourl)
    monkeypatch.setenv("LLM_API_KEY", "SECRET-KEY")
    assert cli.main(["models"]) == 1
    origin.shutdown()
    target.shutdown()
    assert tseen == []


# ---- (e) URL policy ----


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/v1",
        "file:///etc/passwd",
        "ftp://example.com/x",
        "gopher://x",
        "http://10.0.0.5/v1",
        "example.com/v1",
    ],
)
def test_url_policy_rejects(url: str) -> None:
    from secure_triage.netutil import ConfigError, validate_url

    with pytest.raises(ConfigError):
        validate_url(url, "LLM_BASE_URL")
    with pytest.raises(ConfigError):
        ThinBackend(url, "k", "m")


@pytest.mark.parametrize(
    "url", ["https://api.example.com/v1", "http://127.0.0.1:8080/v1", "http://localhost:11434/v1", "http://[::1]:9/v1"]
)
def test_url_policy_accepts(url: str) -> None:
    from secure_triage.netutil import validate_url

    assert validate_url(url, "LLM_BASE_URL") == url


def test_cli_bad_urls_exit_2(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, keydir: Path) -> None:
    monkeypatch.setenv("LLM_BASE_URL", "http://example.com/v1")
    assert cli.main(["models"]) == 2
    monkeypatch.delenv("LLM_BASE_URL")
    monkeypatch.setenv("TRIAGE_KEY_FILE", str(keydir / "key.bin"))
    monkeypatch.setenv("TRIAGE_DB", str(keydir / "t.db"))
    monkeypatch.setenv("TRIAGE_WEBHOOK_SECRET", "s")
    monkeypatch.setenv("TRIAGE_OUT_DIR", str(tmp_path / "o"))
    inp = tmp_path / "i.jsonl"
    inp.write_text('{"id": "A", "raw": "x"}\n')
    assert cli.main(["run", "--input", str(inp), "--sandbox", "none", "--webhook", "http://example.com/hook"]) == 2


# ---- (f) response size cap ----


def test_oversized_response_is_a_failure_not_an_allocation() -> None:
    big = "x" * (2 * 1024 * 1024 + 10)
    srv, url, seen = make_server(lambda h, n, hd: reply(h, 200, big))
    r = asyncio.run(thin(url, max_retries=0).triage("a"))
    srv.shutdown()
    assert r.failure is FailureReason.HTTP
