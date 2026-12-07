"""For the `thin` backend the API key and the network never enter the worker."""

from __future__ import annotations

import asyncio
import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from secure_triage.config import Settings
from secure_triage.sandbox.process import SandboxedBackend, worker_env

sys.path.insert(0, str(Path(__file__).parent))
from test_http_client import GOOD, make_server, reply  # noqa: E402

KEY = "SUPER-SECRET-API-KEY"


def _settings(url: str, keydir: Path) -> Settings:
    s = Settings()
    s.key_file = keydir / "key.bin"
    s.db_path = keydir / "t.db"
    s.llm_base_url = url
    s.llm_api_key = KEY
    s.triage_model = "m1"
    s.verifier_model = "m2"
    s.call_timeout_s = 20
    return s


def test_brokered_worker_env_has_no_key_and_no_url(keydir: Path) -> None:
    s = _settings("https://api.example.com/v1", keydir)
    env = worker_env("/tmp/x", s, "triage", brokered=True)
    assert "LLM_API_KEY" not in env and "LLM_BASE_URL" not in env and KEY not in json.dumps(env)
    legacy = worker_env("/tmp/x", s, "triage")  # frameworks keep the old path (documented)
    assert legacy["LLM_API_KEY"] == KEY


def test_thin_end_to_end_key_stays_in_parent(keydir: Path) -> None:
    srv, url, seen = make_server(lambda h, n, hd: reply(h, 200, GOOD))

    async def go() -> Any:
        be = SandboxedBackend("thin", _settings(url, keydir), concurrency=1, mode="process")
        await be.start()
        try:
            envs = [w.env for p in be._pools.values() for w in p.workers]
            assert all(KEY not in json.dumps(e) and "LLM_BASE_URL" not in e for e in envs)
            return await be.triage("5 failed logins from 10.0.0.1")
        finally:
            await be.close()

    res = asyncio.run(go())
    srv.shutdown()
    assert res.failure is None and res.severity.value == "critical"
    assert seen and seen[0]["headers"]["Authorization"] == f"Bearer {KEY}"  # the PARENT made the call
    assert seen[0]["path"].endswith("/chat/completions")


def test_container_argv_for_thin_has_no_network_and_no_key(keydir: Path) -> None:
    be = SandboxedBackend("thin", _settings("https://api.example.com/v1", keydir), mode="container")
    argv, env = be._argv("triage")
    assert argv[argv.index("--network") + 1] == "none"
    assert "LLM_API_KEY" not in argv and KEY not in json.dumps(argv) and KEY not in json.dumps(env)
    assert argv[-2:] == ["--broker", "stdio"]


def test_framework_backend_keeps_old_path(keydir: Path) -> None:
    be = SandboxedBackend("crewai", _settings("https://api.example.com/v1", keydir), mode="container")
    argv, env = be._argv("triage")
    assert "LLM_API_KEY" in argv and argv[argv.index("--network") + 1] == "bridge"


def _broker(keydir: Path):  # type: ignore[no-untyped-def]
    from secure_triage.sandbox.broker import LlmBroker

    calls: list[dict[str, Any]] = []

    class T:
        def post(self, body: dict[str, Any], timeout_s: float) -> dict[str, Any]:
            calls.append(body)
            return {"choices": [{"message": {"content": "ok"}}]}

    return LlmBroker(T(), {"m1", "m2"}, max_calls_per_request=3), calls


def test_broker_enforces_model_size_shape_and_call_budget(keydir: Path) -> None:
    br, calls = _broker(keydir)
    ok = {"model": "m1", "messages": [{"role": "user", "content": "hi"}], "temperature": 0, "max_tokens": 100}
    assert br.handle(ok, 5)["ok"] is True
    for bad in (
        {**ok, "model": "gpt-evil"},
        {**ok, "url": "http://evil"},
        {**ok, "messages": [{"role": "user", "content": "x" * 70_000}]},
        {**ok, "messages": "not a list"},
        {**ok, "max_tokens": 10**9},
        "not a dict",
    ):
        r = br.handle(bad, 5)  # type: ignore[arg-type]
        assert r["ok"] is False and r["reason"] == "HTTP", bad
    assert len(calls) == 1
    br.begin_request()
    assert [br.handle(ok, 5)["ok"] for _ in range(4)] == [True, True, True, False]  # budget of 3 per worker request


def test_brokered_transport_roundtrip_and_error_mapping() -> None:
    from secure_triage.agents.thin import CallFailure
    from secure_triage.agents.worker import BrokeredTransport
    from secure_triage.models import FailureReason

    out = io.StringIO()
    t = BrokeredTransport(io.StringIO(json.dumps({"ok": True, "data": {"x": 1}}) + "\n"), out)
    assert t.post({"model": "m1"}, 5) == {"x": 1}
    assert json.loads(out.getvalue()) == {"op": "llm_http", "body": {"model": "m1"}}
    err = {"ok": False, "reason": "RATE_LIMIT", "detail": "429", "retryable": True, "retry_after": 3.0}
    with pytest.raises(CallFailure) as ei:
        BrokeredTransport(io.StringIO(json.dumps(err) + "\n"), io.StringIO()).post({}, 5)
    assert ei.value.reason is FailureReason.RATE_LIMIT and ei.value.retryable and ei.value.retry_after == 3.0
    with pytest.raises(CallFailure):  # parent closed the pipe
        BrokeredTransport(io.StringIO(""), io.StringIO()).post({}, 5)


def test_worker_imports_without_cryptography() -> None:
    """The Docker image installs with --no-deps; the thin worker must not need `cryptography`."""
    import subprocess

    code = "import sys; sys.modules['cryptography'] = None; import secure_triage.agents.worker"
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
