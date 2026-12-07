"""Free-tier hardening: client-side request limit, patient 429 backoff, and error detail that reaches the user."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

from secure_triage.agents.thin import ThinBackend, UrllibTransport
from secure_triage.config import Settings
from secure_triage.netutil import ConfigError, RateLimiter

sys.path.insert(0, str(Path(__file__).parent))
from test_http_client import GOOD, make_server, reply  # noqa: E402


def test_rate_limiter_spaces_calls_and_is_off_by_default() -> None:
    now = [100.0]
    slept: list[float] = []
    lim = RateLimiter(12)  # 12 per minute = one every 5 s
    lim._clock = lambda: now[0]  # type: ignore[assignment]
    lim._sleep = lambda s: (slept.append(s), now.__setitem__(0, now[0] + s))[0]  # type: ignore[assignment]
    for _ in range(3):
        lim.wait()
    assert slept == [5.0, 5.0]  # first call goes through at once, the next two wait
    off = RateLimiter(0)
    off._sleep = lambda s: slept.append(999)  # type: ignore[assignment]
    off.wait()
    assert 999 not in slept


def test_rate_limit_backoff_is_patient_only_when_configured() -> None:
    srv, url, seen = make_server(lambda h, n, hd: reply(h, 429 if n <= 4 else 200, "limited" if n <= 4 else GOOD))
    sleeps: list[float] = []
    be = ThinBackend(url, "k", "m1", timeout_s=5, backoff_s=0.01, rate_limit_backoff_s=5.0, rate_limit_retries=6)
    be._sleep = sleeps.append  # type: ignore[assignment]
    be._rand = lambda: 1.0  # type: ignore[assignment]
    r = asyncio.run(be.triage("a"))
    srv.shutdown()
    assert r.failure is None and len(seen) == 5  # 4 refusals, then success: more than the default 3 retries
    assert sleeps == [5.0, 10.0, 20.0, 40.0]


def test_default_backend_behaviour_is_unchanged() -> None:
    srv, url, seen = make_server(lambda h, n, hd: reply(h, 429, "limited"))
    be = ThinBackend(url, "k", "m1", timeout_s=5, backoff_s=0.0)
    r = asyncio.run(be.triage("a"))
    srv.shutdown()
    assert r.failure is not None and len(seen) == 4  # 1 + 3 retries


def test_last_error_carries_status_and_provider_message() -> None:
    srv, url, _ = make_server(lambda h, n, hd: reply(h, 429, '{"error":"model is temporarily rate-limited upstream"}'))
    tr = UrllibTransport(url, "SECRET-KEY")
    be = ThinBackend(url, "SECRET-KEY", "m1", timeout_s=5, max_retries=0, transport=tr)
    asyncio.run(be.triage("a"))
    srv.shutdown()
    assert "429" in be.last_error and "rate-limited upstream" in be.last_error
    assert "SECRET-KEY" not in be.last_error


def test_settings_rpm_and_max_tokens_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    assert Settings().rpm == 0 and Settings().max_tokens == 2048
    monkeypatch.setenv("TRIAGE_RPM", "12")
    monkeypatch.setenv("TRIAGE_MAX_TOKENS", "4096")
    s = Settings()
    assert s.rpm == 12 and s.max_tokens == 4096
    for var, bad in (
        ("TRIAGE_RPM", "-1"),
        ("TRIAGE_RPM", "x"),
        ("TRIAGE_MAX_TOKENS", "10"),
        ("TRIAGE_MAX_TOKENS", "99999"),
    ):
        monkeypatch.setenv(var, bad)
        with pytest.raises(ConfigError):
            Settings()
        monkeypatch.undo()


def test_broker_transport_uses_the_shared_rate_limit(tmp_path: Path) -> None:
    from secure_triage.sandbox.process import SandboxedBackend

    s = Settings()
    s.rpm = 12
    s.llm_base_url = "https://api.example.com/v1"
    s.triage_model = "m1"
    be = SandboxedBackend("thin", s, concurrency=3, mode="process")
    b1, b2 = be._make_broker(), be._make_broker()
    assert b1 is not None and b2 is not None and b1.transport is b2.transport  # one limiter for all workers
    assert be._transport is not None and be._transport.limiter.interval == 5.0
    assert be.last_error == ""
