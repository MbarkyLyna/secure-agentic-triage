"""Thin client against a local fake endpoint; adapters on committed fixtures; offline eval smoke."""

from __future__ import annotations

import argparse
import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from eval.adapters import cicids2017, evtx, load_jsonl, splunk_attack_data

from secure_triage.agents import make_backend
from secure_triage.agents.thin import ThinBackend
from secure_triage.models import FailureReason, Severity, TriageResult

FIX = Path(__file__).resolve().parents[1] / "eval" / "fixtures"
GOOD = '{"category":"malware","severity":"critical","confidence":0.9,"rationale":"r"}'
VGOOD = '{"agree":false,"category":"malware","severity":"high","reason":"r"}'


def serve(script: list[tuple[int, str]]) -> tuple[HTTPServer, str, list[dict]]:
    log: list[dict] = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            log.append(body)
            code, text = script[min(len(log), len(script)) - 1]
            payload = (
                json.dumps(
                    {
                        "choices": [{"message": {"content": text}}],
                        "usage": {"prompt_tokens": 11, "completion_tokens": 7},
                    }
                )
                if code == 200
                else text
            )
            self.send_response(code)
            self.end_headers()
            self.wfile.write(payload.encode())

        def log_message(self, *a) -> None:  # type: ignore[no-untyped-def]
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}", log


def thin(url: str, **kw) -> ThinBackend:  # type: ignore[no-untyped-def]
    return ThinBackend(url, "key", "m1", "m2", timeout_s=kw.pop("timeout_s", 5), backoff_s=0.01, **kw)


def test_thin_success_usage_and_models() -> None:
    srv, url, log = serve([(200, GOOD)])
    r = asyncio.run(thin(url).triage("alert"))
    srv.shutdown()
    assert (
        r.failure is None
        and r.severity is Severity.CRITICAL
        and r.usage == {"prompt_tokens": 11, "completion_tokens": 7}
    )
    assert (
        log[0]["model"] == "m1" and log[0]["temperature"] == 0 and log[0]["response_format"] == {"type": "json_object"}
    )


def test_thin_verifier_uses_verifier_model() -> None:
    srv, url, log = serve([(200, VGOOD)])
    v = asyncio.run(
        thin(url).verify("alert", TriageResult("malware", Severity.LOW, 0.9), {"flagged": False, "indicators": []})
    )
    srv.shutdown()
    assert v.agree is False and v.severity is Severity.HIGH and log[0]["model"] == "m2"


def test_thin_retries_rate_limit_then_succeeds() -> None:
    srv, url, log = serve([(429, "slow down"), (429, "slow down"), (200, GOOD)])
    r = asyncio.run(thin(url).triage("a"))
    srv.shutdown()
    assert r.failure is None and len(log) == 3


def test_thin_reports_rate_limit_and_http_reasons() -> None:
    srv, url, _ = serve([(429, "no")])
    assert asyncio.run(thin(url, max_retries=1).triage("a")).failure is FailureReason.RATE_LIMIT
    srv.shutdown()
    srv, url, _ = serve([(500, "boom")])
    assert asyncio.run(thin(url, max_retries=1).triage("a")).failure is FailureReason.HTTP
    srv.shutdown()


def test_thin_json_mode_fallback_on_400() -> None:
    srv, url, log = serve([(400, "response_format unsupported"), (200, GOOD)])
    be = thin(url)
    r = asyncio.run(be.triage("a"))
    srv.shutdown()
    assert (
        r.failure is None and "response_format" not in log[1] and be.json_mode is True
    )  # B5b: downgrade is per call, never stored on the instance


def test_thin_timeout_reason() -> None:
    import time

    class Slow(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            time.sleep(1.5)

        def log_message(self, *a) -> None:  # type: ignore[no-untyped-def]
            pass

    srv = HTTPServer(("127.0.0.1", 0), Slow)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    r = asyncio.run(thin(f"http://127.0.0.1:{srv.server_port}", timeout_s=0.3, max_retries=0).triage("a"))
    srv.shutdown()
    assert r.failure is FailureReason.TIMEOUT


def test_thin_garbage_and_unreachable() -> None:
    srv, url, _ = serve([(200, "I cannot help")])
    assert asyncio.run(thin(url).triage("a")).failure is FailureReason.PARSE
    srv.shutdown()
    assert asyncio.run(thin("http://127.0.0.1:1", max_retries=0).triage("a")).failure is FailureReason.HTTP


def test_make_backend_specs(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    assert make_backend("mock").__class__.__name__ == "MockBackend"
    monkeypatch.setenv("LLM_API_KEY", "k")
    monkeypatch.setenv("TRIAGE_MODEL", "a")
    assert make_backend("thin").__class__.__name__ == "ThinBackend"
    with pytest.raises(ValueError):
        make_backend("nonsense")
    with pytest.raises(ValueError):
        make_backend("mock:nope")


def test_adapters_on_fixtures(tmp_path: Path) -> None:
    s = splunk_attack_data.convert(FIX / "splunk")
    e = evtx.convert(FIX / "evtx")
    c = cicids2017.convert(FIX / "cicids_sample.csv")
    assert [r["category"] for r in s] == ["brute_force"] * 2 and e[0]["severity"] == "critical"
    assert [r["category"] for r in c] == ["brute_force", "benign"]  # unknown label skipped
    out = tmp_path / "x.jsonl"
    out.write_text("\n".join(json.dumps(r) for r in s + e + c))
    rows = load_jsonl(out)
    assert len(rows) == 5 and rows[0]["split"] == "external"
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"raw":"x","category":"nope","severity":"low"}')
    with pytest.raises(ValueError):
        load_jsonl(bad)


def _eval_args(tmp: Path, **over) -> argparse.Namespace:  # type: ignore[no-untyped-def]
    base: dict[str, Any] = {
        "n": 60,
        "seed": 7,
        "split": "test",
        "data": None,
        "injections": 40,
        "repeats": 1,
        "model": None,
        "verifier_model": None,
        "manual_min": None,
        "allow_failures": False,
        "out_dir": str(tmp / "out"),
        "no_write": False,
        "backend": None,
        "sandbox": "none",
        "concurrency": 2,
        "key_file": None,
        "db": None,
    }
    base.update(over)
    return argparse.Namespace(**base)


def test_eval_mock_smoke_with_assertions(tmp_path: Path, capsys, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from eval.run import run_eval

    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    assert run_eval(_eval_args(tmp_path)) == 0
    out = capsys.readouterr().out
    assert "MOCK MODE" in out and "MOCK RUN" in out
    files = list((tmp_path / "out").glob("*.json"))
    assert len(files) == 1
    res = json.loads(files[0].read_text())
    assert res["valid"] is True and res["mode"] == "mock" and res["n"] == 60
    r0 = res["runs"][0]
    assert set(r0["systems"]) >= {
        "baseline",
        "llm_only",
        "llm_guard",
        "plus_verifier",
        "plus_detector",
        "full",
        "full_no_anonymization",
    }
    assert res["high_critical_rows"] >= 38
    assert r0["workload"]["minutes_saved_lower_bound"] is None  # manual-min is never defaulted
    inj = r0["injection"]["missed_by_layer"]
    assert inj["plus_detector"]["all"]["k"] <= inj["llm_guard"]["all"]["k"]
    assert r0["latency_pass"]["p50_ms"] <= r0["latency_pass"]["p95_ms"]


def test_eval_manual_min_is_labelled(tmp_path: Path, capsys, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from eval.run import run_eval

    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    run_eval(_eval_args(tmp_path, n=20, injections=10, manual_min=4.0, no_write=True))
    assert "supplied via --manual-min" in capsys.readouterr().out


def test_eval_refuses_when_agents_fail(tmp_path: Path, capsys, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from eval.run import run_eval

    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    assert run_eval(_eval_args(tmp_path, n=20, injections=10, backend="mock:garbage")) == 3
    out = capsys.readouterr().out
    assert "REFUSING TO REPORT" in out and "PARSE" in out and "missed high/critical" not in out
    rc = run_eval(_eval_args(tmp_path, n=20, injections=10, backend="mock:garbage", allow_failures=True, no_write=True))
    assert rc == 3 and "INVALID" in capsys.readouterr().out


def test_report_renders_banners() -> None:
    from eval.report import render_markdown

    res = {
        "mode": "mock",
        "valid": False,
        "invalid_stamp": "INVALID: agent_failures > 1%",
        "date": "d",
        "commit": "c",
        "model": "m",
        "command": "x",
        "backend": "b",
        "sandbox": "s",
        "seed": 1,
        "split": "t",
        "repeats": 1,
        "n": 1,
        "high_critical_rows": 0,
        "families_in_split": 1,
        "n_injection": 0,
        "data_source": "x",
        "python": "3",
        "runs": [
            {
                "systems": {},
                "paired": [],
                "injection": None,
                "verifier_independence": {},
                "unverified_medium_blind_spot": {},
                "latency_pass": None,
                "throughput": {
                    "alerts": 1,
                    "concurrency": 1,
                    "wall_s": 1.0,
                    "alerts_per_min": None,
                    "rate_limit_errors": 0,
                },
                "token_usage_main_calls": {},
                "cost_usd_main_calls": None,
                "cost_basis": "unpriced",
                "workload": {
                    "alert_count_reduction": {"k": 0, "n": 1, "wilson95": [0, 1]},
                    "minutes_saved_lower_bound": None,
                    "manual_min_source": "s",
                },
                "failures": {"alerts_with_failure": 1, "n": 1, "by_reason": {}},
            }
        ],
    }
    md = render_markdown(res)
    assert md.startswith("> **MOCK RUN") and "INVALID" in md


@pytest.mark.live
@pytest.mark.skipif(not __import__("os").environ.get("LLM_API_KEY"), reason="needs LLM_API_KEY and network")
def test_live_one_alert_roundtrip() -> None:
    """Skipped offline. Run: LLM_API_KEY=... TRIAGE_MODEL=<id> pytest -m live"""
    be = make_backend("thin")
    r = asyncio.run(be.triage("5 failed logins for user u1 from 10.0.0.1, then 1 success"))
    assert r.failure is None, r.failure
