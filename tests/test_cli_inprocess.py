"""T0.4: in-process CLI tests (every subcommand) and worker protocol tests, so coverage is measured, not subprocess-blind."""

from __future__ import annotations

import io
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from secure_triage import cli
from secure_triage.agents import worker
from secure_triage.agents.mock import MockBackend

ALERT = "5 failed logins for user amine.b from 10.9.8.7 on srv-pay-01, then 1 success"


@pytest.fixture
def env(keydir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    for var in ("LLM_API_KEY", "LLM_BASE_URL", "TRIAGE_MODEL", "LLM_MODEL", "LLM_LOCAL_ONLY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("TRIAGE_KEY_FILE", str(keydir / "key.bin"))
    monkeypatch.setenv("TRIAGE_DB", str(keydir / "t.db"))
    monkeypatch.setenv("TRIAGE_OUT_DIR", str(tmp_path / "runs"))
    inp = tmp_path / "in.jsonl"
    inp.write_text(
        json.dumps({"id": "A1", "raw": ALERT}) + "\n" + json.dumps({"id": "A2", "raw": "nothing here"}) + "\n"
    )
    import getpass

    allow = tmp_path / "reveal-allow.txt"
    allow.write_text(getpass.getuser() + "\n")
    allow.chmod(0o600)
    monkeypatch.setenv("TRIAGE_REVEAL_ALLOWLIST", str(allow))
    return {"key": keydir / "key.bin", "db": keydir / "t.db", "inp": inp, "out": tmp_path / "runs"}


def _run(env: dict[str, Path], *extra: str) -> int:
    return cli.main(["run", "--input", str(env["inp"]), "--sandbox", "none", *extra])


def test_keygen_and_refuse_overwrite(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "k.bin"
    assert cli.main(["keygen", "--out", str(out)]) == 0
    assert out.exists() and Path(str(out) + ".ed25519.pub").exists()
    assert "master key" in capsys.readouterr().out
    assert cli.main(["keygen", "--out", str(out)]) == 2  # KeyError_ branch in main()
    assert cli.main(["keygen", "--out", str(out), "--force"]) == 0


def test_run_mock_process_and_none_sandbox(env: dict[str, Path], capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(env) == 0
    first = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert first["processed"] == 2
    assert (env["out"] / "decisions").exists()
    # second run is idempotent
    assert _run(env) == 0
    again = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert again["skipped_idempotent"] == 2
    # process sandbox with mock backend
    inp2 = env["inp"].with_name("in2.jsonl")
    inp2.write_text(json.dumps({"id": "P1", "raw": ALERT}) + "\n")
    assert cli.main(["run", "--input", str(inp2), "--sandbox", "process"]) == 0


def test_run_refuses_local_only_violation(env: dict[str, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_LOCAL_ONLY", "1")
    monkeypatch.setenv("LLM_API_KEY", "k")
    monkeypatch.setenv("LLM_BASE_URL", "https://example.com/v1")
    with pytest.raises(SystemExit):
        _run(env)


def test_verify_ok_tampered_and_public_only(env: dict[str, Path], capsys: pytest.CaptureFixture[str]) -> None:
    _run(env)
    capsys.readouterr()
    assert cli.main(["verify"]) == 0
    assert "audit OK" in capsys.readouterr().out
    assert cli.main(["verify", "--public-only"]) == 0
    import sqlite3

    con = sqlite3.connect(env["db"])
    con.execute("UPDATE audit SET prev = 'x' WHERE seq = (SELECT MIN(seq) FROM audit)")
    con.commit()
    con.close()
    assert cli.main(["verify"]) == 1
    assert "FAILED" in capsys.readouterr().out


def test_anchor_queue_purge_reveal(env: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _run(env)
    capsys.readouterr()
    anchor = tmp_path / "anchors.jsonl"
    assert cli.main(["anchor", "--out", str(anchor)]) == 0
    assert anchor.exists()
    assert cli.main(["anchor", "--out", "-"]) == 0
    assert cli.main(["verify", "--anchor", str(anchor)]) == 0
    capsys.readouterr()
    assert cli.main(["queue", "--limit", "5"]) == 0
    assert cli.main(["queue", "--decision", "page_human"]) == 0
    capsys.readouterr()
    assert cli.main(["reveal", "--id", "A1", "--reason", ""]) == 2  # empty reason
    assert cli.main(["reveal", "--id", "A1", "--reason", "IR-1", "--actor", "alice"]) == 0
    assert "amine.b" in capsys.readouterr().out
    assert cli.main(["purge", "--days", "0"]) == 0
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1]) is not None
    assert cli.main(["reveal", "--id", "NOPE", "--reason", "unknown id"]) == 2


def test_anchor_without_signing_key_exits(env: dict[str, Path]) -> None:
    Path(str(env["key"]) + ".ed25519").unlink()
    with pytest.raises(SystemExit):
        cli.main(["anchor", "--out", "-"])


def test_missing_key_is_exit_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TRIAGE_KEY_FILE", raising=False)
    monkeypatch.delenv("TRIAGE_KEY", raising=False)
    assert cli.main(["--db", str(tmp_path / "x.db"), "queue"]) == 2


def test_eval_small(tmp_path: Path, env: dict[str, Path]) -> None:
    rc = cli.main(
        ["eval", "--n", "30", "--injections", "10", "--sandbox", "none", "--no-write", "--out-dir", str(tmp_path / "r")]
    )
    assert rc == 0


class _Models(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = json.dumps(
            {
                "data": [
                    {"id": "free/m", "pricing": {"prompt": "0", "completion": "0"}, "context_length": 8},
                    {"id": "paid/m", "pricing": {"prompt": "1", "completion": "1"}},
                ]
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a: Any) -> None:
        pass


def test_models_lists_free_and_handles_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    srv = HTTPServer(("127.0.0.1", 0), _Models)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("LLM_BASE_URL", f"http://127.0.0.1:{srv.server_port}")
        assert cli.main(["models"]) == 0
        out = capsys.readouterr().out
        assert "free/m" in out and "paid/m" not in out
    finally:
        srv.shutdown()
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:1")
    assert cli.main(["models"]) == 1


# ---- worker protocol (in-process; the real subprocess has a scrubbed env so coverage cannot follow it) ----


def test_worker_serve_handles_ops_and_bad_lines() -> None:
    reqs = [
        {"op": "triage", "alert": ALERT, "guard": True},
        {"op": "nope"},
        "not json",
        "",
    ]
    stdin = io.StringIO("\n".join(r if isinstance(r, str) else json.dumps(r) for r in reqs) + "\n")
    out = io.StringIO()
    worker.serve("triage", "mock", stdin, out)
    lines = [json.loads(x) for x in out.getvalue().splitlines()]
    assert len(lines) == 3 and lines[0].get("severity") and lines[1].get("failure") and lines[2].get("failure")


def test_worker_verify_op_and_failure_shapes() -> None:
    import asyncio

    be = MockBackend()
    tri = asyncio.run(be.triage(ALERT))
    res = asyncio.run(worker.handle(be, {"op": "verify", "alert": ALERT, "triage": tri.to_dict(), "injection": {}}))
    assert "agree" in res
    assert worker._failure("verify")["failure"] and worker._failure("triage")["failure"]


def test_worker_main_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.argv", ["worker", "--role", "triage", "--backend", "mock"])
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"op": "triage", "alert": ALERT}) + "\n"))
    buf = io.StringIO()
    monkeypatch.setattr("sys.stdout", buf)
    worker.main()
    assert json.loads(buf.getvalue().strip())["severity"]
