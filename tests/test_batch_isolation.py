"""B4: one malformed line or one crashing alert must not destroy the batch."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from conftest import make_pipeline
from secure_triage import cli
from secure_triage.agents.mock import MockBackend
from secure_triage.models import Alert, TriageResult, VerifyResult
from secure_triage.store import StoreError

GOOD = "5 failed logins for user amine.b from 10.9.8.7 on srv-pay-01, then 1 success"
SECRET_BAD = "NOT JSON api_key=hunter2-should-never-be-copied"


@pytest.fixture
def env(keydir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    for var in ("LLM_API_KEY", "LLM_BASE_URL", "TRIAGE_MODEL", "LLM_MODEL", "LLM_LOCAL_ONLY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("TRIAGE_KEY_FILE", str(keydir / "key.bin"))
    monkeypatch.setenv("TRIAGE_DB", str(keydir / "t.db"))
    monkeypatch.setenv("TRIAGE_OUT_DIR", str(tmp_path / "runs"))
    return {"inp": tmp_path / "in.jsonl", "out": tmp_path / "runs", "db": keydir / "t.db"}


def _write(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _valid(i: int) -> str:
    return json.dumps({"id": f"V{i}", "raw": GOOD})


@pytest.mark.parametrize("pos", ["first", "middle", "last"])
def test_poison_line_does_not_lose_the_batch(
    env: dict[str, Path], pos: str, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = [_valid(1), _valid(2)]
    lines.insert({"first": 0, "middle": 1, "last": 2}[pos], SECRET_BAD)
    _write(env["inp"], lines)
    rc = cli.main(["run", "--input", str(env["inp"]), "--sandbox", "none"])
    assert rc == 3
    summary = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert summary["processed"] == 2 and summary["rejected"] == 1 and summary["errors"] == 0
    rejects = [json.loads(x) for x in (env["out"] / "rejects.jsonl").read_text().splitlines()]
    assert len(rejects) == 1
    rej = rejects[0]
    assert set(rej) == {"line_no", "sha256_of_line", "error"}
    assert rej["line_no"] == {"first": 1, "middle": 2, "last": 3}[pos]
    assert rej["sha256_of_line"] == hashlib.sha256(SECRET_BAD.encode()).hexdigest()
    assert "hunter2" not in (env["out"] / "rejects.jsonl").read_text()


def test_rejected_line_is_audited_without_content(env: dict[str, Path]) -> None:
    _write(env["inp"], [SECRET_BAD, _valid(1)])
    cli.main(["run", "--input", str(env["inp"]), "--sandbox", "none"])
    store, audit = cli.open_store(cli._settings(_Args()))
    rows = store.conn.execute("SELECT event, blob FROM audit WHERE event = 'input_rejected'").fetchall()
    assert len(rows) == 1
    payload = store.crypto.decrypt_audit(rows[0][1])
    assert payload["line_no"] == 1 and "hunter2" not in json.dumps(payload)
    assert audit.verify().ok


class _Args:
    key_file = None
    db = None


@pytest.mark.parametrize("bad", ['{"id": "X"}', "[1, 2, 3]", '"just a string"', '{"raw": 5, "id": null}x'])
def test_valid_json_with_wrong_shape_is_rejected_not_crashed(
    env: dict[str, Path], bad: str, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(env["inp"], [bad, _valid(1)])
    assert cli.main(["run", "--input", str(env["inp"]), "--sandbox", "none"]) == 3
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1])["processed"] == 1


def test_clean_batch_exits_zero(env: dict[str, Path], capsys: pytest.CaptureFixture[str]) -> None:
    _write(env["inp"], [_valid(1), "", _valid(2)])
    assert cli.main(["run", "--input", str(env["inp"]), "--sandbox", "none"]) == 0
    summary = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert summary["rejected"] == 0 and summary["errors"] == 0 and not (env["out"] / "rejects.jsonl").exists()


class _Boom(MockBackend):
    async def triage(self, alert: str, *, guard: bool = True) -> TriageResult:
        if "EXPLODE" in alert:
            raise RuntimeError("backend bug with secret detail")
        return await super().triage(alert, guard=guard)


def test_unexpected_exception_is_isolated_per_alert(store, audit) -> None:  # type: ignore[no-untyped-def]
    emitted: list[dict[str, Any]] = []

    class Sink:
        def emit(self, record: dict[str, Any]) -> None:
            emitted.append(record)

    pipe = make_pipeline(store, audit, _Boom(), sink=Sink())
    alerts = [Alert("OK1", GOOD), Alert("BAD", "EXPLODE " + GOOD), Alert("OK2", GOOD)]
    results = asyncio.run(pipe.run(alerts, concurrency=2))
    assert [r["id"] for r in results] == ["OK1", "BAD", "OK2"]
    bad = results[1]
    assert bad["decision"] == "human_queue" and bad["reasons"] == ["pipeline_error:RuntimeError"]
    assert store.has_record("OK1") and store.has_record("OK2")
    assert not store.has_record("BAD")  # not persisted: a re-run must retry it
    assert any(e["id"] == "BAD" and e["decision"] == "human_queue" for e in emitted)
    assert all("secret detail" not in json.dumps(e) for e in emitted)
    ev = store.conn.execute("SELECT blob FROM audit WHERE event = 'process_error'").fetchall()
    assert len(ev) == 1 and store.crypto.decrypt_audit(ev[0][0]) == {"id": "BAD", "exc_class": "RuntimeError"}


def test_store_error_stays_fatal(store, audit, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    pipe = make_pipeline(store, audit, MockBackend())

    def broken(*a: Any, **k: Any) -> None:
        raise StoreError("disk full")

    monkeypatch.setattr(store, "save_decision", broken)
    with pytest.raises(StoreError):
        asyncio.run(pipe.run([Alert("A", GOOD)], concurrency=1))


def test_cli_error_summary_and_exit_code(
    env: dict[str, Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "make_agents", lambda args, s: _Boom())
    _write(env["inp"], [_valid(1), json.dumps({"id": "BAD", "raw": "EXPLODE"})])
    assert cli.main(["run", "--input", str(env["inp"]), "--sandbox", "none"]) == 3
    summary = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert summary["errors"] == 1 and summary["processed"] == 2


def test_verify_result_type_import() -> None:
    assert VerifyResult is not None  # keeps the import used for fakes that extend verify
