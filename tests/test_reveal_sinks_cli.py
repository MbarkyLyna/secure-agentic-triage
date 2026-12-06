"""T4.1 reveal, T4.2 sinks, T4.3 run/CLI smoke tests via subprocess."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from conftest import clean_env, make_pipeline
from secure_triage.agents.mock import MockBackend
from secure_triage.models import Alert
from secure_triage.reveal import RevealError, reveal
from secure_triage.sinks import JsonlSink, MultiSink, StdoutSink, WebhookSink

ROOT = Path(__file__).resolve().parents[1]


def _seed(store, audit) -> None:  # type: ignore[no-untyped-def]
    pipe = make_pipeline(store, audit, MockBackend())
    asyncio.run(
        pipe.process(Alert("R1", "5 failed logins for user amine.b from 10.9.8.7 on srv-pay-01, then 1 success"))
    )


def test_reveal_returns_identities_and_audits_first(store, audit) -> None:  # type: ignore[no-untyped-def]
    _seed(store, audit)
    before = audit.verify().entries
    r = reveal(store, audit, "R1", "incident IR-7", "alice")
    assert "amine.b" in r.text and "10.9.8.7" in r.text and "srv-pay-01" in r.text
    rep = audit.verify()
    assert rep.ok and rep.entries == before + 1
    last = store.conn.execute("SELECT event, blob FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    assert last[0] == "reveal"
    payload = store.crypto.decrypt_audit(last[1])
    import getpass

    assert payload == {"id": "R1", "actor": "alice", "os_user": getpass.getuser(), "reason": "incident IR-7"}


def test_reveal_requires_reason_and_writes_nothing(store, audit) -> None:  # type: ignore[no-untyped-def]
    _seed(store, audit)
    n = audit.verify().entries
    with pytest.raises(RevealError):
        reveal(store, audit, "R1", "   ")
    assert audit.verify().entries == n


def test_reveal_unknown_and_after_purge_fail_cleanly(store, audit) -> None:  # type: ignore[no-untyped-def]
    _seed(store, audit)
    with pytest.raises(RevealError):
        reveal(store, audit, "NOPE", "why")
    store.purge(0, now=4e9)  # far future: every epoch expired
    with pytest.raises(RevealError, match="purged|never stored"):
        reveal(store, audit, "R1", "why")
    assert audit.verify().ok
    events = [r[0] for r in store.conn.execute("SELECT event FROM audit")]
    assert events.count("reveal_failed") == 2


def test_jsonl_and_stdout_sinks(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    sink = MultiSink([JsonlSink(tmp_path / "d"), StdoutSink()])
    sink.emit({"id": "A", "decision": "page_human"})
    sink.emit({"id": "B", "decision": "auto_close"})
    assert (tmp_path / "d" / "page_human.jsonl").read_text().count("\n") == 1
    assert (tmp_path / "d" / "auto_close.jsonl").exists()
    assert '"id": "A"' in capsys.readouterr().out


class _Handler(BaseHTTPRequestHandler):
    fail_first = 0
    seen: list[tuple[bytes, str]] = []
    last_ts: list[str] = []

    def do_POST(self) -> None:  # noqa: N802
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).seen.append((body, self.headers.get("X-Triage-Signature", "")))
        type(self).last_ts.append(self.headers.get("X-Triage-Timestamp", ""))
        if len(type(self).seen) <= type(self).fail_first:
            self.send_response(503)
        else:
            self.send_response(200)
        self.end_headers()

    def log_message(self, *a) -> None:  # type: ignore[no-untyped-def]
        pass


def _server(fail_first: int) -> tuple[HTTPServer, str]:
    handler = type("H", (_Handler,), {"fail_first": fail_first, "seen": [], "last_ts": []})
    srv = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}/hook"


def test_webhook_signature_and_retry(tmp_path: Path) -> None:
    srv, url = _server(fail_first=2)
    sink = WebhookSink(url, b"s3cret", tmp_path / "dl.jsonl", retries=3, backoff_s=0.01)
    sink.emit({"id": "A", "decision": "page_human"})
    seen = srv.RequestHandlerClass.seen  # type: ignore[attr-defined]
    srv.shutdown()
    assert len(seen) == 3 and not (tmp_path / "dl.jsonl").exists()
    body, sig = seen[-1]
    ts = srv.RequestHandlerClass.last_ts[-1]  # type: ignore[attr-defined]
    assert (
        sig == "sha256=" + hmac.new(b"s3cret", ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    )  # H4: timestamp is signed


def test_webhook_dead_letter_when_exhausted(tmp_path: Path) -> None:
    srv, url = _server(fail_first=99)
    sink = WebhookSink(url, b"k", tmp_path / "dl.jsonl", retries=2, backoff_s=0.01)
    sink.emit({"id": "A", "decision": "page_human"})
    srv.shutdown()
    entry = json.loads((tmp_path / "dl.jsonl").read_text())
    assert entry["record"]["id"] == "A" and entry["error"]


def test_webhook_unreachable_goes_to_dead_letter(tmp_path: Path) -> None:
    sink = WebhookSink("http://127.0.0.1:1/x", b"k", tmp_path / "dl.jsonl", retries=1, backoff_s=0.01, timeout_s=1)
    sink.emit({"id": "Z", "decision": "human_queue"})
    assert "Z" in (tmp_path / "dl.jsonl").read_text()


def test_multisink_isolates_failures(tmp_path: Path) -> None:
    class Boom:
        def emit(self, record: dict) -> None:
            raise OSError("disk full")

    ms = MultiSink([Boom(), JsonlSink(tmp_path)])
    ms.emit({"id": "A", "decision": "human_queue"})
    assert ms.errors == 1 and (tmp_path / "human_queue.jsonl").exists()


def cli(
    args: list[str], env_extra: dict[str, str], cwd: Path, stdin: str | None = None
) -> subprocess.CompletedProcess[str]:
    env = {**clean_env(), "PYTHONPATH": f"{ROOT / 'src'}{':' if sys.platform != 'win32' else ';'}{ROOT}", **env_extra}
    return subprocess.run(
        [sys.executable, "-m", "secure_triage.cli", *args],
        capture_output=True,
        text=True,
        cwd=cwd,
        env=env,
        input=stdin,
        timeout=180,
    )


def test_cli_end_to_end(tmp_path: Path) -> None:
    import getpass

    allow = tmp_path / "reveal-allow.txt"
    allow.write_text(getpass.getuser() + "\n")
    allow.chmod(0o600)
    env = {
        "TRIAGE_KEY_FILE": str(tmp_path / "key.bin"),
        "TRIAGE_DB": str(tmp_path / "triage.db"),
        "TRIAGE_OUT_DIR": str(tmp_path / "runs"),
        "TRIAGE_REVEAL_ALLOWLIST": str(allow),
        "TRIAGE_ENABLE_AUTOCLOSE": "1",  # this test exercises the sinks, which shadow mode (the default) silences
    }
    r = cli(["keygen", "--out", str(tmp_path / "key.bin")], env, tmp_path)
    assert r.returncode == 0, r.stderr
    assert cli(["keygen", "--out", str(tmp_path / "key.bin")], env, tmp_path).returncode != 0  # no silent overwrite
    alerts = "\n".join(
        json.dumps(a)
        for a in [
            {"id": "A0001", "raw": "5 failed logins for user amine.b from 10.1.2.3 on srv-pay-01, then 1 success"},
            {"id": "A0002", "raw": "EDR: ransomware on srv-hr-02 by user sara.k, C2 to 8.8.8.8"},
            {
                "id": "A0003",
                "raw": "Vulnerability scanner 10.9.9.9 scanned srv-web-01, scheduled weekly job, scanner in approved list",
            },
        ]
    )
    (tmp_path / "in.jsonl").write_text(alerts)
    r = cli(["run", "--input", str(tmp_path / "in.jsonl"), "--concurrency", "2", "--no-shadow"], env, tmp_path)
    assert r.returncode == 0 and "MOCK MODE" in r.stderr, r.stderr
    summary = json.loads(r.stdout.strip().splitlines()[-1])
    assert summary["processed"] == 3 and summary["decisions"]["page_human"] == 2
    again = json.loads(
        cli(["run", "--input", "-", "--no-shadow"], env, tmp_path, stdin=alerts).stdout.strip().splitlines()[-1]
    )
    assert again["skipped_idempotent"] == 3
    q = cli(["queue", "--decision", "page_human", "--limit", "5"], env, tmp_path)
    assert q.returncode == 0 and q.stdout.count('"decision": "page_human"') == 2 and "amine.b" not in q.stdout
    assert (tmp_path / "runs" / "decisions" / "page_human.jsonl").exists()
    anchor = tmp_path / "anchors.jsonl"
    assert cli(["anchor", "--out", str(anchor)], env, tmp_path).returncode == 0
    v = cli(["verify", "--anchor", str(anchor)], env, tmp_path)
    assert v.returncode == 0 and "audit OK" in v.stdout
    assert (
        cli(
            ["verify", "--public-only", "--pubkey", str(tmp_path / "key.bin.ed25519.pub"), "--anchor", str(anchor)],
            env,
            tmp_path,
        ).returncode
        == 0
    )
    refused = cli(["reveal", "--id", "A0001"], env, tmp_path)
    assert refused.returncode == 2 and "reason" in refused.stderr
    ok = cli(["reveal", "--id", "A0001", "--reason", "demo", "--actor", "tester"], env, tmp_path)
    assert ok.returncode == 0 and "amine.b" in ok.stdout
    assert cli(["verify", "--anchor", str(anchor)], env, tmp_path).returncode == 0
    import sqlite3

    c = sqlite3.connect(str(tmp_path / "triage.db"))
    c.execute("UPDATE audit SET event='x' WHERE seq=3")
    c.commit()
    c.close()
    bad = cli(["verify", "--anchor", str(anchor)], env, tmp_path)
    assert bad.returncode == 1 and "FAILED" in bad.stdout
    p = cli(["purge", "--days", "0"], env, tmp_path)
    assert p.returncode == 0 and "epochs_destroyed" in p.stdout


def test_cli_without_key_fails_cleanly(tmp_path: Path) -> None:
    r = cli(["queue"], {"TRIAGE_DB": str(tmp_path / "x.db")}, tmp_path)
    assert r.returncode == 2 and "no key configured" in r.stderr


def test_cli_local_only_guard(tmp_path: Path) -> None:
    env = {
        "LLM_LOCAL_ONLY": "1",
        "LLM_API_KEY": "k",
        "LLM_BASE_URL": "https://example.com/v1",
        "TRIAGE_KEY_FILE": str(tmp_path / "k"),
    }
    (tmp_path / "in.jsonl").write_text('{"raw":"x"}\n')
    r = cli(["run", "--input", str(tmp_path / "in.jsonl")], env, tmp_path)
    assert r.returncode != 0 and "Refusing" in (r.stderr + r.stdout)


def test_cli_run_follow_processes_appended_lines(tmp_path: Path) -> None:
    env = {
        "TRIAGE_KEY_FILE": str(tmp_path / "key.bin"),
        "TRIAGE_DB": str(tmp_path / "triage.db"),
        "TRIAGE_OUT_DIR": str(tmp_path / "runs"),
    }
    assert cli(["keygen", "--out", str(tmp_path / "key.bin")], env, tmp_path).returncode == 0
    inp = tmp_path / "live.jsonl"
    inp.write_text(json.dumps({"id": "F1", "raw": "EDR: ransomware on srv-1"}) + "\n")

    def append_later() -> None:
        import time

        time.sleep(1.0)
        with open(inp, "a") as fh:
            fh.write(json.dumps({"id": "F2", "raw": "scanner scanned host weekly job"}) + "\n")
            fh.write('{"id": "F3", "raw": "partial line without newline')  # incomplete: must wait, not crash

    threading.Thread(target=append_later).start()
    r = cli(["run", "--input", str(inp), "--follow", "--idle-exit", "2.5"], env, tmp_path)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1])["processed"] == 2
