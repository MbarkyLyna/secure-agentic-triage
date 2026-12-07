"""Command line interface: keygen, run, eval, verify, anchor, purge, reveal, queue, models."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .agents import make_backend
from .agents.base import AgentBackend
from .audit import AuditLog, read_anchors
from .config import Settings, local_only_violation
from .crypto import (
    Crypto,
    KeyError_,
    generate_master_key,
    generate_signing_key,
    harden_process,
    load_master_key,
    load_public_key,
    load_signing_key,
)
from .floor import Floor
from .models import Alert, Decision
from .netutil import ConfigError, open_url, read_capped, validate_url
from .pipeline import Pipeline
from .policy import PolicyConfig
from .reveal import RevealDenied, RevealError, check_reveal_access, current_user, reveal
from .sandbox.process import SandboxedBackend
from .shadow import compare
from .sinks import JsonlSink, MultiSink, Sink, StdoutSink, WebhookSink
from .store import Store, StoreError

EXIT_PARTIAL = 3  # `triage run` finished but some input lines were rejected or some alerts errored

MOCK_BANNER = "!! MOCK MODE: a deterministic keyword fake stands in for the LLM. Nothing below is a model result.\n"


def _settings(args: argparse.Namespace) -> Settings:
    s = Settings()
    if getattr(args, "rpm", None) is not None:
        s.rpm = args.rpm
        if s.rpm < 0:
            raise ConfigError(f"--rpm must be >= 0, got {s.rpm}")
    validate_url(s.llm_base_url, "LLM_BASE_URL")
    if getattr(args, "key_file", None):
        s.key_file = Path(args.key_file)
    if getattr(args, "db", None):
        s.db_path = Path(args.db)
    return s


def open_store(s: Settings) -> tuple[Store, AuditLog]:
    """Open DB + audit log. The master key never touches the environment."""
    crypto = Crypto(load_master_key(s.key_file, os.environ.get("TRIAGE_KEYRING")))
    store = Store(s.db_path, crypto)
    signer = None
    sp = s.signing_key_path()
    if sp is not None and sp.exists():
        signer = load_signing_key(sp)
    return store, AuditLog(store, signer, s.checkpoint_every)


def _build_sink(args: argparse.Namespace, s: Settings) -> Sink:
    sinks: list[Sink] = [JsonlSink(s.out_dir / "decisions")]
    if getattr(args, "stdout_sink", False):
        sinks.append(StdoutSink())
    url = getattr(args, "webhook", None)
    if url:
        secret = os.environ.get("TRIAGE_WEBHOOK_SECRET", "")
        if not secret:
            raise SystemExit("--webhook needs TRIAGE_WEBHOOK_SECRET in the environment")
        sinks.append(WebhookSink(url, secret.encode(), s.out_dir / "dead_letter.jsonl"))
    return MultiSink(sinks)


def make_agents(args: argparse.Namespace, s: Settings) -> AgentBackend:
    """In-process for `--sandbox none`, else workers in processes/containers."""
    spec = args.backend or ("mock" if s.llm_mode() == "mock" else "thin")
    if args.sandbox == "none":
        return make_backend(spec, rpm=s.rpm)
    return SandboxedBackend(spec, s, concurrency=args.concurrency, mode=args.sandbox)


def parse_alert_line(line: str, index: int) -> Alert | None:
    """One JSONL line -> Alert ({"id"?: str, "raw": str}); blank lines give None."""
    if not line.strip():
        return None
    d = json.loads(line)
    return Alert(str(d.get("id", f"L{index:06d}")), str(d["raw"]), d.get("truth"))


@dataclass(frozen=True)
class Reject:
    """A rejected input line. Never carries the raw content (it may be sensitive): only a hash and an error class."""

    line_no: int
    sha256_of_line: str
    error: str


def _reject_error(exc: Exception) -> str:
    if isinstance(exc, json.JSONDecodeError):
        return f"JSONDecodeError: {exc.msg} at char {exc.pos}"  # msg/pos only, never the document
    return type(exc).__name__


def iter_alert_stream(lines: Iterable[str], start_index: int = 0) -> Iterator[Alert | Reject]:
    """Parse JSONL line by line; a bad line becomes a `Reject`, it never aborts the stream."""
    for i, line in enumerate(lines, start=start_index):
        try:
            alert = parse_alert_line(line, i)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            digest = hashlib.sha256(line.rstrip("\r\n").encode("utf-8", "replace")).hexdigest()
            yield Reject(i + 1, digest, _reject_error(exc))
            continue
        if alert is not None:
            yield alert


def read_alerts(path: str) -> tuple[list[Alert], list[Reject]]:
    """Read all JSONL alerts from a file or stdin (`-`); malformed lines are returned as rejects."""
    with contextlib.nullcontext(sys.stdin) if path == "-" else open(path, encoding="utf-8", errors="replace") as stream:
        alerts: list[Alert] = []
        rejects: list[Reject] = []
        for item in iter_alert_stream(stream):
            if isinstance(item, Reject):
                rejects.append(item)
            else:
                alerts.append(item)
        return alerts, rejects


class RejectLog:
    """Writes `<out_dir>/rejects.jsonl` (0600) and an `input_rejected` audit event per rejected line."""

    def __init__(self, out_dir: Path, audit: AuditLog) -> None:
        self.path = out_dir / "rejects.jsonl"
        self.audit = audit
        self.count = 0
        out_dir.mkdir(parents=True, exist_ok=True)

    def record(self, rej: Reject) -> None:
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({"line_no": rej.line_no, "sha256_of_line": rej.sha256_of_line, "error": rej.error}) + "\n"
            )
        self.audit.append("input_rejected", {"line_no": rej.line_no, "sha256_of_line": rej.sha256_of_line})
        self.count += 1


async def follow_alerts(
    path: str, pipe: Pipeline, concurrency: int, idle_exit: float | None, rejects: RejectLog | None = None
) -> list[dict[str, Any]]:
    """Tail a JSONL file, processing complete new lines until interrupted (or idle for `idle_exit` s)."""
    results: list[dict[str, Any]] = []
    pos, index, idle = 0, 0, 0.0
    try:
        while True:
            with open(path, "rb") as fh:
                fh.seek(pos)
                chunk = fh.read()
            cut = chunk.rfind(b"\n") + 1  # only complete lines
            batch: list[Alert] = []
            lines = chunk[:cut].decode("utf-8", errors="replace").splitlines()
            for item in iter_alert_stream(lines, start_index=index):
                if isinstance(item, Reject):
                    if rejects is not None:
                        rejects.record(item)
                else:
                    batch.append(item)
            index += len(lines)
            pos += cut
            if batch:
                idle = 0.0
                results += await pipe.run(batch, concurrency)
            else:
                await asyncio.sleep(0.2)
                idle += 0.2
                if idle_exit is not None and idle >= idle_exit:
                    return results
    except (KeyboardInterrupt, asyncio.CancelledError):
        return results  # graceful shutdown: in-flight work was awaited above, backends close in the caller


# ---------------- commands ----------------


def cmd_keygen(args: argparse.Namespace) -> int:
    out = Path(args.out)
    generate_master_key(out, force=args.force)
    generate_signing_key(Path(str(out) + ".ed25519"), force=args.force)
    print(f"wrote {out} (master key, mode 0600), {out}.ed25519 (signing key), {out}.ed25519.pub (public key)")
    print("Store the key files OFF the analysts' reach; keep the public key wherever verification runs.")
    return 0


async def _run_alerts(args: argparse.Namespace, s: Settings) -> int:
    shadow = bool(args.shadow)
    if not shadow and os.environ.get("TRIAGE_ENABLE_AUTOCLOSE") != "1":
        raise ConfigError("--no-shadow turns auto-close on; it also needs TRIAGE_ENABLE_AUTOCLOSE=1")
    store, audit = open_store(s)
    backend = make_agents(args, s)
    if isinstance(backend, SandboxedBackend):
        await backend.start()
    cfg = PolicyConfig(
        s.confidence_threshold,
        s.audit_sample_rate,
        s.sample_seed,
        autoclose_categories=s.autoclose_categories,
        autoclose_disabled=s.disable_autoclose,
    )
    pipe = Pipeline(
        backend,
        store,
        audit,
        Floor(s.floor_config),
        cfg,
        s.max_alert_chars,
        _build_sink(args, s),
        max_raw_chars=s.max_raw_chars,
        shadow=shadow,
    )
    rejects = RejectLog(s.out_dir, audit)
    try:
        if args.follow:
            if args.input == "-":
                raise SystemExit("--follow needs a file path, not stdin")
            results = await follow_alerts(args.input, pipe, args.concurrency, args.idle_exit, rejects)
        else:
            alerts, bad_lines = read_alerts(args.input)
            for rej in bad_lines:
                rejects.record(rej)
            results = await pipe.run(alerts, args.concurrency)
    finally:
        await backend.close()
    counts: dict[str, int] = {}
    for r in results:
        counts[r["decision"]] = counts.get(r["decision"], 0) + 1
    errors = sum(1 for r in results if r.get("error"))
    print(
        json.dumps(
            {
                "processed": len(results),
                "decisions": counts,
                "skipped_idempotent": sum(1 for r in results if r.get("skipped")),
                "rejected": rejects.count,
                "errors": errors,
                "shadow": shadow,
            }
        )
    )
    return EXIT_PARTIAL if (rejects.count or errors) else 0  # 0 clean, 3 if any reject or per-alert error


def cmd_run(args: argparse.Namespace) -> int:
    s = _settings(args)
    if local_only_violation(s):
        sys.exit("LLM_LOCAL_ONLY=1 but LLM_BASE_URL is not localhost. Refusing to send data off-machine.")
    if s.llm_mode() == "mock" and (args.backend in (None, "mock") or str(args.backend).startswith("mock")):
        print(MOCK_BANNER, file=sys.stderr)
    return asyncio.run(_run_alerts(args, s))


def cmd_verify(args: argparse.Namespace) -> int:
    s = _settings(args)
    store, audit = open_store_for_verify(s, args)
    pub = None
    pub_path = Path(args.pubkey) if args.pubkey else (Path(str(s.key_file) + ".ed25519.pub") if s.key_file else None)
    if pub_path is not None and pub_path.exists():
        pub = load_public_key(pub_path)
    if args.anchor and not Path(args.anchor).is_file():
        raise ConfigError(f"anchor file not found: {args.anchor} (create one with `triage anchor --out FILE`)")
    anchors = read_anchors(Path(args.anchor)) if args.anchor else []
    rep = audit.verify(pub, anchors, check_hmac=not args.public_only)
    print(f"entries={rep.entries} head={rep.head} checks={','.join(rep.checks)}")
    for p in rep.problems:
        print("PROBLEM:", p)
    print("audit OK" if rep.ok else "AUDIT VERIFICATION FAILED")
    if not rep.checks or ("external-anchor" not in rep.checks and "db-checkpoints" not in rep.checks):
        print(
            "note: no signed checkpoint/anchor was checked; truncation and full rewrites are NOT detectable in this run"
        )
    return 0 if rep.ok else 1


def open_store_for_verify(s: Settings, args: argparse.Namespace) -> tuple[Store, AuditLog]:
    if args.public_only:
        crypto = Crypto(b"\x00" * 32)  # unused: no HMAC/decrypt in public-only mode
        ro = Store(s.db_path, crypto, read_only=True)  # one read-only connection
        return ro, AuditLog(ro)
    return open_store(s)


def cmd_anchor(args: argparse.Namespace) -> int:
    s = _settings(args)
    store, audit = open_store(s)
    if audit.signing_key is None:
        sys.exit("no signing key found next to the key file (run `triage keygen`)")
    cp = audit.anchor(args.out)
    if args.out != "-":
        print(f"anchor seq={cp['seq']} appended to {args.out}")
    return 0


def cmd_purge(args: argparse.Namespace) -> int:
    s = _settings(args)
    store, audit = open_store(s)
    res = store.purge(args.days)
    audit.append("purge", {"days": args.days, **res})
    print(json.dumps(res))
    if not res["scrubbed"]:
        print(
            "purge: keys destroyed but the WAL could not be truncated (a reader is blocking); re-run purge",
            file=sys.stderr,
        )
        return 1
    return 0


def cmd_shadow_report(args: argparse.Namespace) -> int:
    s = _settings(args)
    store, _ = open_store(s)
    analyst: dict[str, str] = {}
    with open(args.analyst_file, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                row = json.loads(line)
                analyst[str(row["id"])] = str(row["decision"])
    rep = compare(store, analyst)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in rep.items() if k != "matrix_model_by_analyst"}))
    return 0


def cmd_reveal(args: argparse.Namespace) -> int:
    s = _settings(args)
    store, audit = open_store(s)
    try:
        os_user = check_reveal_access()
    except RevealDenied as exc:
        audit.append("reveal_denied", {"id": args.id, "os_user": current_user(), "why": str(exc)[:200]})
        print(f"reveal refused: {exc}", file=sys.stderr)
        return 2
    try:
        r = reveal(store, audit, args.id, args.reason, args.actor, os_user=os_user)
    except RevealError as exc:
        print(f"reveal refused: {exc}", file=sys.stderr)
        return 2
    print(r.text)
    return 0


def cmd_queue(args: argparse.Namespace) -> int:
    s = _settings(args)
    store, _ = open_store(s)
    wanted = {Decision.HUMAN_QUEUE.value, Decision.PAGE_HUMAN.value}
    if args.decision:
        wanted = {args.decision}
    shown = 0
    for _alert_id, rec in store.iter_records():
        if rec.get("decision") in wanted:
            print(
                json.dumps(
                    {
                        k: rec.get(k)
                        for k in ("id", "decision", "severity", "category", "reasons", "verifier", "injection", "floor")
                    }
                )
            )
            shown += 1
            if shown >= args.limit:
                break
    return 0


def cmd_models(args: argparse.Namespace) -> int:
    s = _settings(args)
    base = s.llm_base_url.rstrip("/")
    req = urllib.request.Request(base + "/models")
    try:
        with open_url(req, 30) as resp:
            data: dict[str, Any] = json.loads(read_capped(resp))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"cannot list models: {exc}", file=sys.stderr)
        return 1
    for m in sorted(data.get("data", []), key=lambda m: m["id"]):
        pr = m.get("pricing", {})
        try:
            free = float(pr.get("prompt", 1)) == 0 and float(pr.get("completion", 1)) == 0
        except (TypeError, ValueError):
            free = False
        if free:
            print(f"{m['id']:60s} ctx={m.get('context_length')}")
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    from eval.run import run_eval  # imported lazily: eval/ lives beside src/ in the checkout

    return run_eval(args)


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--backend", help="thin | crewai | autogen | mock[:scenario] (default: mock without key, else thin)")
    p.add_argument("--sandbox", choices=["none", "process", "container"], default="process")
    p.add_argument("--concurrency", type=int, default=1)
    p.add_argument(
        "--rpm",
        type=float,
        default=None,
        help="max model calls per minute (free tiers: try 12); default TRIAGE_RPM or unlimited",
    )


def _add_run_commands(sub: Any) -> None:
    k = sub.add_parser("keygen", help="create master key + signing keypair")
    k.add_argument("--out", required=True)
    k.add_argument("--force", action="store_true")
    k.set_defaults(fn=cmd_keygen)

    r = sub.add_parser("run", help="triage alerts from a JSONL file")
    r.add_argument("--input", required=True, help="JSONL path or - for stdin")
    r.add_argument("--webhook")
    r.add_argument("--stdout-sink", action="store_true")
    r.add_argument("--follow", action="store_true", help="keep tailing the input file for new lines (Ctrl-C to stop)")
    r.add_argument("--idle-exit", type=float, default=None, help="with --follow: exit after N idle seconds")
    r.add_argument(
        "--shadow",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="DEFAULT ON: record decisions, never auto-close, emit nothing to sinks. --no-shadow also needs TRIAGE_ENABLE_AUTOCLOSE=1",
    )
    _common(r)
    r.set_defaults(fn=cmd_run)

    e = sub.add_parser("eval", help="evaluation harness (see EVALUATION.md)")
    e.add_argument("--n", type=int, default=600)
    e.add_argument("--seed", type=int, default=7)
    e.add_argument("--split", choices=["test", "dev", "all"], default="test")
    e.add_argument("--data", help="JSONL {raw,category,severity,hard?} instead of the synthetic generator")
    e.add_argument("--injections", type=int, default=120, help="number of injection-benchmark rows")
    e.add_argument("--repeats", type=int, default=1)
    e.add_argument("--model")
    e.add_argument("--verifier-model")
    e.add_argument(
        "--manual-min", type=float, default=None, help="YOUR measured manual minutes per alert (never defaulted)"
    )
    e.add_argument("--allow-failures", action="store_true")
    e.add_argument(
        "--price-in", type=float, default=None, help="USD per 1M prompt tokens (omit for free-tier/unpriced)"
    )
    e.add_argument("--price-out", type=float, default=None, help="USD per 1M completion tokens")
    e.add_argument("--out-dir", default="results")
    e.add_argument("--no-write", action="store_true")
    _common(e)
    e.set_defaults(fn=cmd_eval)


def _add_admin_commands(sub: Any) -> None:
    v = sub.add_parser("verify", help="verify the audit log")
    v.add_argument("--anchor", help="external anchor file (JSONL)")
    v.add_argument("--pubkey", help="Ed25519 public key file")
    v.add_argument("--public-only", action="store_true", help="skip HMAC recomputation (no master key needed)")
    v.set_defaults(fn=cmd_verify)

    a = sub.add_parser("anchor", help="emit a signed checkpoint to an external medium")
    a.add_argument("--out", required=True, help="file to append to, or - for stdout")
    a.set_defaults(fn=cmd_anchor)

    pg = sub.add_parser("purge", help="destroy expired epoch keys (crypto-shredding)")
    pg.add_argument("--days", type=float, default=30)
    pg.set_defaults(fn=cmd_purge)

    rv = sub.add_parser("reveal", help="audited de-pseudonymization of one alert")
    rv.add_argument("--id", required=True)
    rv.add_argument("--reason", default="")
    rv.add_argument("--actor")
    rv.set_defaults(fn=cmd_reveal)

    sr = sub.add_parser("shadow-report", help="compare shadow-mode decisions with analyst decisions")
    sr.add_argument(
        "--analyst-file", required=True, help='JSONL of {"id": ..., "decision": auto_close|human_queue|page_human}'
    )
    sr.add_argument("--out", default="results/shadow-report.json")
    sr.set_defaults(fn=cmd_shadow_report)

    q = sub.add_parser("queue", help="list pending human_queue/page_human items (pseudonymized)")
    q.add_argument("--decision", choices=["human_queue", "page_human"])
    q.add_argument("--limit", type=int, default=20)
    q.set_defaults(fn=cmd_queue)

    m = sub.add_parser("models", help="list currently free models on the endpoint")
    m.set_defaults(fn=cmd_models)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="triage", description="Secure agentic incident triage")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("--key-file", help="master key file (default: $TRIAGE_KEY_FILE)")
    ap.add_argument("--db", help="SQLite path (default: $TRIAGE_DB or ./triage.db)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    _add_run_commands(sub)
    _add_admin_commands(sub)
    return ap


def main(argv: list[str] | None = None) -> int:
    harden_process()
    args = build_parser().parse_args(argv)
    try:
        return int(args.fn(args))
    except (KeyError_, StoreError, FileExistsError, ConfigError) as exc:  # FileExistsError: keygen without --force
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
