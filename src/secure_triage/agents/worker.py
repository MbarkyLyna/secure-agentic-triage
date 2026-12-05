"""Worker entry point: reads JSON-line requests on stdin, writes JSON-line results on stdout.

Run as `python -m secure_triage.agents.worker --role triage|verify --backend SPEC`.
It never receives the master key or the database path (see sandbox/process.py).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import traceback
from typing import Any, TextIO

from ..models import FailureReason, TriageResult, VerifyResult
from . import make_backend
from .base import AgentBackend
from .thin import CallFailure, _JsonModeRejected


class BrokeredTransport:
    """Transport for the broker mode (H2): the worker has no key and no network; the parent makes the HTTP call.

    Writes `{"op":"llm_http","body":...}` to the protocol stream and blocks for `{"ok":...}` on stdin.
    """

    def __init__(self, stdin: TextIO, out: TextIO) -> None:
        self.stdin, self.out = stdin, out

    def post(self, body: dict[str, Any], timeout_s: float) -> dict[str, Any]:
        self.out.write(json.dumps({"op": "llm_http", "body": body}) + "\n")
        self.out.flush()
        line = self.stdin.readline()
        if not line:
            raise CallFailure(FailureReason.CRASH, "broker closed the pipe")
        try:
            reply = json.loads(line)
        except ValueError as exc:
            raise CallFailure(FailureReason.CRASH, "bad broker reply") from exc
        if isinstance(reply, dict) and reply.get("ok") is True and isinstance(reply.get("data"), dict):
            data: dict[str, Any] = reply["data"]
            return data
        reply = reply if isinstance(reply, dict) else {}
        if reply.get("json_mode_rejected"):
            raise _JsonModeRejected(str(reply.get("detail", "")))
        try:
            reason = FailureReason(str(reply.get("reason", "HTTP")))
        except ValueError:
            reason = FailureReason.HTTP
        ra = reply.get("retry_after")
        raise CallFailure(
            reason,
            str(reply.get("detail", "")),
            retryable=bool(reply.get("retryable")),
            retry_after=float(ra) if isinstance(ra, int | float) else None,
        )


async def handle(backend: AgentBackend, req: dict[str, Any]) -> dict[str, Any]:
    """Dispatch one request dict and return the result dict."""
    if req.get("op") == "triage":
        res = await backend.triage(str(req["alert"]), guard=bool(req.get("guard", True)))
        return res.to_dict()
    if req.get("op") == "verify":
        tri = TriageResult.from_dict(req["triage"])
        return (await backend.verify(str(req["alert"]), tri, dict(req.get("injection") or {}))).to_dict()
    raise ValueError(f"unknown op {req.get('op')!r}")


def _failure(role: str) -> dict[str, Any]:
    if role == "triage":
        return TriageResult.failed(FailureReason.CRASH).to_dict()
    return VerifyResult.failed(FailureReason.CRASH).to_dict()


def serve(role: str, spec: str, stdin: TextIO, out: TextIO, broker: bool = False) -> None:
    """Serve requests until stdin closes. With `broker`, model calls are proxied through the parent (H2)."""
    backend = make_backend(spec, transport=BrokeredTransport(stdin, out) if broker else None)
    loop = asyncio.new_event_loop()
    try:
        for line in stdin:
            if not line.strip():
                continue
            try:
                result = loop.run_until_complete(handle(backend, json.loads(line)))
            except Exception:
                traceback.print_exc()  # visible only when the parent runs with TRIAGE_DEBUG=1
                result = _failure(role)
            out.write(json.dumps(result) + "\n")
            out.flush()
    finally:
        loop.close()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", choices=["triage", "verify"], required=True)
    ap.add_argument("--backend", default="mock")
    ap.add_argument(
        "--broker",
        choices=["stdio"],
        default=None,
        help="proxy model calls through the parent (no key, no network here)",
    )
    args = ap.parse_args()
    proto = sys.stdout
    sys.stdout = sys.stderr  # library prints must not corrupt the protocol stream
    serve(args.role, args.backend, sys.stdin, proto, broker=args.broker == "stdio")


if __name__ == "__main__":
    main()
