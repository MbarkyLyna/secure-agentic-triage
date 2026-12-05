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


def serve(role: str, spec: str, stdin: TextIO, out: TextIO) -> None:
    """Serve requests until stdin closes."""
    backend = make_backend(spec)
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
    args = ap.parse_args()
    proto = sys.stdout
    sys.stdout = sys.stderr  # library prints must not corrupt the protocol stream
    serve(args.role, args.backend, sys.stdin, proto)


if __name__ == "__main__":
    main()
