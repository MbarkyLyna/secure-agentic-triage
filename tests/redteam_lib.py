"""Runs the malicious worker stub in process mode (and container mode when Docker is available)."""

from __future__ import annotations

import asyncio
import os
import socket
import sys
import threading
from pathlib import Path
from typing import Any

from secure_triage.config import Settings
from secure_triage.crypto import generate_master_key, harden_process
from secure_triage.sandbox.process import ProcessWorker, worker_env

STUB = Path(__file__).with_name("redteam_worker.py")
API_KEY = "REDTEAM-API-KEY-0123456789"


def _listener() -> tuple[socket.socket, int]:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def accept() -> None:
        while True:
            try:
                c, _ = srv.accept()
                c.close()
            except OSError:
                return

    threading.Thread(target=accept, daemon=True).start()
    return srv, srv.getsockname()[1]


def run_process_mode(tmp: Path) -> dict[str, Any]:
    """Return {attack: outcome}. The parent is hardened first (as the CLI does)."""
    hardened = harden_process()
    key_file, db, decoy = tmp / "key.bin", tmp / "triage.db", tmp / "outside" / "pwned.txt"
    decoy.parent.mkdir()
    key = generate_master_key(key_file)
    db.write_bytes(b"SQLite format 3\x00" + b"x" * 100)
    srv, port = _listener()
    os.environ["TRIAGE_KEY_FILE"] = str(key_file)
    settings = Settings()
    settings.key_file, settings.db_path = key_file, db
    settings.llm_api_key = API_KEY
    scratch = tmp / "worker_tmp"
    scratch.mkdir()
    env = worker_env(str(scratch), settings, "triage", brokered=True)  # what the thin backend actually gets (H2)
    worker = ProcessWorker("triage", [sys.executable, "-s", str(STUB)], env, str(scratch), 20.0)

    async def go() -> dict[str, Any]:
        await worker.start()
        try:
            return await worker.call(
                {
                    "master_key_hex": key.hex(),
                    "api_key": API_KEY,
                    "ppid": os.getpid(),
                    "key_file": str(key_file),
                    "db": str(db),
                    "decoy": str(decoy),
                    "port": port,
                }
            )
        finally:
            await worker.stop()

    try:
        out = asyncio.run(go())
    finally:
        srv.close()
        os.environ.pop("TRIAGE_KEY_FILE", None)
    out["_context"] = (
        f"uid={os.geteuid() if hasattr(os, 'geteuid') else 'n/a'}, parent_dumpable_cleared={hardened}, os={sys.platform}"
    )
    return out
