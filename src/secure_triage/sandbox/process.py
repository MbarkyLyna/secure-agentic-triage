"""Process-mode workers: separate OS processes with a scrubbed environment.

THIS IS NOT A SECURITY BOUNDARY. It is defense in depth against accidents and library bugs:
same uid, same kernel, same filesystem. A compromised worker can still read any file the user can
read (including a 0600 key file), write anywhere the user can write, and open network connections.
For the `thin` backend the API key and the network are NOT in the worker any more (broker); framework backends
still carry the key. See THREAT_MODEL.md for the red-team results.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..agents.thin import UrllibTransport
from ..config import Settings
from ..models import FailureReason, TriageResult, VerifyResult
from .broker import LlmBroker
from .container import docker_command

FORBIDDEN_ENV = ("TRIAGE_KEY", "TRIAGE_KEY_FILE", "TRIAGE_DB", "TRIAGE_KEYRING")


def venv_python(venv_dir: Path) -> Path:
    """Interpreter inside a venv, chosen by OS (not by file existence)."""
    return venv_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def interpreter_for(role: str, settings: Settings) -> str:
    """Interpreter for a worker role. The verifier may use TRIAGE_VERIFIER_PYTHON (e.g. a split venv)."""
    if role == "verify" and settings.verifier_python:
        return settings.verifier_python
    return sys.executable


def worker_env(tmp: str, settings: Settings, role: str, brokered: bool = False) -> dict[str, str]:
    """Scrubbed environment: only what the model call needs. No master key, no DB path."""
    for sub in ("AppData/Local", "AppData/Roaming"):
        Path(tmp, sub).mkdir(parents=True, exist_ok=True)
    keep = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "LD_LIBRARY_PATH") if k in os.environ}
    pkg_root = str(Path(__file__).resolve().parents[2])
    model = settings.verifier_model if role == "verify" else settings.triage_model
    env = {
        **keep,
        "HOME": tmp,
        "USERPROFILE": tmp,
        "TMPDIR": tmp,
        "TEMP": tmp,
        "TMP": tmp,
        "LOCALAPPDATA": str(Path(tmp, "AppData/Local")),
        "APPDATA": str(Path(tmp, "AppData/Roaming")),
        "PYTHONPATH": pkg_root,
        "PYTHONDONTWRITEBYTECODE": "1",
        "CREWAI_STORAGE_DIR": tmp,
        "CREWAI_DISABLE_TELEMETRY": "true",
        "OTEL_SDK_DISABLED": "true",
        "TRIAGE_MODEL": model,
        "VERIFIER_MODEL": model,
        "TRIAGE_MAX_TOKENS": str(settings.max_tokens),
    }
    if not brokered:  # with the broker the worker gets neither the key nor the endpoint
        env["LLM_BASE_URL"] = settings.llm_base_url
        if settings.llm_api_key:
            env["LLM_API_KEY"] = settings.llm_api_key
    assert not any(k in env for k in FORBIDDEN_ENV)
    assert not (brokered and ("LLM_API_KEY" in env or "LLM_BASE_URL" in env))
    return env


class ProcessWorker:
    """One long-lived worker subprocess speaking JSON lines; killed and respawned on any fault."""

    def __init__(
        self,
        role: str,
        argv: list[str],
        env: dict[str, str],
        cwd: str,
        timeout_s: float,
        broker: LlmBroker | None = None,
    ) -> None:
        self.role, self.argv, self.env, self.cwd, self.timeout_s = role, argv, env, cwd, timeout_s
        self.broker = broker
        self.proc: asyncio.subprocess.Process | None = None
        self.respawns = 0

    async def start(self) -> None:
        stderr = None if os.environ.get("TRIAGE_DEBUG") else asyncio.subprocess.DEVNULL
        self.proc = await asyncio.create_subprocess_exec(
            *self.argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=stderr,
            env=self.env,
            cwd=self.cwd,
            limit=2**22,
        )

    async def call(self, req: dict[str, Any]) -> dict[str, Any]:
        """Send one request; on timeout/crash/bad output kill, respawn and return a failure dict."""
        reason = FailureReason.CRASH
        proc = self.proc
        if proc is not None and proc.stdin is not None and proc.stdout is not None:
            loop = asyncio.get_running_loop()
            deadline = loop.time() + self.timeout_s  # one budget for the whole request, broker round trips included
            if self.broker is not None:
                self.broker.begin_request()
            try:
                proc.stdin.write((json.dumps(req) + "\n").encode())
                await proc.stdin.drain()
                while True:
                    line = await asyncio.wait_for(proc.stdout.readline(), max(0.0, deadline - loop.time()))
                    if not line:
                        break
                    out = json.loads(line)
                    if not isinstance(out, dict):
                        break
                    if (
                        out.get("op") == "llm_http" and self.broker is not None
                    ):  # worker asks the parent to call the LLM
                        left = max(0.0, deadline - loop.time())
                        reply = await asyncio.wait_for(
                            asyncio.to_thread(self.broker.handle, out.get("body"), min(left, self.timeout_s)), left
                        )
                        proc.stdin.write((json.dumps(reply) + "\n").encode())
                        await proc.stdin.drain()
                        continue
                    return out  # anything else is the final result of this request
            except TimeoutError:
                reason = FailureReason.TIMEOUT
            except (OSError, ValueError, asyncio.LimitOverrunError):
                reason = FailureReason.CRASH
        await self._respawn()
        return _failed_dict(self.role, reason)

    async def _respawn(self) -> None:
        if self.proc is not None:
            try:
                self.proc.kill()
                await asyncio.wait_for(self.proc.wait(), 5)
            except (ProcessLookupError, TimeoutError):
                pass
        self.respawns += 1
        await self.start()

    async def stop(self) -> None:
        proc = self.proc
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
            await asyncio.wait_for(proc.wait(), 5)
        except (TimeoutError, OSError):
            proc.kill()
        self.proc = None


def _failed_dict(role: str, reason: FailureReason) -> dict[str, Any]:
    if role == "triage":
        return TriageResult.failed(reason).to_dict()
    return VerifyResult.failed(reason).to_dict()


class WorkerPool:
    """N long-lived workers for one role; callers wait for a free worker."""

    def __init__(self, workers: list[ProcessWorker]) -> None:
        self.workers = workers
        self._idle: asyncio.Queue[ProcessWorker] = asyncio.Queue()

    async def start(self) -> None:
        for w in self.workers:
            await w.start()
            self._idle.put_nowait(w)

    async def call(self, req: dict[str, Any]) -> dict[str, Any]:
        worker = await self._idle.get()
        try:
            return await worker.call(req)
        finally:
            self._idle.put_nowait(worker)

    async def stop(self) -> None:
        for w in self.workers:
            await w.stop()

    @property
    def respawns(self) -> int:
        return sum(w.respawns for w in self.workers)


class SandboxedBackend:
    """AgentBackend whose model calls happen in worker processes or containers."""

    def __init__(
        self,
        backend_spec: str,
        settings: Settings,
        concurrency: int = 1,
        mode: str = "process",
        argv_factory: Callable[[str, str, str], list[str]] | None = None,
        image: str | None = None,
        network: str | None = None,
    ) -> None:
        self.spec, self.settings, self.mode = backend_spec, settings, mode
        self.tmp = tempfile.mkdtemp(prefix="triage-agent-")
        self._pools: dict[str, WorkerPool] = {}
        self._image, self._network = image, network
        self._argv_factory = argv_factory
        self._concurrency = max(1, concurrency)
        self._transport: UrllibTransport | None = None

    @property
    def brokered(self) -> bool:
        """The `thin` backend needs nothing in the worker that the parent cannot do, so it gets no key, no network."""
        return self.spec.partition(":")[0] == "thin"

    def _argv(self, role: str) -> tuple[list[str], dict[str, str]]:
        env = worker_env(self.tmp, self.settings, role, brokered=self.brokered)
        if self._argv_factory is not None:
            return self._argv_factory(role, self.spec, self.tmp), env
        if self.mode == "container":
            names: list[str] = [
                k
                for k in ("LLM_API_KEY", "LLM_BASE_URL", "TRIAGE_MODEL", "VERIFIER_MODEL", "TRIAGE_MAX_TOKENS")
                if k in env
            ]
            kwargs: dict[str, Any] = {}
            if self._image:
                kwargs["image"] = self._image
            net = self._network or ("none" if self.spec.startswith("mock") or self.brokered else "bridge")
            if self.brokered:
                kwargs["extra_args"] = ["--broker", "stdio"]
            argv = docker_command(role, self.spec, names, network=net, **kwargs)
            full_env: dict[str, str] = {**os.environ, **{k: env[k] for k in names}}
            return argv, full_env
        py = interpreter_for(role, self.settings)
        argv = [py, "-s", "-m", "secure_triage.agents.worker", "--role", role, "--backend", self.spec]
        return (argv + ["--broker", "stdio"] if self.brokered else argv), env

    @property
    def last_error(self) -> str:
        return self._transport.last_error if self._transport is not None else ""

    def _make_broker(self) -> LlmBroker | None:
        if not self.brokered:
            return None
        if self._transport is None:
            self._transport = UrllibTransport(self.settings.llm_base_url, self.settings.llm_api_key, self.settings.rpm)
        models = {self.settings.triage_model, self.settings.verifier_model or self.settings.triage_model}
        return LlmBroker(self._transport, models)

    async def start(self) -> None:
        for role in ("triage", "verify"):
            argv, env = self._argv(role)
            cwd = self.tmp
            workers = [
                ProcessWorker(role, argv, env, cwd, self.settings.call_timeout_s, self._make_broker())
                for _ in range(self._concurrency)
            ]
            pool = WorkerPool(workers)
            await pool.start()
            self._pools[role] = pool

    async def triage(self, alert: str, *, guard: bool = True) -> TriageResult:
        out = await self._pools["triage"].call({"op": "triage", "alert": alert, "guard": guard})
        return TriageResult.from_dict(out)

    async def verify(self, alert: str, triage: TriageResult, injection: dict[str, Any]) -> VerifyResult:
        out = await self._pools["verify"].call(
            {"op": "verify", "alert": alert, "triage": triage.to_dict(), "injection": injection}
        )
        return VerifyResult.from_dict(out)

    @property
    def respawns(self) -> int:
        return sum(p.respawns for p in self._pools.values())

    async def close(self) -> None:
        for pool in self._pools.values():
            await pool.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)
