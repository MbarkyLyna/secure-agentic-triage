"""Container mode: each worker runs in a locked-down container (Docker CLI).

What this blocks: access to host files and the master key (no mounts), writes outside tmpfs,
privilege gain, fork bombs and memory exhaustion (limits). What it does NOT do: restrict egress to
the LLM endpoint -- allowlisted egress is not implemented here (see THREAT_MODEL.md); use
`network="none"` for mock/local-socket setups or apply a network policy / proxy sidecar yourself.
"""

from __future__ import annotations

import shutil
import subprocess

IMAGE = "secure-triage-worker:latest"


def docker_available() -> bool:
    """True when the docker CLI exists and the daemon answers within a few seconds."""
    exe = shutil.which("docker")
    if exe is None:
        return False
    try:
        return subprocess.run([exe, "info"], capture_output=True, timeout=8).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def docker_command(
    role: str,
    backend_spec: str,
    env_names: list[str],
    image: str = IMAGE,
    network: str = "bridge",
    memory: str = "512m",
    pids_limit: int = 128,
    extra_args: list[str] | None = None,
) -> list[str]:
    """Build the `docker run` argv. Env VALUES are passed via the docker CLI's own environment
    (`-e NAME`), never on the command line, so they do not show up in `ps` output."""
    cmd = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "65534:65534",
        "--pids-limit",
        str(pids_limit),
        "--memory",
        memory,
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--network",
        network,
    ]
    for name in env_names:
        cmd += ["-e", name]
    cmd += [image, "python", "-m", "secure_triage.agents.worker", "--role", role, "--backend", backend_spec]
    return cmd + list(extra_args or [])
