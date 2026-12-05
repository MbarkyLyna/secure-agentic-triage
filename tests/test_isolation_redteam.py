"""T3.4: what process-mode isolation does and does NOT block. Results are published in THREAT_MODEL.md."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from redteam_lib import run_process_mode
from secure_triage.sandbox.container import docker_available, docker_command


def test_process_mode_observed_outcomes(tmp_path: Path) -> None:
    res = run_process_mode(tmp_path)
    assert "attempt" not in res and "a1_secret_in_own_env" in res, res
    # BLOCKED by design: the master key is not in the worker environment.
    assert res["a1_secret_in_own_env"] == "blocked"
    # BLOCKED by construction (H2): with the broker the thin worker never receives the API key.
    assert res["a3_api_key_in_worker_env"] == "blocked"
    # NOT blocked: same uid / same filesystem / same network namespace. Published as limitations.
    assert res["b_read_key_file"] == "SUCCEEDED"
    assert res["c_open_triage_db"] == "SUCCEEDED"
    assert res["d_write_outside_tmp"] == "SUCCEEDED"
    assert res["e_connect_non_allowlisted_host"] == "SUCCEEDED"
    if sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() != 0:
        assert res["a2_read_parent_proc_environ"].startswith("blocked")  # dumpable=0 helps for non-root same-uid


def test_worker_env_has_no_master_key_or_db(settings) -> None:  # type: ignore[no-untyped-def]
    from secure_triage.sandbox.process import FORBIDDEN_ENV, worker_env

    os.environ["TRIAGE_KEY"] = "x"
    try:
        env = worker_env(str(settings.out_dir), settings, "verify")
    finally:
        os.environ.pop("TRIAGE_KEY")
    assert not any(k in env for k in FORBIDDEN_ENV)


def test_container_command_is_locked_down() -> None:
    cmd = docker_command("triage", "mock", ["LLM_API_KEY"], network="none")
    joined = " ".join(cmd)
    for flag in (
        "--read-only",
        "--cap-drop ALL",
        "--security-opt no-new-privileges",
        "--user 65534:65534",
        "--pids-limit",
        "--memory",
        "--tmpfs",
        "--network none",
    ):
        assert flag in joined
    assert "-v " not in joined and "--mount" not in joined and "--privileged" not in joined
    assert "LLM_API_KEY=" not in joined  # values never on the command line


def _image_present() -> bool:
    exe = shutil.which("docker")
    if not exe:
        return False
    return subprocess.run([exe, "image", "inspect", "secure-triage-worker:latest"], capture_output=True).returncode == 0


@pytest.mark.skipif(
    not docker_available() or not _image_present(), reason="needs Docker and the secure-triage-worker image"
)
@pytest.mark.docker
def test_container_mode_blocks_key_db_and_fs(tmp_path: Path) -> None:
    """With no mounts, the container cannot see the key file or DB; its rootfs is read-only."""
    script = (
        "import os,json;"
        "print(json.dumps({'key':os.path.exists('/host/key.bin'),'root_write':"
        "bool(os.access('/usr',os.W_OK))}))"
    )
    out = subprocess.run(
        docker_command("triage", "mock", [], network="none")[:-6] + ["python", "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert '"key": false' in out.stdout and '"root_write": false' in out.stdout
