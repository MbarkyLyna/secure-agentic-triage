"""T1.8: interpreter selection never returns a path that cannot run on this OS."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from secure_triage.sandbox.process import interpreter_for, venv_python


def test_default_interpreter_is_current_and_executable(settings) -> None:  # type: ignore[no-untyped-def]
    for role in ("triage", "verify"):
        p = interpreter_for(role, settings)
        assert p == sys.executable and os.access(p, os.X_OK)


def test_config_driven_verifier_interpreter(settings) -> None:  # type: ignore[no-untyped-def]
    settings.verifier_python = "/custom/python"
    assert interpreter_for("verify", settings) == "/custom/python"
    assert interpreter_for("triage", settings) == sys.executable


def test_venv_python_chosen_by_os_not_by_existence(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    (tmp_path / "Scripts").mkdir()
    (tmp_path / "Scripts" / "python.exe").write_text("")  # a Windows venv copied onto this machine (legacy F12)
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "python").write_text("")
    expected = tmp_path / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    assert venv_python(tmp_path) == expected
    if os.name != "nt":
        assert venv_python(tmp_path).name == "python"  # never the .exe on Linux/macOS
