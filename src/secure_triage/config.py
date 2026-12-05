"""Runtime configuration, read from environment variables (never from files holding secrets)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_BASE_URL = "https://openrouter.ai/api/v1"


def _float(name: str, default: float) -> float:
    return float(os.environ.get(name, default))


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


@dataclass
class Settings:
    """All tunables in one place. Defaults are documented in ARCHITECTURE.md."""

    db_path: Path = field(default_factory=lambda: Path(os.environ.get("TRIAGE_DB", "triage.db")))
    key_file: Path | None = field(default_factory=lambda: Path(p) if (p := os.environ.get("TRIAGE_KEY_FILE")) else None)
    llm_api_key: str = field(default_factory=lambda: os.environ.get("LLM_API_KEY", ""))
    llm_base_url: str = field(default_factory=lambda: os.environ.get("LLM_BASE_URL", DEFAULT_BASE_URL))
    triage_model: str = field(default_factory=lambda: os.environ.get("TRIAGE_MODEL") or os.environ.get("LLM_MODEL", ""))
    verifier_model: str = field(
        default_factory=lambda: (
            os.environ.get("VERIFIER_MODEL") or os.environ.get("TRIAGE_MODEL") or os.environ.get("LLM_MODEL", "")
        )
    )
    verifier_python: str | None = field(default_factory=lambda: os.environ.get("TRIAGE_VERIFIER_PYTHON"))
    confidence_threshold: float = field(default_factory=lambda: _float("TRIAGE_CONF_THRESHOLD", 0.7))
    audit_sample_rate: float = field(default_factory=lambda: _float("TRIAGE_AUDIT_SAMPLE", 0.05))
    sample_seed: int = field(default_factory=lambda: _int("TRIAGE_SAMPLE_SEED", 7))
    call_timeout_s: float = field(default_factory=lambda: _float("TRIAGE_CALL_TIMEOUT", 120.0))
    max_alert_chars: int = field(default_factory=lambda: _int("TRIAGE_MAX_ALERT_CHARS", 8000))
    max_raw_chars: int = field(default_factory=lambda: _int("TRIAGE_MAX_RAW_CHARS", 2_000_000))
    checkpoint_every: int = field(default_factory=lambda: _int("TRIAGE_CHECKPOINT_EVERY", 100))
    floor_config: Path | None = field(
        default_factory=lambda: Path(p) if (p := os.environ.get("TRIAGE_FLOOR_CONFIG")) else None
    )
    out_dir: Path = field(default_factory=lambda: Path(os.environ.get("TRIAGE_OUT_DIR", "runs")))

    def llm_mode(self) -> str:
        """`mock` without an API key, `local` for loopback endpoints, else `hosted`."""
        if not self.llm_api_key:
            return "mock"
        host = urlparse(self.llm_base_url).hostname
        return "local" if host in ("localhost", "127.0.0.1", "::1") else "hosted"

    def signing_key_path(self) -> Path | None:
        return Path(str(self.key_file) + ".ed25519") if self.key_file else None


def local_only_violation(settings: Settings) -> bool:
    """True when LLM_LOCAL_ONLY=1 but the endpoint is not loopback."""
    return os.environ.get("LLM_LOCAL_ONLY") == "1" and settings.llm_mode() == "hosted"
