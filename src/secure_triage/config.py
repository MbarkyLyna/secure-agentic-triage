"""Runtime configuration, read from environment variables (never from files holding secrets)."""

from __future__ import annotations

import math
import os
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .netutil import ConfigError
from .policy import DEFAULT_AUTOCLOSE_CATEGORIES

DEFAULT_BASE_URL = "https://openrouter.ai/api/v1"


def _float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a number, got {raw!r}") from None
    if not math.isfinite(value):
        raise ConfigError(f"{name} must be a finite number, got {raw!r}")
    return value


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from None


def _categories() -> frozenset[str]:
    raw = os.environ.get("TRIAGE_AUTOCLOSE_CATEGORIES")
    if raw is None:
        return DEFAULT_AUTOCLOSE_CATEGORIES
    return frozenset(c.strip().lower() for c in raw.split(",") if c.strip())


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
    autoclose_categories: frozenset[str] = field(default_factory=_categories)
    rpm: float = field(default_factory=lambda: _float("TRIAGE_RPM", 0.0))  # model calls per minute; 0 = unlimited
    max_tokens: int = field(default_factory=lambda: _int("TRIAGE_MAX_TOKENS", 2048))
    disable_autoclose: bool = field(default_factory=lambda: os.environ.get("TRIAGE_DISABLE_AUTOCLOSE") == "1")

    def __post_init__(self) -> None:
        """Reject nonsense values (a threshold of 0 would auto-close any low verdict without confidence)."""
        if not 0 < self.confidence_threshold <= 1:
            raise ConfigError(f"TRIAGE_CONF_THRESHOLD must be in (0,1], got {self.confidence_threshold}")
        if self.confidence_threshold < 0.5:
            warnings.warn(f"TRIAGE_CONF_THRESHOLD={self.confidence_threshold} is below 0.5", UserWarning, stacklevel=2)
        if not 0 <= self.audit_sample_rate <= 1:
            raise ConfigError(f"TRIAGE_AUDIT_SAMPLE must be in [0,1], got {self.audit_sample_rate}")
        if self.max_alert_chars < 500:
            raise ConfigError(f"TRIAGE_MAX_ALERT_CHARS must be >= 500, got {self.max_alert_chars}")
        if self.max_raw_chars < self.max_alert_chars:
            raise ConfigError(f"TRIAGE_MAX_RAW_CHARS must be >= TRIAGE_MAX_ALERT_CHARS, got {self.max_raw_chars}")
        if self.call_timeout_s <= 0:
            raise ConfigError(f"TRIAGE_CALL_TIMEOUT must be > 0, got {self.call_timeout_s}")
        if self.rpm < 0:
            raise ConfigError(f"TRIAGE_RPM must be >= 0 (0 = unlimited), got {self.rpm}")
        if not 256 <= self.max_tokens <= 8192:
            raise ConfigError(f"TRIAGE_MAX_TOKENS must be between 256 and 8192, got {self.max_tokens}")
        if self.checkpoint_every < 1:
            raise ConfigError(f"TRIAGE_CHECKPOINT_EVERY must be >= 1, got {self.checkpoint_every}")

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
