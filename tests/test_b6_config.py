"""B6: config must fail loudly and closed, never open or with an opaque traceback."""

from __future__ import annotations

import warnings
from pathlib import Path

import pytest

from secure_triage import cli
from secure_triage.config import Settings
from secure_triage.netutil import ConfigError
from secure_triage.policy import PolicyConfig

BAD = [
    ("TRIAGE_CONF_THRESHOLD", ["0", "1.5", "-1", "abc", "nan"]),
    ("TRIAGE_AUDIT_SAMPLE", ["7", "-0.1", "x"]),
    ("TRIAGE_MAX_ALERT_CHARS", ["0", "499", "x", "1.5"]),
    ("TRIAGE_MAX_RAW_CHARS", ["10", "x"]),
    ("TRIAGE_CALL_TIMEOUT", ["0", "-5", "x"]),
    ("TRIAGE_CHECKPOINT_EVERY", ["0", "-1", "x"]),
    ("TRIAGE_SAMPLE_SEED", ["x"]),
]


@pytest.mark.parametrize(("var", "value"), [(v, x) for v, xs in BAD for x in xs])
def test_bad_env_value_raises_clear_error(var: str, value: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(var, value)
    with pytest.raises(ConfigError) as ei:
        Settings()
    assert var in str(ei.value) and value in str(ei.value)


def test_defaults_are_valid_and_boundaries_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    Settings()
    monkeypatch.setenv("TRIAGE_CONF_THRESHOLD", "1")
    monkeypatch.setenv("TRIAGE_AUDIT_SAMPLE", "0")
    monkeypatch.setenv("TRIAGE_MAX_ALERT_CHARS", "500")
    assert Settings().confidence_threshold == 1.0


def test_low_threshold_warns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRIAGE_CONF_THRESHOLD", "0.3")
    with pytest.warns(UserWarning, match="below 0.5"):
        Settings()
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        PolicyConfig(confidence_threshold=0.7)


@pytest.mark.parametrize(
    "kw",
    [{"confidence_threshold": 0.0}, {"confidence_threshold": 2}, {"audit_sample_rate": 7}, {"audit_sample_rate": -1}],
)
def test_policy_config_validates(kw: dict[str, float]) -> None:
    with pytest.raises(ConfigError):
        PolicyConfig(**kw)  # type: ignore[arg-type]


def test_cli_turns_config_errors_into_exit_2(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TRIAGE_CONF_THRESHOLD", "0")
    assert cli.main(["queue"]) == 2
    assert "TRIAGE_CONF_THRESHOLD" in capsys.readouterr().err
