"""B2.4: inputs above TRIAGE_MAX_RAW_CHARS are cut, flagged oversize_input and can never auto-close."""

from __future__ import annotations

import asyncio
import threading

from conftest import make_pipeline
from secure_triage.agents.mock import MockBackend
from secure_triage.anonymize import Anonymizer
from secure_triage.models import Alert


def test_oversize_input_is_flagged_and_never_auto_closed(store, audit) -> None:  # type: ignore[no-untyped-def]
    pipe = make_pipeline(store, audit, MockBackend(), max_raw_chars=2000)
    rec = asyncio.run(pipe.process(Alert("BIG", "user logged in normally. " * 400)))
    assert rec["truncated"] is True
    assert "oversize_input" in rec["reasons"]
    assert rec["decision"] != "auto_close"


def test_anonymizer_runs_off_the_event_loop(store, audit, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    pipe = make_pipeline(store, audit, MockBackend())
    seen: list[int] = []
    real = Anonymizer.anonymize

    def spy(self, text):  # type: ignore[no-untyped-def]
        seen.append(threading.get_ident())
        return real(self, text)

    monkeypatch.setattr(Anonymizer, "anonymize", spy)
    asyncio.run(pipe.assess("X", "login by alice.b from 10.0.0.1"))
    assert seen and seen[0] != threading.get_ident()
