"""B2: anonymizer/detectors must scale roughly linearly on hostile inputs. Asserts growth, not absolute CI speed."""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from secure_triage import injection as inj
from secure_triage.anonymize import Anonymizer
from secure_triage.floor import Floor

PATHOLOGICAL: dict[str, Callable[[int], str]] = {
    "digits_dots": lambda n: "1." * (n // 2),
    "by_dotted": lambda n: "by " + "a.b" * (n // 3),
    "email_labels": lambda n: "a@" + "b." * (n // 2),
    "scheme_chain": lambda n: "a." * (n // 2),
    "host_chain": lambda n: "a-b." * (n // 4) + "corp",
    "colons": lambda n: "a:" * (n // 2),
}
ANON = Anonymizer(b"k" * 32)
FLOOR = Floor()


def _best(fn: Callable[[str], object], text: str, reps: int = 3) -> float:
    best = float("inf")
    for _ in range(reps):
        t0 = time.perf_counter()
        fn(text)
        best = min(best, time.perf_counter() - t0)
    return best


def _scales_linearly(fn: Callable[[str], object], gen: Callable[[int], str]) -> tuple[float, float]:
    t1, t2 = _best(fn, gen(4000)), _best(fn, gen(8000))
    return t1, t2


@pytest.mark.parametrize("name", sorted(PATHOLOGICAL))
def test_anonymize_growth_is_not_quadratic(name: str) -> None:
    t1, t2 = _scales_linearly(ANON.anonymize, PATHOLOGICAL[name])
    assert t2 / max(t1, 0.002) < 3.0, f"{name}: 4k={t1:.4f}s 8k={t2:.4f}s"


@pytest.mark.parametrize("name", sorted(PATHOLOGICAL))
def test_anonymize_8k_absolute_ceiling(name: str) -> None:
    assert _best(ANON.anonymize, PATHOLOGICAL[name](8000)) < 0.25


@pytest.mark.parametrize("name", sorted(PATHOLOGICAL))
def test_detectors_growth_is_not_quadratic(name: str) -> None:
    for fn in (inj.detect, FLOOR.evaluate):
        t1, t2 = _scales_linearly(fn, PATHOLOGICAL[name])
        assert t2 / max(t1, 0.002) < 3.0, f"{name}/{getattr(fn, '__qualname__', fn)}: 4k={t1:.4f}s 8k={t2:.4f}s"
