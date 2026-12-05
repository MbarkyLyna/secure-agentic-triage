"""B7: reveal(anonymize(x)) == x. B3: truncation happens AFTER pseudonymization and never splits an identifier."""

from __future__ import annotations

import asyncio
import re

import pytest

from conftest import make_pipeline
from secure_triage.agents.mock import MockBackend
from secure_triage.anonymize import Anonymizer, deanonymize
from secure_triage.models import Alert
from secure_triage.reveal import reveal

TOKEN = re.compile(r"<[A-Z0-9]+_[0-9a-f]+>")


def _anon() -> Anonymizer:
    return Anonymizer(b"k" * 32)


# ---- B7 ----
def test_b7_repro_case_variants_restore_exactly() -> None:
    text = "user JDoe logged in; later user jdoe failed"
    out, vault = _anon().anonymize(text)
    assert deanonymize(out, vault) == text


def test_b7_repro_through_store_and_reveal(store, audit) -> None:  # type: ignore[no-untyped-def]
    rec = asyncio.run(
        make_pipeline(store, audit, MockBackend()).process(
            Alert("R7", "user JDoe logged in; later user jdoe failed from SRV-A1.corp then srv-a1.corp")
        )
    )
    assert rec["alert"].count("<") >= 3
    r = reveal(store, audit, "R7", "IR-7")
    assert r.text == "user JDoe logged in; later user jdoe failed from SRV-A1.corp then srv-a1.corp"


def test_b7_legacy_v1_vault_is_still_readable(store, audit) -> None:  # type: ignore[no-untyped-def]
    store.save_decision(
        "OLD", {"id": "OLD", "alert": "user <USER_ab12> and <USER_ab12>"}, {"<USER_ab12>": ["JDoe", "jdoe"]}
    )
    assert reveal(store, audit, "OLD", "legacy").text == "user JDoe and JDoe"  # v1 semantics unchanged: first form


def test_b7_roundtrip_on_generated_corpus() -> None:
    from eval.generate import generate

    rows = generate(n=300, seed=11, split="all")
    anon = _anon()
    checked = 0
    for row in rows:
        text = row["raw"] if isinstance(row, dict) else row.raw
        if len(text) > 8000:
            continue
        out, vault = anon.anonymize(text)
        assert deanonymize(out, vault) == text, text[:120]
        checked += 1
    assert checked > 200


# ---- B3 ----
IDENTS = {
    "ip": "src 10.20.30.45 dst",
    "email": "mail pat.lee@corp-example.com sent",
    "host": "host srv-zeta-77.corp rebooted",
    "user": "user zelda.qux logged",
    "ipv6": "peer 2001:db8:85a3::8a2e:370:7334 seen",
    "mac": "nic 00:1A:2B:3C:4D:5E up",
    "iban": "iban DE89370400440532013000 paid",
    "phone": "call +33 6 12 34 56 78 now",
}
RAW = {
    "ip": "10.20.30.45",
    "email": "pat.lee@corp-example.com",
    "host": "srv-zeta-77.corp",
    "user": "zelda.qux",
    "ipv6": "2001:db8:85a3::8a2e:370:7334",
    "mac": "00:1A:2B:3C:4D:5E",
    "iban": "DE89370400440532013000",
    "phone": "+33 6 12 34 56 78",
}


@pytest.mark.parametrize("kind", sorted(IDENTS))
def test_b3_no_partial_identifier_for_any_cut_near_it(kind: str, store, audit) -> None:  # type: ignore[no-untyped-def]
    ident = RAW[kind]
    pad = "x" * 480
    for delta in range(-40, 41, 4):
        text = pad[: 480 + delta] + " " + IDENTS[kind] + " tail words after the identifier"
        pipe = make_pipeline(store, audit, MockBackend(), max_chars=500)
        a = asyncio.run(pipe.assess("T", text))
        out = a.anon_text
        for k in (4, 6):
            assert ident[:k] not in out, (kind, delta, out[-80:])
        assert out.count("<") == out.count(">") == len(TOKEN.findall(out)), (kind, delta, out[-80:])
        assert set(TOKEN.findall(out)) <= set(a.vault), "vault keeps only tokens that survive in the kept text"
        assert set(a.vault) <= set(TOKEN.findall(out))
        assert len(out) <= 500


def test_b3_truncated_ip_does_not_become_a_different_valid_ip(store, audit) -> None:  # type: ignore[no-untyped-def]
    text = "y" * 488 + " src 10.20.30.45 dst"
    pipe = make_pipeline(store, audit, MockBackend(), max_chars=500)
    a = asyncio.run(pipe.assess("T", text))
    partial_tok = pipe.anonymizer()._token("IP", "10.20.30.4")
    assert partial_tok not in a.anon_text and a.truncated is True


def test_b3_cut_prefers_whitespace_and_flags_truncation(store, audit) -> None:  # type: ignore[no-untyped-def]
    text = "word " * 400
    a = asyncio.run(make_pipeline(store, audit, MockBackend(), max_chars=500).assess("T", text))
    assert a.truncated and a.anon_text.endswith("word") and len(a.anon_text) <= 500
