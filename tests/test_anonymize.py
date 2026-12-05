"""T1.2 / T1.3: leaks, labelled PII recall, token collisions, vault integrity."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest
from eval.generate import generate

from secure_triage.anonymize import Anonymizer, deanonymize

FIX = Path(__file__).resolve().parents[1] / "eval" / "fixtures" / "pii_labelled.jsonl"
KEY = b"k" * 32


def test_f10_capitalized_user_does_not_leak() -> None:
    out, _ = Anonymizer(KEY).anonymize("User amine.b clicked link on srv-pay-01")
    assert "amine.b" not in out


@pytest.mark.parametrize("split", ["test", "dev"])
def test_leak_every_template(split: str) -> None:
    """Every identifier the generator inserted must be absent from the anonymized text."""
    anon = Anonymizer(KEY)
    rows = generate(600, seed=3, split=split)
    leaks = []
    typo_rows = typo_leaks = 0
    for r in rows:
        out, _ = anon.anonymize(r["raw"])
        low = out.casefold()
        leaked = [v for v in r["pii"] if v.casefold() in low]
        if r["typo"]:
            typo_rows += 1
            typo_leaks += bool(leaked)  # keyword typos ("uesr") are a documented limitation
        else:
            leaks += [(r["family"], v) for v in leaked]
    assert not leaks, leaks[:5]
    assert typo_leaks / max(1, typo_rows) < 0.15


def test_pii_recall_by_entity_type() -> None:
    anon = Anonymizer(KEY)
    tot: Counter[tuple[str, bool]] = Counter()
    hit: Counter[tuple[str, bool]] = Counter()
    for line in FIX.read_text(encoding="utf-8").splitlines():
        d = json.loads(line)
        out = anon.anonymize(d["text"])[0].casefold()
        for e in d["entities"]:
            key = (e["kind"], d["adversarial"])
            tot[key] += 1
            hit[key] += e["value"].casefold() not in out
    assert sum(1 for _ in FIX.read_text(encoding="utf-8").splitlines()) >= 150
    for (kind, adv), n in tot.items():
        if not adv:
            assert hit[(kind, adv)] / n >= 0.95, (kind, hit[(kind, adv)], n)
    adv_total = sum(n for (_, a), n in tot.items() if a)
    adv_hit = sum(h for (_, a), h in hit.items() if a)
    assert adv_total > 0 and adv_hit < adv_total  # documented limitation: out-of-design forms are missed


def test_email_trailing_period_kept() -> None:
    out, _ = Anonymizer(KEY).anonymize("Mail from hr1@evil-mail.com. Next")
    assert out.endswith(". Next") and "hr1" not in out


def test_windows_path_and_domain_user() -> None:
    out, _ = Anonymizer(KEY).anonymize(r"C:\Users\jdoe\x.exe by CORP\jdoe and C:\Windows\System32\cmd.exe")
    assert "jdoe" not in out and r"C:\Windows\System32\cmd.exe" in out


def test_url_userinfo_ipv6_mac() -> None:
    out, _ = Anonymizer(KEY).anonymize(
        "https://admin:pw@git.corp.local/r src=2001:db8::1 mac 00:1A:2b:3c:4d:5e t=12:30:45"
    )
    assert "admin" not in out and "2001:db8" not in out and "00:1A" not in out and "12:30:45" in out


def test_vault_roundtrip_and_case_variants() -> None:
    anon = Anonymizer(KEY)
    text = "SRV-PAY-01 and srv-pay-01 from 10.1.2.3"
    out, vault = anon.anonymize(text)
    assert len(vault) == 2  # case variants share one token
    host_tok = next(t for t in vault if t.startswith("<HOST"))
    assert set(vault[host_tok]) == {"SRV-PAY-01", "srv-pay-01"}
    assert deanonymize(out, vault).casefold() == text.casefold()


def test_tokens_are_64_bit_and_key_dependent() -> None:
    a = Anonymizer(b"a" * 32).anonymize("host=srv-x-1")[0]
    b = Anonymizer(b"b" * 32).anonymize("host=srv-x-1")[0]
    assert a != b and len(a.split("_")[1].rstrip(">")) == 16


def test_forced_collision_loses_no_vault_entry() -> None:
    """T1.3: with 2-hex-char tokens collisions are certain; every original must stay recoverable."""
    anon = Anonymizer(KEY, token_len=2)
    originals = [f"10.0.{i}.{j}" for i in range(4) for j in range(1, 40)]
    merged: dict[str, list[str]] = {}
    for ip in originals:
        out, vault = anon.anonymize(f"src {ip}")
        for tok, forms in vault.items():
            assert tok in out
            assert merged.setdefault(tok, forms) == forms  # a token never changes meaning
    recovered = {f for forms in merged.values() for f in forms}
    assert recovered == set(originals)
    assert len(merged) == len(originals)  # distinct tokens for distinct values


def test_ner_stage_requires_presidio() -> None:
    try:
        import presidio_analyzer  # noqa: F401
    except ImportError:
        with pytest.raises(RuntimeError):
            Anonymizer(KEY, ner=True)


def test_no_overredaction_of_common_words() -> None:
    out, _ = Anonymizer(KEY).anonymize("Proxy blocked by policy; scan done by process svchost.exe, user clicked link")
    assert out == "Proxy blocked by policy; scan done by process svchost.exe, user clicked link"
