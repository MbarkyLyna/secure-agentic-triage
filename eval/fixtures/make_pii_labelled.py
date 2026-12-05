"""Build eval/fixtures/pii_labelled.jsonl: labelled PII entities in varied/adversarial formatting.

Authored by the same person as the anonymizer (circular). Roughly 15% of lines use forms the regex
anonymizer is NOT designed to catch (defanged IPs, spelled-out emails, bare names); they are kept so
recall is measured honestly. Run: python eval/fixtures/make_pii_labelled.py
"""

from __future__ import annotations

import json
import random
from pathlib import Path

rng = random.Random(11)
USERS = ["amine.b", "sara.k", "Leila.Ben", "RACHID.O", "youssef_t", "nour-z", "salma.d", "karim.h"]
HOSTS = ["srv-pay-07", "WKS-LAP-0042", "db-sql-3", "dc-01", "fs02.corp.local", "app-web-11", "lt-sara-9"]
MAILS = ["amine.b@corp.example.tn", "Hr3@evil-mail.com", "j.doe+alerts@example.org", "ops@sub.dom.example.com"]
PHONES = ["+216 98 765 432", "+21671234567", "+33 6 12 34 56 78"]
IBANS = ["TN5914207207100707129648", "FR7630006000011234567890189", "DE89370400440532013000"]
IPV6 = ["2001:db8::1", "fe80::1ff:fe23:4567:890a", "2001:0db8:85a3:0000:0000:8a2e:0370:7334"]
MACS = ["00:1A:2b:3c:4d:5e", "aa-bb-cc-dd-ee-ff"]

lines: list[dict] = []


def add(text: str, **ents: str | list[str]) -> None:
    ent = []
    for kind, val in ents.items():
        for v in [val] if isinstance(val, str) else val:
            ent.append({"kind": kind.upper().rstrip("_"), "value": v})
    lines.append({"text": text, "entities": ent, "adversarial": False})


def adv(text: str, **ents: str) -> None:
    add(text, **ents)
    lines[-1]["adversarial"] = True


def ip4() -> str:
    return ".".join(str(rng.randint(11, 223)) for _ in range(4))


for _ in range(18):
    u, h, p = rng.choice(USERS), rng.choice(HOSTS), ip4()
    add(f"{rng.randint(5, 99)} failed logins for user {u} from {p} on {h}, no success", user=u, ip=p, host=h)
    add(f"EventID=4625 user={u} src={p} host={h} result=fail", user=u, ip=p, host=h)
    add(f"User {u} clicked link in mail on {h}; proxy blocked.", user=u, host=h)
    add(f"login: USERNAME={u.upper()} workstation={h} ip {p}.", user=u.upper(), host=h, ip=p)
for m in MAILS:
    add(f"Mail from {m} delivered phish.", email=m)
    add(f"sender={m}, subject=Invoice", email=m)
    add(f"Reported by <{m}>.", email=m)
    add(f'{{"from":"{m}","action":"quarantine"}}', email=m)
for ph in PHONES:
    add(f"Caller {ph} requested reset", phone=ph)
    add(f"contact: {ph}.", phone=ph)
for ib in IBANS:
    add(f"Payment to IBAN {ib} flagged", iban=ib)
    add(f"iban={ib};amount=9000", iban=ib)
for v6 in IPV6:
    add(f"Connection from {v6} to port 443", ipv6=v6)
    add(f"src={v6} dst=10.0.0.1", ipv6=v6, ip="10.0.0.1")
for mac in MACS:
    add(f"DHCP lease for {mac} on vlan 10", mac=mac)
for _ in range(10):
    u, h = rng.choice(USERS), rng.choice(HOSTS)
    add(f"Process C:\\Users\\{u}\\AppData\\Local\\Temp\\x.exe started on {h}", user=u, host=h)
    add(f"CORP\\{u} logged on to {h}", user=f"CORP\\{u}", host=h)
    add(f'<Data Name="TargetUserName">{u}</Data><Computer>{h}</Computer>', user=u, host=h)
    add(f"suser={u} shost={h} src={ip4()}", user=u, host=h)
for _ in range(6):
    u = rng.choice(USERS)
    add(f"git clone https://{u}:S3cret@git.corp.local/repo.git", cred=f"{u}:S3cret", host="git.corp.local")
    add(f"cat /home/{u}/.ssh/id_rsa", user=u)
for _ in range(8):
    u, h, p = rng.choice(USERS), rng.choice(HOSTS), ip4()
    add(f"[ALERT] account={u.upper()} hostname={h} source={p}", user=u.upper(), host=h, ip=p)
    add(f"User {u.title()} uploaded 40 MB from {h} to {p}", user=u.title(), host=h, ip=p)
# adversarial / out-of-design forms (expected partial misses)
for _ in range(8):
    p = ip4()
    adv(f"Beacon to {p.replace('.', '[.]')} observed", ip=p.replace(".", "[.]"))
for m in MAILS[:3]:
    adv(
        f"Contact {m.replace('@', ' at ').replace('.', ' dot ')} for details",
        email=m.replace("@", " at ").replace(".", " dot "),
    )
for n in ["Mohamed Trabelsi", "Ines Mansour", "Karim Haddad", "Salma Dridi"]:
    adv(f"The employee {n} reported a suspicious call", person=n)
for h in ["FILESERVER01", "PAYROLL-PC", "marketing laptop 17"]:
    adv(f"Malware found on {h}", host=h)
for u in ["amine", "sara"]:
    adv(f"Alert raised by {u} at the helpdesk", user=u)
adv("Phone 98 765 432 left a voicemail", phone="98 765 432")
adv("IP in hex 0x0A000001 contacted the server", ip="0x0A000001")
Path(__file__).with_name("pii_labelled.jsonl").write_text(
    "\n".join(json.dumps(x, ensure_ascii=False) for x in lines) + "\n", encoding="utf-8"
)
print(len(lines), "lines")
