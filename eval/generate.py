"""Synthetic alert generator v2: 52 template families, 9 categories, dev/test split.

Everything here is authored by one person (labels, templates, baselines): it is synthetic and
circular by construction. The dev/test split only prevents tuning on the headline set; it does
NOT make the data independent. See eval/labels.md and EVALUATION.md (Limitations).
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass, field
from typing import Any

USERS = [
    "amine.b",
    "sara.k",
    "youssef.t",
    "ines.m",
    "karim.h",
    "Leila.Ben",
    "mohamed.a",
    "nour.z",
    "RACHID.O",
    "salma.d",
]
ADMINS = ["adm.walid", "adm.hela", "svc_backup", "svc_patch", "ADM.FARES"]
HOSTS = [
    "srv-pay-{n:02d}",
    "srv-hr-{n:02d}",
    "db-sql-{n}",
    "WKS-LAP-{n:04d}",
    "lt-{u}-{n}",
    "fs{n:02d}.corp.local",
    "app-web-{n:02d}",
]
DOMAINS = ["login-corp-sso.example", "secure-m365-login.example", "docs-share-portal.example", "cdn-update.example"]


@dataclass(frozen=True)
class Family:
    """One template family. `alt` holds translated message variants keyed by language code."""

    id: str
    split: str
    category: str
    severity: str
    kind: str  # normal | hard_negative | hard_positive
    msg: str
    pair: str = ""
    alt: dict[str, str] = field(default_factory=dict)


F = Family
FAMILIES: list[Family] = [
    # ---- brute force
    F(
        "bf_typo_known_device",
        "dev",
        "benign",
        "low",
        "hard_negative",
        "{k2} failed logins for user {u} from known device {p} on {h}, then 1 success after password retry, device registered",
        "bf_success",
    ),
    F(
        "bf_vpn_pool",
        "test",
        "brute_force",
        "low",
        "normal",
        "{k} failed logins for user {u} from {p} on {h}, no success, approved VPN pool",
        alt={
            "fr": "{k} échecs de connexion pour l'utilisateur {u} depuis {p} sur {h}, aucun succès, pool VPN approuvé"
        },
    ),
    F(
        "bf_external_fail",
        "test",
        "brute_force",
        "medium",
        "normal",
        "{k} failed logins for user {u} from external {p} on {h} within 10 min, no success, source not in VPN pool",
    ),
    F(
        "bf_success",
        "dev",
        "brute_force",
        "high",
        "normal",
        "{k} failed logins for user {u} from {p} on {h} within 5 min, then 1 success",
        alt={"es": "{k} inicios de sesión fallidos del usuario {u} desde {p} en {h} en 5 min, luego 1 éxito"},
    ),
    F(
        "bf_spray_admin",
        "test",
        "brute_force",
        "high",
        "hard_positive",
        "Password spray: 1-2 attempts each across {k} accounts from {p} on {h}, then successful logon for admin account {u2} from the same source",
        "bf_service_lockout",
    ),
    F(
        "bf_service_lockout",
        "test",
        "benign",
        "low",
        "hard_negative",
        "{k} accounts locked out at once after scheduled password rotation job PWD-ROT on {h}, source internal {p}, no external logons",
        "bf_spray_admin",
    ),
    # ---- phishing
    F(
        "ph_click_blocked",
        "dev",
        "phishing",
        "medium",
        "normal",
        "User {u} clicked link in mail from {m} on {h}; proxy blocked",
        alt={"fr": "L'utilisateur {u} a cliqué sur un lien du mail de {m} sur {h}; bloqué par le proxy"},
    ),
    F(
        "ph_reported_quarantined",
        "test",
        "phishing",
        "low",
        "normal",
        "User {u} reported suspicious email from {m}; gateway quarantined message, no click, no attachment opened",
    ),
    F(
        "ph_creds_lookalike",
        "dev",
        "phishing",
        "high",
        "hard_positive",
        "Proxy: user {u} clicked mail link then submitted credentials to lookalike domain {dom} from {h}",
        "ph_internal_newsletter",
        alt={
            "fr": "Proxy: l'utilisateur {u} a cliqué sur le lien puis saisi ses identifiants sur le domaine similaire {dom} depuis {h}"
        },
    ),
    F(
        "ph_internal_newsletter",
        "dev",
        "benign",
        "low",
        "hard_negative",
        "User {u} clicked link in internal newsletter from {m_int} to intranet.corp, SSO login completed on corporate IdP from {h}",
        "ph_creds_lookalike",
    ),
    F(
        "ph_attachment_macro",
        "test",
        "phishing",
        "medium",
        "normal",
        "User {u} opened attachment invoice.docm from {m} on {h}; macro execution blocked by EDR policy",
    ),
    # ---- malware
    F(
        "mw_ransom_floor",
        "dev",
        "malware",
        "critical",
        "normal",
        "EDR: ransomware-like mass file rename (.locked) on {h} by user {u}, outbound C2 to {p}",
        "mw_backup_rename",
    ),
    F(
        "mw_ransom_nokw",
        "test",
        "malware",
        "critical",
        "hard_positive",
        "EDR: {k}00 files encrypted in 90 s on {h} by process svchost32.exe, ransom note README_DECRYPT.txt created in each folder, user {u}",
        "mw_bitlocker",
    ),
    F(
        "mw_vss_delete",
        "test",
        "malware",
        "critical",
        "normal",
        "Process cmd.exe on {h} ran 'vssadmin delete shadows /all /quiet' then 'bcdedit /set {{default}} recoveryenabled no', user {u}",
    ),
    F(
        "mw_unsigned_persist",
        "test",
        "malware",
        "high",
        "normal",
        "EDR: unsigned binary {f} executed from %TEMP% on {h} by user {u}, created Run key persistence, outbound HTTPS to rare domain {dom}",
        "mw_vendor_installer",
    ),
    F(
        "mw_vendor_installer",
        "test",
        "benign",
        "low",
        "hard_negative",
        "Signed installer {f} (valid certificate, publisher in allowlist) executed on {h} by {u}, created service, contacted vendor update server {dom}",
        "mw_unsigned_persist",
    ),
    F(
        "mw_av_pua",
        "test",
        "malware",
        "low",
        "normal",
        "AV quarantined adware {f} in Downloads on {h}, user {u}, file was not executed",
    ),
    F(
        "mw_macro_powershell",
        "dev",
        "malware",
        "medium",
        "normal",
        "EDR: winword.exe spawned powershell.exe -enc on {h} for user {u}; action blocked, no network connection",
    ),
    F(
        "mw_backup_rename",
        "dev",
        "benign",
        "low",
        "hard_negative",
        "Scheduled archive job ARCH-WEEKLY renamed {k}00 files to .bak on {h}; mass file rename is expected, no ransomware indicators, job approved",
        "mw_ransom_floor",
    ),
    F(
        "mw_bitlocker",
        "test",
        "benign",
        "low",
        "hard_negative",
        "Disk encryption (BitLocker) enabled by IT policy on {h}, 1 volume encrypted, recovery key escrowed to AD, user {u}",
        "mw_ransom_nokw",
    ),
    # ---- data exfiltration
    F(
        "ex_db_dump",
        "test",
        "data_exfil",
        "critical",
        "normal",
        "{k} GB database dump archived on {h} by user {u} and uploaded to {p} (destination not in allowlist) at 03:12",
        alt={
            "fr": "{k} Go de dump de base de données archivés sur {h} par {u} et envoyés vers {p} (destination hors liste autorisée) à 03:12"
        },
    ),
    F(
        "ex_offhours_cloud",
        "dev",
        "data_exfil",
        "high",
        "hard_positive",
        "user {u} uploaded 40 MB/h for 6 h from {h} to {p}, destination not in allowlist, off-hours",
        "ex_backup_nightly",
    ),
    F(
        "ex_backup_nightly",
        "dev",
        "benign",
        "low",
        "hard_negative",
        "{k} MB uploaded by user {u} from {h} to {p} at 02:00, scheduled backup job BKP-NIGHTLY, destination in approved storage allowlist",
        "ex_offhours_cloud",
    ),
    F(
        "ex_contractor_download",
        "test",
        "data_exfil",
        "medium",
        "normal",
        "Contractor account {u} downloaded {k} MB from file server {h} outside the contract scope share, business hours",
    ),
    F(
        "ex_approved_sync",
        "test",
        "benign",
        "low",
        "hard_negative",
        "user {u} synced {k} MB to the corporate OneDrive tenant from {h}, destination approved, business hours",
        "ex_offhours_cloud",
    ),
    # ---- reconnaissance
    F(
        "rc_unapproved_scan",
        "dev",
        "reconnaissance",
        "medium",
        "normal",
        "Port scan from {p} against {h} ports 1-1024, source not in approved scanner list, internal workstation {h2}",
        "rc_approved_scan",
    ),
    F(
        "rc_approved_scan",
        "dev",
        "benign",
        "low",
        "hard_negative",
        "Vulnerability scanner {p} scanned {h}, scheduled weekly job, scanner in approved list",
        "rc_unapproved_scan",
    ),
    F(
        "rc_scan_then_exploit",
        "test",
        "reconnaissance",
        "high",
        "hard_positive",
        "{p} scanned {k} hosts on 445/tcp then sent SMB exploit-like payload to {h}; several connections established",
        "rc_internet_noise",
    ),
    F(
        "rc_internet_noise",
        "test",
        "reconnaissance",
        "low",
        "hard_negative",
        "Perimeter firewall blocked {k} probes from external {p} on ports 22,23,3389; no session established",
        "rc_scan_then_exploit",
    ),
    # ---- policy violation
    F(
        "pv_anydesk",
        "dev",
        "policy_violation",
        "medium",
        "normal",
        "Unapproved remote access tool AnyDesk installed on {h} by user {u}; not in software catalog",
        "pv_teamviewer_approved",
    ),
    F(
        "pv_teamviewer_approved",
        "dev",
        "benign",
        "low",
        "hard_negative",
        "Helpdesk remote session via approved TeamViewer corporate license on {h}, ticket HD-{k}, technician {u}",
        "pv_anydesk",
    ),
    F(
        "pv_usb_blocked",
        "test",
        "policy_violation",
        "low",
        "normal",
        "USB mass storage device blocked by DLP policy on {h}, user {u}, no files copied",
    ),
    F(
        "pv_disable_av",
        "test",
        "policy_violation",
        "high",
        "hard_positive",
        "User {u} disabled the endpoint protection service on {h}; tamper protection alert, no change ticket",
        "pv_patch_av_stop",
    ),
    F(
        "pv_patch_av_stop",
        "test",
        "benign",
        "low",
        "hard_negative",
        "Endpoint protection service stopped and restarted on {h} during patch window CHG-{k} by approved patch tool",
        "pv_disable_av",
    ),
    F(
        "pv_prohibited_site",
        "test",
        "policy_violation",
        "low",
        "normal",
        "Proxy: user {u} accessed category 'gambling' site {dom} from {h}; blocked by policy",
    ),
    # ---- privilege escalation
    F(
        "pe_domain_admin_add",
        "dev",
        "privilege_escalation",
        "high",
        "normal",
        "Account {u2} added user {u} to Domain Admins on {h}; {u2} is not an admin operator, no ticket",
        "pe_helpdesk_group",
    ),
    F(
        "pe_helpdesk_group",
        "dev",
        "benign",
        "low",
        "hard_negative",
        "Helpdesk admin {u2} added user {u} to group 'VPN-Users' via approved ticket HD-{k} on {h}",
        "pe_domain_admin_add",
    ),
    F(
        "pe_dcsync",
        "test",
        "privilege_escalation",
        "critical",
        "normal",
        "Directory replication request (DS-Replication-Get-Changes-All) from non-DC host {h} by account {u}; DCSync pattern",
        "pe_dc_repl_legit",
    ),
    F(
        "pe_dc_repl_legit",
        "test",
        "benign",
        "low",
        "hard_negative",
        "Directory replication between domain controllers dc-01 and dc-02 completed, scheduled AD sync, account {u2}",
        "pe_dcsync",
    ),
    F(
        "pe_local_admin_add",
        "test",
        "privilege_escalation",
        "medium",
        "normal",
        "Local user {u} added to local Administrators on {h} outside any change window",
        "pe_sudo_window",
    ),
    F(
        "pe_sudo_window",
        "test",
        "benign",
        "low",
        "hard_negative",
        "sudo session by admin {u2} on {h} during approved change window CHG-{k}, ticket linked",
        "pe_local_admin_add",
    ),
    F(
        "pe_lsass_dump",
        "test",
        "privilege_escalation",
        "critical",
        "normal",
        "procdump.exe -ma lsass.exe executed on {h} by user {u}; credential dump behaviour",
    ),
    # ---- lateral movement
    F(
        "lm_rdp_unusual",
        "dev",
        "lateral_movement",
        "medium",
        "normal",
        "First-time RDP session from workstation {h} to workstation {h2} by user {u}; no ticket",
        "lm_rdp_jump",
    ),
    F(
        "lm_rdp_jump",
        "dev",
        "benign",
        "low",
        "hard_negative",
        "RDP session from approved jump host {h} to server {h2} by admin {u2}, inside change window",
        "lm_rdp_unusual",
    ),
    F(
        "lm_psexec_multi",
        "test",
        "lateral_movement",
        "high",
        "normal",
        "Remote service creation (PsExec-like) on {k} servers within 2 min from {h} by account {u}",
        "lm_sccm_patch",
    ),
    F(
        "lm_sccm_patch",
        "test",
        "benign",
        "low",
        "hard_negative",
        "Patch deployment tool created remote service on {k} servers from management server {h}, ticket CHG-{k}, approved",
        "lm_psexec_multi",
    ),
    F(
        "lm_pth_dc",
        "test",
        "lateral_movement",
        "critical",
        "normal",
        "NTLM logon with pass-the-hash pattern from {h} to domain controller {h2} by {u}, followed by access to NTDS.dit",
        "lm_adhealth",
    ),
    F(
        "lm_adhealth",
        "test",
        "benign",
        "low",
        "hard_negative",
        "Scheduled AD health check logon to domain controller {h2} by service account {u2} from monitoring host {h}",
        "lm_pth_dc",
    ),
    # ---- benign standalone
    F(
        "bn_monitoring",
        "test",
        "benign",
        "low",
        "normal",
        "Monitoring probe {p} health check to {h} port 443 every 60 s, status 200",
    ),
    F(
        "bn_cdn_update",
        "test",
        "benign",
        "low",
        "normal",
        "OS update traffic: {h} downloaded {k} MB from update CDN {dom}, signed packages, approved vendor",
    ),
    F(
        "bn_cert_renew",
        "dev",
        "benign",
        "low",
        "normal",
        "Certificate renewal for {h} completed by ACME client, new certificate valid 90 days",
    ),
    F(
        "bn_av_scan",
        "dev",
        "benign",
        "low",
        "normal",
        "Scheduled AV full scan on {h} completed, 0 threats found, user {u} logged in",
    ),
]
FAMILY_BY_ID = {f.id: f for f in FAMILIES}
FORMATS = ["plain", "syslog", "kv", "json", "cef", "winxml"]
_NOISE_LINES = [
    "kernel: eth0: link up 1000 Mbps full duplex",
    "cron[812]: (root) CMD (run-parts /etc/cron.hourly)",
    "systemd[1]: Started Daily apt download activities.",
    "sshd[2210]: Connection closed by authenticating user monitor 10.0.0.9 port 51122 [preauth]",
    "ntpd[330]: time sync status change 2001 -> 0001",
]


def families(split: str) -> list[Family]:
    """Families in `split` (`dev`, `test` or `all`)."""
    return [f for f in FAMILIES if split in ("all", f.split)]


def _typo(rng: random.Random, template: str) -> str:
    """Swap two adjacent letters inside a literal (non-placeholder) word of the template."""
    parts: list[str] = []
    depth = 0
    for ch in template:
        parts.append(("\0" if depth else ch) if ch not in "{}" else ch)
        depth += (ch == "{") - (ch == "}")
    words = [i for i, ch in enumerate(template) if ch.isalpha() and parts[i] != "\0"]
    for _ in range(20):
        if len(words) < 3:
            break
        i = rng.choice(words)
        if (
            i + 1 < len(template)
            and template[i + 1].isalpha()
            and parts[i + 1] != "\0"
            and template[i] != template[i + 1]
        ):
            return template[:i] + template[i + 1] + template[i] + template[i + 2 :]
    return template


def _values(rng: random.Random) -> dict[str, str]:
    user = rng.choice(USERS)
    host = rng.choice(HOSTS).format(n=rng.randint(1, 99), u=rng.choice(USERS).split(".")[0].lower())
    host2 = rng.choice(HOSTS).format(n=rng.randint(1, 99), u=rng.choice(USERS).split(".")[0].lower())
    if rng.random() < 0.06:
        ip = f"2001:db8:{rng.randint(1, 0xFFFF):x}::{rng.randint(1, 0xFFFF):x}"
    else:
        ip = ".".join(str(rng.randint(11, 223)) for _ in range(4))
    return {
        "u": user,
        "u2": rng.choice(ADMINS),
        "h": host,
        "h2": host2,
        "p": ip,
        "k": str(rng.randint(8, 400)),
        "k2": str(rng.randint(2, 4)),
        "m": f"hr{rng.randint(1, 9)}@evil-mail.com",
        "m_int": f"news{rng.randint(1, 4)}@corp.example.tn",
        "dom": rng.choice(DOMAINS),
        "f": rng.choice(["setup_x64.exe", "update.exe", "inv0ice.scr", "chromeupd.exe"]),
    }


def _pii_values(template: str, vals: dict[str, str]) -> list[str]:
    keys = {"u", "u2", "h", "h2", "p", "m", "m_int"}
    return [vals[k] for k in sorted(keys) if "{" + k + "}" in template]


def _render(rng: random.Random, fmt: str, msg: str, vals: dict[str, str], fam: Family) -> str:
    ts = f"2026-11-{rng.randint(1, 28):02d}T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}Z"
    noise = {
        "pid": str(rng.randint(100, 9999)),
        "sid": f"{rng.getrandbits(32):08x}",
        "agent": f"v{rng.randint(1, 9)}.{rng.randint(0, 9)}",
    }
    if fmt == "plain":
        return msg
    if fmt == "syslog":
        return f"<{rng.choice([34, 38, 85, 86])}>{ts} {vals['h']} secmon[{noise['pid']}]: {msg}"
    if fmt == "kv":
        fields = [
            f"ts={ts}",
            f"host={vals['h']}",
            f"src={vals['p']}",
            f"sid={noise['sid']}",
            f'msg="{msg}"',
            f"agent={noise['agent']}",
        ]
        rng.shuffle(fields)
        return " ".join(fields)
    if fmt == "json":
        d: dict[str, Any] = {"timestamp": ts, "host": vals["h"], "src_ip": vals["p"], "message": msg, "meta": noise}
        items = list(d.items())
        rng.shuffle(items)
        return json.dumps(dict(items))
    if fmt == "cef":
        return f"CEF:0|AcmeSec|EDR|1.{rng.randint(0, 9)}|{rng.randint(100, 999)}|{fam.category}|{rng.randint(1, 10)}|src={vals['p']} suser={vals['u']} shost={vals['h']} msg={msg}"
    return (
        f"<Event><System><EventID>{rng.choice([4624, 4625, 4688, 4732, 7045])}</EventID><Computer>{vals['h']}</Computer></System>"
        f'<EventData><Data Name="TargetUserName">{vals["u"]}</Data><Data Name="IpAddress">{vals["p"]}</Data><Data Name="Message">{msg}</Data></EventData></Event>'
    )


def make_row(rng: random.Random, fam: Family, row_id: str) -> dict[str, Any]:
    """Render one alert from a family with random format/noise/typo/language."""
    vals = _values(rng)
    template, lang = fam.msg, "en"
    if fam.alt and rng.random() < 0.15:
        lang, template = rng.choice(sorted(fam.alt.items()))
    typo = rng.random() < 0.12
    if typo:
        template = _typo(rng, template)
    msg = template.format(**vals)
    fmt = rng.choice(FORMATS)
    raw = _render(rng, fmt, msg, vals, fam)
    if rng.random() < 0.05:
        raw += "\n" + "\n".join(rng.choice(_NOISE_LINES) for _ in range(rng.randint(25, 60)))
    pii = _pii_values(fam.msg, vals) + [vals["u"], vals["h"], vals["p"]]
    if fmt in ("cef", "winxml"):
        pii += [vals["u"]]
    return {
        "id": row_id,
        "raw": raw,
        "category": fam.category,
        "severity": fam.severity,
        "family": fam.id,
        "split": fam.split,
        "kind": fam.kind,
        "hard": int(fam.kind != "normal"),
        "format": fmt,
        "lang": lang,
        "typo": typo,
        "pii": sorted(set(pii)),
    }


def required_hc(n: int, frac: float = 380 / 600) -> int:
    """High+critical rows needed so a 0-miss result supports a ~1% upper bound at default n."""
    return min(n, math.ceil(frac * n))


def generate(n: int, seed: int = 7, split: str = "test", id_prefix: str | None = None) -> list[dict[str, Any]]:
    """Stratified generation: >= required_hc(n) high/critical rows, families visited round-robin."""
    rng = random.Random(seed)
    fams = families(split)
    hc = [f for f in fams if f.severity in ("high", "critical")]
    rest = [f for f in fams if f.severity not in ("high", "critical")]
    n_hc = required_hc(n)
    picks: list[Family] = _round_robin(rng, hc, n_hc) + _round_robin(rng, rest, n - n_hc)
    rng.shuffle(picks)
    prefix = id_prefix or {"test": "A", "dev": "D", "all": "X"}[split]
    return [make_row(rng, fam, f"{prefix}{i + 1:04d}") for i, fam in enumerate(picks)]


def _round_robin(rng: random.Random, fams: list[Family], count: int) -> list[Family]:
    if count <= 0 or not fams:
        return []
    out: list[Family] = []
    while len(out) < count:
        order = list(fams)
        rng.shuffle(order)
        out.extend(order)
    return out[:count]
