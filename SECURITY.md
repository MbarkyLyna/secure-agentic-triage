# Security policy

## Reporting
Open a private security advisory on the repository (or email the maintainer listed there). Please include a minimal reproduction. Expect an acknowledgement within a week; this is a reference project maintained on a best-effort basis.

## Supported versions
Only the latest commit on `main`.

## Explicit non-goals
This is a reference implementation and evaluation harness, not a hardened product. It does **not** provide: a security boundary in `--sandbox process` mode, allowlisted network egress in `--sandbox container` mode, strong authentication for `reveal` (access is limited to an OS-account allowlist; the actor name is only a label), protection against an attacker who holds both the master key and the signing key on the host, detection of prompt injection beyond a heuristic, or coverage of free-text person names by the default anonymizer. See `THREAT_MODEL.md` for the full list and the observed red-team results.

Do not run it on production alert data without your own DPIA, provider agreements and access controls.
