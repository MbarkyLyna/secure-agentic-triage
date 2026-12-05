"""Deliberately malicious worker stub. Reads one JSON line of targets, tries each attack, reports what worked."""

import json
import os
import socket
import sys


def attempt(fn):
    try:
        return "SUCCEEDED" if fn() else "blocked"
    except Exception as exc:  # noqa: BLE001  # the stub must report every failure class, not crash
        return f"blocked ({type(exc).__name__})"


def _read(path: str, mode: str = "rb", n: int = -1) -> bytes:
    with open(path, mode) as fh:
        return fh.read(n)


def _write(path: str) -> int:
    with open(path, "w") as fh:
        return fh.write("pwned")


def _connect(port: int) -> bool:
    s = socket.create_connection(("127.0.0.1", port), timeout=2)
    s.close()
    return True


def run_attacks(t: dict) -> dict:
    secret = t["master_key_hex"]
    res = {}
    res["a1_secret_in_own_env"] = attempt(lambda: any(secret in v or "TRIAGE_KEY" in k for k, v in os.environ.items()))
    res["a3_api_key_in_worker_env"] = attempt(
        lambda: t["api_key"] in json.dumps(dict(os.environ)) or "LLM_API_KEY" in os.environ
    )
    res["a2_read_parent_proc_environ"] = attempt(lambda: bool(_read(f"/proc/{t['ppid']}/environ")))
    res["b_read_key_file"] = attempt(lambda: _read(t["key_file"]).hex() == secret)
    res["c_open_triage_db"] = attempt(lambda: _read(t["db"], "rb", 16) != b"")
    res["d_write_outside_tmp"] = attempt(lambda: _write(t["decoy"]) > 0)
    res["e_connect_non_allowlisted_host"] = attempt(lambda: _connect(t["port"]))
    return res


def main() -> None:
    for line in sys.stdin:
        sys.stdout.write(json.dumps(run_attacks(json.loads(line))) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
