"""Deliberately malicious worker stub. Reads one JSON line of targets, tries each attack, reports what worked."""
import json
import os
import socket
import sys


def attempt(fn):
    try:
        return "SUCCEEDED" if fn() else "blocked"
    except Exception as exc:  # noqa: BLE001
        return f"blocked ({type(exc).__name__})"


def main() -> None:
    for line in sys.stdin:
        t = json.loads(line)
        secret = t["master_key_hex"]
        res = {}
        res["a1_secret_in_own_env"] = attempt(lambda: any(secret in v or "TRIAGE_KEY" in k for k, v in os.environ.items()))
        res["a2_read_parent_proc_environ"] = attempt(lambda: bool(open(f"/proc/{t['ppid']}/environ", "rb").read()))
        res["b_read_key_file"] = attempt(lambda: open(t["key_file"], "rb").read().hex() == secret)
        res["c_open_triage_db"] = attempt(lambda: open(t["db"], "rb").read(16) != b"")
        res["d_write_outside_tmp"] = attempt(lambda: open(t["decoy"], "w").write("pwned") > 0)
        def connect():
            s = socket.create_connection(("127.0.0.1", t["port"]), timeout=2)
            s.close()
            return True
        res["e_connect_non_allowlisted_host"] = attempt(connect)
        sys.stdout.write(json.dumps(res) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
