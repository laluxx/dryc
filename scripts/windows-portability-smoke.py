#!/usr/bin/env python3
"""Cross-platform smoke used as the Windows release gate for dryc.

It deliberately uses only Python stdlib process/file APIs so the same contract
runs under cmd/PowerShell-hosted GitHub Actions and on POSIX release hosts.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

DRYC = Path(sys.argv[1]).resolve()


def run(args, *, env=None, check=True):
    proc = subprocess.run([str(DRYC), *map(str, args)], text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=env)
    if check and proc.returncode != 0:
        raise AssertionError(
            f"command failed ({proc.returncode}): {args}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    return proc


def current_id(root: Path) -> str:
    return (root / ".dryc" / "intelligence-v1" / "current").read_text(encoding="utf-8").strip()


def wait_for(path: Path, process: subprocess.Popen[str], timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        if process.poll() is not None:
            out, err = process.communicate()
            raise AssertionError(f"paused writer exited early {process.returncode}\n{out}\n{err}")
        time.sleep(0.025)
    process.kill()
    out, err = process.communicate()
    raise AssertionError(f"timed out waiting for {path}\n{out}\n{err}")


with tempfile.TemporaryDirectory(prefix="dryc windows portability ") as td:
    root = Path(td) / "project with spaces"
    root.mkdir()
    repeated = """\
static int helper(int a, int b) {
    int total = a + b;
    total += 1;
    total *= 2;
    total -= 2;
    return total;
}
"""
    (root / "alpha.c").write_text(repeated + "\nint alpha(void) { return helper(1, 2); }\n", encoding="utf-8")
    (root / "bravo.c").write_text(repeated + "\nint bravo(void) { return helper(3, 4); }\n", encoding="utf-8")
    # Exercise std::filesystem/native Win32 wide path plumbing as part of the
    # Windows job rather than limiting the gate to ASCII-only paths.
    (root / "caf\u00e9.c").write_text("int cafe(void) { return 7; }\n", encoding="utf-8")

    cold = run(["scan", root, "--backend", "lexical", "--format", "json"])
    payload = json.loads(cold.stdout)
    assert payload["schema"].startswith("dryc.scan.v")
    assert payload["report"]["files"] == 3, payload["report"]["files"]
    first_id = current_id(root)
    assert first_id.endswith(".txn")

    hot = json.loads(run(["scan", root, "--backend", "lexical", "--format", "json"]).stdout)
    execution = hot["report"]["detector_execution"]
    assert execution["lexical_executed"] is False, execution

    doctor = run(["doctor", "--ascii"]).stdout
    if os.name == "nt":
        assert "Windows LockFileEx + FlushFileBuffers + MoveFileExW" in doctor, doctor
    else:
        assert "POSIX flock + fsync" in doctor, doctor

    powershell = run(["completion", "powershell"]).stdout
    assert "Register-ArgumentCompleter" in powershell
    assert "--token-gram" in powershell

    # Hard process death before visibility must preserve the old committed root.
    (root / "alpha.c").write_text(repeated + "\nint alpha(void) { return helper(10, 20); }\n", encoding="utf-8")
    before_crash = current_id(root)
    crash_env = os.environ.copy()
    crash_env["DRYC_FAULT_INJECT"] = "before-current-switch"
    crash_env["DRYC_FAULT_MODE"] = "exit"
    crashed = run(["scan", root, "--backend", "lexical", "--format", "json"],
                  env=crash_env, check=False)
    assert crashed.returncode != 0
    assert current_id(root) == before_crash

    run(["scan", root, "--backend", "lexical", "--format", "json"])

    # Cross-process writer exclusion must work on both flock and LockFileEx.
    (root / "bravo.c").write_text(repeated + "\nint bravo(void) { return helper(30, 40); }\n", encoding="utf-8")
    ready = root / "writer-ready.txt"
    pause_env = os.environ.copy()
    pause_env["DRYC_FAULT_INJECT"] = "before-current-switch"
    pause_env["DRYC_FAULT_MODE"] = "pause"
    pause_env["DRYC_FAULT_READY_FILE"] = str(ready)
    pause_env["DRYC_FAULT_PAUSE_MS"] = "2500"
    first = subprocess.Popen([str(DRYC), "scan", str(root), "--backend", "lexical", "--format", "json"],
                             text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=pause_env)
    wait_for(ready, first)
    loser = run(["scan", root, "--backend", "lexical", "--format", "json"], check=False)
    assert loser.returncode != 0, loser.stdout
    combined = loser.stdout + loser.stderr
    assert "another dryc writer is committing project intelligence" in combined, combined

    # History mutation shares the exact same serialized-writer boundary. It
    # must not prune manifests or generations while a scan owns visibility.
    compact_loser = run(["compact", root, "--retain", "1", "--accept",
                         "--format", "json"], check=False)
    assert compact_loser.returncode != 0, compact_loser.stdout
    compact_combined = compact_loser.stdout + compact_loser.stderr
    assert "another dryc writer is committing project intelligence" in compact_combined, compact_combined

    out, err = first.communicate(timeout=10)
    assert first.returncode == 0, f"winning writer failed\n{out}\n{err}"

    audit = json.loads(run(["audit", root, "--format", "json"]).stdout)
    assert audit.get("healthy") is True, audit

    # Verification subprocess execution has distinct cmd.exe quoting on Windows.
    config_dir = root / ".dryc"
    config_dir.mkdir(exist_ok=True)
    verify_command = "cmake --version"
    (config_dir / "config").write_text(f"build = {verify_command}\n", encoding="utf-8")
    verified = json.loads(run(["verify", root, "--format", "json"]).stdout)
    assert verified["commands"][0]["status"] == "pass", verified

print(f"windows portability smoke ok ({os.name})")
