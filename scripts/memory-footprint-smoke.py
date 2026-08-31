#!/usr/bin/env python3
"""Deterministic Cycle 21 peak-RSS regression gate.

The binary reports its own OS high-water RSS, so this test works on Linux,
macOS and Windows without /usr/bin/time, ps, procfs, or shell-specific tools.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

MIB = 1024 * 1024
FILES = 96
BLOCKS_PER_FILE = 330


def generate(root: Path) -> None:
    repeated = [
        "int dryc_memory_clone(int x) {",
        "    int a = x * 17 + 11;",
        "    int b = a ^ (x >> 2);",
        "    int c = b + 97;",
        "    int d = c * 3;",
        "    int e = d - a;",
        "    int f = e ^ b;",
        "    int g = f + c;",
        "    return g ^ d;",
        "}",
    ]
    for file_index in range(FILES):
        lines: list[str] = []
        for block in range(BLOCKS_PER_FILE):
            n = file_index * 1000 + block
            lines.extend(
                [
                    f"int fn_{file_index}_{block}(int x) {{",
                    f"    int v_{n} = x * {n + 3} + {file_index + 7};",
                    f"    return v_{n} ^ (x >> {(block % 5) + 1});",
                    "}",
                ]
            )
        if file_index in (0, 1):
            lines.extend(repeated)
        (root / f"unit_{file_index:03}.c").write_text("\n".join(lines) + "\n", encoding="utf-8")


def scan(binary: Path, root: Path, cache: bool) -> dict:
    command = [
        str(binary), "scan", str(root),
        "--backend", "lexical",
        "--format", "json",
        "--max-findings", "8",
    ]
    if not cache:
        command.append("--no-cache")
    completed = subprocess.run(command, text=True, encoding="utf-8", capture_output=True)
    if completed.returncode != 0:
        raise AssertionError(
            f"scan failed ({completed.returncode})\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
        )
    payload = json.loads(completed.stdout)
    assert payload["schema"] == "dryc.scan.v15", payload["schema"]
    return payload["report"]


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: memory-footprint-smoke.py <dryc-binary>", file=sys.stderr)
        return 2
    binary = Path(sys.argv[1]).resolve()

    # Windows has a larger CRT/PE working-set floor. The limits remain strict
    # enough to catch a return to Cycle 20's ~74 MiB Linux cold-scan footprint.
    is_windows = os.name == "nt"
    cold_limit = int(os.environ.get("DRYC_TEST_COLD_RSS_LIMIT", (64 if is_windows else 40) * MIB))
    hot_limit = int(os.environ.get("DRYC_TEST_HOT_RSS_LIMIT", (36 if is_windows else 20) * MIB))

    with tempfile.TemporaryDirectory(prefix="dryc memory footprint ") as temporary:
        root = Path(temporary) / "corpus Ω"
        root.mkdir()
        generate(root)

        no_cache = scan(binary, root, cache=False)
        source_bytes = int(no_cache["bytes"])
        peak = int(no_cache["memory"]["peak_rss_bytes"])
        assert source_bytes >= 2_500_000, source_bytes
        assert int(no_cache["lines"]) >= 120_000, no_cache["lines"]
        assert int(no_cache["findings_total"]) >= 1, no_cache["findings_total"]
        assert peak > 0, "OS peak RSS telemetry unavailable"
        assert peak <= cold_limit, f"cold peak RSS {peak / MIB:.2f} MiB exceeds {cold_limit / MIB:.2f} MiB"

        # First cached scan installs immutable generations; second scan must be
        # an actual replay path in a fresh process with a much smaller footprint.
        shutil.rmtree(root / ".dryc", ignore_errors=True)
        cold_cached = scan(binary, root, cache=True)
        hot = scan(binary, root, cache=True)
        hot_peak = int(hot["memory"]["peak_rss_bytes"])
        assert hot_peak > 0
        assert hot_peak <= hot_limit, f"hot peak RSS {hot_peak / MIB:.2f} MiB exceeds {hot_limit / MIB:.2f} MiB"
        assert hot_peak < int(cold_cached["memory"]["peak_rss_bytes"]), (
            hot_peak, cold_cached["memory"]["peak_rss_bytes"]
        )
        execution = hot["detector_execution"]
        assert execution["lexical_executed"] is False, execution
        assert execution["token_executed"] is False, execution
        assert hot["analysis_fingerprint"] == cold_cached["analysis_fingerprint"]
        assert hot["duplicate_surface_lines"] == cold_cached["duplicate_surface_lines"]

        print(
            "memory footprint smoke ok: "
            f"{source_bytes / MIB:.2f} MiB source, "
            f"cold {peak / MIB:.2f} MiB/{cold_limit / MIB:.0f} MiB, "
            f"hot {hot_peak / MIB:.2f} MiB/{hot_limit / MIB:.0f} MiB"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
