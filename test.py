#!/usr/bin/env python3
"""One entry point for the complete dryc test suite.

Examples:
    python test.py
    python test.py --clean --config Debug
    python test.py --generator Ninja --cmake-arg=-DDRYC_ENABLE_CLANG=OFF
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent


def supports_color(disabled: bool) -> bool:
    return not disabled and "NO_COLOR" not in os.environ and sys.stdout.isatty()


class Paint:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _c(self, code: str, value: str) -> str:
        return f"\x1b[{code}m{value}\x1b[0m" if self.enabled else value

    def bold(self, value: str) -> str: return self._c("1", value)
    def faint(self, value: str) -> str: return self._c("2", value)
    def cyan(self, value: str) -> str: return self._c("36", value)
    def green(self, value: str) -> str: return self._c("32", value)
    def red(self, value: str) -> str: return self._c("31", value)
    def yellow(self, value: str) -> str: return self._c("33", value)


def run(command: list[str], *, cwd: Path = ROOT, capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=cwd,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Configure, build, and run every dryc test through one colored runner.")
    parser.add_argument("--build-dir", default="build-test", help="CMake build directory (default: build-test)")
    parser.add_argument("--config", default="Release", help="CMake configuration (default: Release)")
    parser.add_argument("--generator", help="CMake generator, e.g. Ninja")
    parser.add_argument("--jobs", type=int, default=max(1, min(4, os.cpu_count() or 1)))
    parser.add_argument("--clean", action="store_true", help="Delete the build directory first")
    parser.add_argument("--require-clang", action="store_true", help="Require the native Clang backend")
    parser.add_argument("--cmake-arg", action="append", default=[], help="Additional CMake configure argument; repeatable")
    parser.add_argument("--match", help="Run only CTest names matching this regex")
    parser.add_argument("--exclude", help="Exclude CTest names matching this regex")
    parser.add_argument("--verbose", action="store_true", help="Show passing test output")
    parser.add_argument("--no-color", action="store_true")
    return parser.parse_args()


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try: sys.stdout.reconfigure(encoding="utf-8")
        except Exception: pass
    args = parse_args()
    paint = Paint(supports_color(args.no_color))
    build = (ROOT / args.build_dir).resolve()
    if args.clean and build.exists():
        shutil.rmtree(build)

    print()
    print(paint.bold(paint.cyan("dryc / complete test suite")))
    print(paint.faint(f"  source   {ROOT}"))
    print(paint.faint(f"  build    {build}"))
    print(paint.faint(f"  config   {args.config}"))
    print()

    configure = [
        "cmake", "-S", str(ROOT), "-B", str(build),
        f"-DCMAKE_BUILD_TYPE={args.config}",
        "-DBUILD_TESTING=ON",
        "-DDRYC_WARNINGS_AS_ERRORS=ON",
        f"-DDRYC_REQUIRE_CLANG={'ON' if args.require_clang else 'OFF'}",
    ]
    if args.generator:
        configure += ["-G", args.generator]
    configure += args.cmake_arg

    started = time.perf_counter()
    result = run(configure, capture=True)
    configure_elapsed = time.perf_counter() - started
    if result.returncode != 0:
        print(f"  {paint.red('✗')} {paint.bold('configure'):<42} {paint.red(f'{configure_elapsed:6.2f}s')}")
        print(result.stdout or "")
        return result.returncode
    print(f"  {paint.green('✓')} {paint.bold('configure'):<42} {paint.faint(f'{configure_elapsed:6.2f}s')}")

    build_cmd = ["cmake", "--build", str(build), "--config", args.config, "--parallel", str(args.jobs)]
    started = time.perf_counter()
    result = run(build_cmd, capture=True)
    build_elapsed = time.perf_counter() - started
    if result.returncode != 0:
        print(f"  {paint.red('✗')} {paint.bold('build'):<42} {paint.red(f'{build_elapsed:6.2f}s')}")
        print(result.stdout or "")
        return result.returncode
    print(f"  {paint.green('✓')} {paint.bold('build'):<42} {paint.faint(f'{build_elapsed:6.2f}s')}")

    listing = run(
        ["ctest", "--test-dir", str(build), "-C", args.config, "--show-only=json-v1"],
        capture=True,
    )
    if listing.returncode != 0:
        print(paint.red("✗ CTest discovery failed"))
        print(listing.stdout or "")
        return listing.returncode
    payload = json.loads(listing.stdout or "{}")
    tests = list(payload.get("tests", []))
    if args.match:
        wanted = re.compile(args.match)
        tests = [test for test in tests if wanted.search(str(test["name"]))]
    if args.exclude:
        blocked = re.compile(args.exclude)
        tests = [test for test in tests if not blocked.search(str(test["name"]))]
    if not tests:
        print(paint.yellow("! no tests selected"))
        return 2

    print()
    print(paint.bold(f"run {len(tests)} tests"))
    suite_start = time.perf_counter()
    failures: list[tuple[str, str]] = []
    directly_supported = {"WORKING_DIRECTORY", "TIMEOUT", "ENVIRONMENT"}
    for index, test in enumerate(tests, 1):
        name = str(test["name"])
        properties = {str(item["name"]): item.get("value") for item in test.get("properties", [])}
        unsupported = set(properties) - directly_supported
        started = time.perf_counter()
        if unsupported:
            # CTest remains the semantic authority for advanced properties such
            # as fixtures/WILL_FAIL/skip rules.  The ordinary dryc suite uses
            # resolved direct commands; unfamiliar semantics fail over to CTest.
            completed = run([
                "ctest", "--test-dir", str(build), "-C", args.config,
                "--output-on-failure", "-R", f"^{re.escape(name)}$",
            ], capture=True)
        else:
            command = [str(value) for value in test.get("command", [])]
            if not command:
                completed = subprocess.CompletedProcess(command, 2, "CTest manifest contained no command")
            else:
                cwd = Path(str(properties.get("WORKING_DIRECTORY") or build))
                env = os.environ.copy()
                environment = properties.get("ENVIRONMENT")
                if isinstance(environment, list):
                    for assignment in environment:
                        key, separator, value = str(assignment).partition("=")
                        if separator: env[key] = value
                timeout_value = properties.get("TIMEOUT")
                timeout = float(timeout_value) if timeout_value not in (None, "") else None
                try:
                    completed = subprocess.run(
                        command, cwd=cwd, env=env, text=True, encoding="utf-8", errors="replace",
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
                    )
                except subprocess.TimeoutExpired as exc:
                    output = (exc.stdout or "") + f"\nrunner timeout after {timeout}s\n"
                    completed = subprocess.CompletedProcess(command, 124, output)
        elapsed = time.perf_counter() - started
        prefix = paint.faint(f"{index:>2}/{len(tests)}")
        if completed.returncode == 0:
            print(f"  {prefix}  {paint.green('✓')} {name:<42} {paint.faint(f'{elapsed:6.2f}s')}")
            if args.verbose and completed.stdout:
                print(completed.stdout.rstrip())
        else:
            print(f"  {prefix}  {paint.red('✗')} {name:<42} {paint.red(f'{elapsed:6.2f}s')}")
            failures.append((name, completed.stdout or ""))

    elapsed = time.perf_counter() - suite_start
    print()
    if failures:
        print(paint.red(paint.bold(f"FAILED · {len(failures)}/{len(tests)} tests")), paint.faint(f"· {elapsed:.2f}s"))
        for name, output in failures:
            print()
            print(paint.red(paint.bold(name)))
            print(output.rstrip())
        return 1

    print(paint.green(paint.bold(f"PASS · {len(tests)}/{len(tests)} tests")), paint.faint(f"· {elapsed:.2f}s"))
    print(paint.faint("memory RSS, crash recovery, transaction safety, incremental oracle, CLI, portability, and native gates are all CTest-owned"))
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
