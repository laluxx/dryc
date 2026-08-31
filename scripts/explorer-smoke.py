#!/usr/bin/env python3
import os
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

if len(sys.argv) != 2:
    raise SystemExit('usage: explorer-smoke.py <dryc>')

dryc = str(Path(sys.argv[1]).resolve())
source_root = Path(__file__).resolve().parents[1]
fixture = source_root / 'benchmarks' / 'fixtures' / 'type2-positive'


def drain_pty(fd: int, output: bytearray) -> None:
    """Drain bytes written just before child exit; PTYs commonly signal EIO at EOF."""
    while True:
        ready, _, _ = select.select([fd], [], [], 0)
        if not ready:
            return
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            return
        if not chunk:
            return
        output.extend(chunk)


def capture_tty(args: list[str]) -> bytes:
    pid, fd = pty.fork()
    if pid == 0:
        os.environ['TERM'] = 'xterm-256color'
        os.environ['COLORTERM'] = 'truecolor'
        os.environ.pop('NO_COLOR', None)
        os.execv(dryc, [dryc, *args])
    output = bytearray()
    deadline = time.monotonic() + 5.0
    status = None
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.05)
            if ready:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    chunk = b''
                if chunk:
                    output.extend(chunk)
                else:
                    _, status = os.waitpid(pid, 0)
                    break
            if status is not None:
                break
            waited, raw = os.waitpid(pid, os.WNOHANG)
            if waited == pid:
                status = raw
                break
        if status is None:
            os.kill(pid, 9)
            _, status = os.waitpid(pid, 0)
            raise AssertionError(f'TTY command hung: {args!r}')
        drain_pty(fd, output)
    finally:
        os.close(fd)
    code = os.waitstatus_to_exitcode(status)
    if code != 0:
        raise AssertionError(f'TTY command {args!r} exited {code}: {output[-1000:]!r}')
    return bytes(output)

def run_pty(project: Path, mode: str, search: bool = False) -> bytes:
    pid, fd = pty.fork()
    if pid == 0:
        os.environ['TERM'] = 'xterm-256color'
        os.environ['COLORTERM'] = 'truecolor'
        os.execv(dryc, [dryc, 'explore', str(project), '--ui', mode,
                         '--color', 'always', '--unicode', 'always', '--limit', '6'])

    output = bytearray()
    sent_quit = False
    deadline = time.monotonic() + 5.0
    status = None
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.05)
            if ready:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    chunk = b''
                if chunk:
                    output.extend(chunk)
                    if not sent_quit and b'FINDINGS' in output:
                        os.write(fd, b'/zzzz\rq' if search else b'q')
                        sent_quit = True
                else:
                    break
            waited, raw = os.waitpid(pid, os.WNOHANG)
            if waited == pid:
                status = raw
                break
        if status is None:
            if not sent_quit:
                os.write(fd, b'q')
            for _ in range(20):
                waited, raw = os.waitpid(pid, os.WNOHANG)
                if waited == pid:
                    status = raw
                    break
                time.sleep(0.05)
        if status is None:
            os.kill(pid, 9)
            _, status = os.waitpid(pid, 0)
            raise AssertionError(f'explorer {mode} hung')
        drain_pty(fd, output)
    finally:
        os.close(fd)

    code = os.waitstatus_to_exitcode(status)
    if code != 0:
        raise AssertionError(f'explorer {mode} exited {code}: {output[-1000:]!r}')
    return bytes(output)


tty_help = capture_tty(['--help'])
assert b'workflow' in tty_help and b'CORE WORKFLOW' in tty_help
assert b'\x1b[38;2;' in tty_help
assert b'\x1b[?1049h' not in tty_help

plain_help = subprocess.run([dryc, '--help'], check=True, capture_output=True).stdout
assert b'\x1b[' not in plain_help

with tempfile.TemporaryDirectory(prefix='dryc-explorer-') as tmp:
    project = Path(tmp)
    shutil.copytree(fixture, project, dirs_exist_ok=True)
    subprocess.run([dryc, 'scan', str(project), '--backend', 'lexical', '--no-cache', '--quiet'],
                   check=True, stdout=subprocess.DEVNULL)

    inline = run_pty(project, 'inline', search=True)
    assert b'project explorer' in inline
    assert b'\x1b[?25l' in inline and b'\x1b[?25h' in inline
    assert b'\x1b[?1049h' not in inline
    assert b'dryc explorer closed' in inline
    assert b'NO MATCH' in inline

    alternate = run_pty(project, 'alternate')
    assert b'project explorer' in alternate
    assert b'\x1b[?1049h' in alternate and b'\x1b[?1049l' in alternate
    assert b'\x1b[?25l' in alternate and b'\x1b[?25h' in alternate

print('dryc explorer smoke: ok')
