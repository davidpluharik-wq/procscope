"""Shared helpers for procscope tests: synthetic proc roots and CLI runners."""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, List, Tuple

ROOT = Path(__file__).resolve().parent.parent


def run_tool(*args: str, timeout: float = 25.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return run_tool("-m", "procscope", *args)


def invoke_cli(*args: str) -> Tuple[int, str, str]:
    from procscope.cli import main

    stdout = io.StringIO()
    stderr = io.StringIO()
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(list(args))
    except SystemExit as exc:
        code = int(exc.code or 0)
    return code, stdout.getvalue(), stderr.getvalue()


class TempDirTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory(prefix="procscope-test-")
        self.addCleanup(self._temp.cleanup)
        self.tmp = Path(self._temp.name)


def _symlink(path: Path, target: str) -> None:
    if path.is_symlink() or path.exists():
        path.unlink()
    os.symlink(target, str(path))


def stat_line(
    pid: int,
    comm: str,
    state: str = "S",
    ppid: int = 0,
    threads: int = 1,
    start_time: int = 100,
    vsize_bytes: int = 0,
    rss_pages: int = 0,
) -> str:
    fields = ["0"] * 50
    fields[0] = state
    fields[1] = str(ppid)
    fields[17] = str(threads)
    fields[19] = str(start_time)
    fields[20] = str(vsize_bytes)
    fields[21] = str(rss_pages)
    return "{} ({}) {}\n".format(pid, comm, " ".join(fields))


def add_process(root: Path, pid: int, **options: Any) -> Path:
    """Write a small synthetic proc directory with sensible defaults."""
    pid_dir = root / str(pid)
    pid_dir.mkdir(parents=True, exist_ok=True)
    ppid = options.get("ppid", 0)
    name = options.get("name", "worker")
    comm = options.get("comm", name)
    state = options.get("state", "S")
    uid = options.get("uid", 1000)
    gid = options.get("gid", uid)
    threads = options.get("threads", 1)
    rss_kb = options.get("rss_kb", 4096)
    vsize_kb = options.get("vsize_kb", 20480)
    start_time = options.get("start_time", 100)
    cgroup = options.get("cgroup", "/system.slice/demo.service")
    exe = options.get("exe", "/usr/bin/worker")
    cwd = options.get("cwd", "/")
    vsize_bytes = vsize_kb * 1024 if vsize_kb is not None else 0
    rss_pages = rss_kb // 4 if rss_kb is not None else 0
    stat_text = options.get(
        "stat_text",
        stat_line(
            pid,
            comm,
            state=state,
            ppid=ppid,
            threads=threads,
            start_time=start_time,
            vsize_bytes=vsize_bytes,
            rss_pages=rss_pages,
        ),
    )
    (pid_dir / "stat").write_text(stat_text, encoding="utf-8")
    status_lines = options.get("status_lines")
    if status_lines is None:
        status_lines = [
            "Name:\t{}".format(name),
            "State:\t{}".format(state),
            "Pid:\t{}".format(pid),
            "PPid:\t{}".format(ppid),
            "Uid:\t{0}\t{0}\t{0}\t{0}".format(uid),
            "Gid:\t{0}\t{0}\t{0}\t{0}".format(gid),
            "Threads:\t{}".format(threads),
        ]
        if vsize_kb is not None:
            status_lines.append("VmSize:\t{:>8} kB".format(vsize_kb))
        if rss_kb is not None:
            status_lines.append("VmRSS:\t{:>8} kB".format(rss_kb))
    if options.get("write_status", True):
        (pid_dir / "status").write_text("\n".join(status_lines) + "\n", encoding="utf-8")
    (pid_dir / "comm").write_text(comm + "\n", encoding="utf-8")
    if "cmdline_bytes" in options:
        (pid_dir / "cmdline").write_bytes(options["cmdline_bytes"])
    else:
        arguments = options.get("cmdline", [name])
        if arguments:
            payload = b"\0".join(argument.encode("utf-8") for argument in arguments) + b"\0"
        else:
            payload = b""
        (pid_dir / "cmdline").write_bytes(payload)
    if cgroup is not None:
        (pid_dir / "cgroup").write_text("0::{}\n".format(cgroup), encoding="utf-8")
    elif (pid_dir / "cgroup").exists():
        (pid_dir / "cgroup").unlink()
    if exe is not None:
        _symlink(pid_dir / "exe", exe)
    if cwd is not None:
        _symlink(pid_dir / "cwd", cwd)
    if options.get("create_fd_dir", True):
        fd_dir = pid_dir / "fd"
        fd_dir.mkdir(exist_ok=True)
        fds: List[Tuple[int, str]] = options.get("fds", [])
        for fd, target in fds:
            _symlink(fd_dir / str(fd), target)
    return pid_dir


def write_net(root: Path, name: str, text: str) -> Path:
    net = root / "net"
    net.mkdir(parents=True, exist_ok=True)
    path = net / name
    path.write_text(text, encoding="utf-8")
    return path
