#!/usr/bin/env python3
"""Generate the synthetic procscope example proc tree.

Usage:
    python tools/make_demo.py           # write examples/proc
    python tools/make_demo.py --check   # verify examples/proc without writing
"""

from __future__ import annotations

import argparse
import os
import socket
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from procscope.procfs import STATE_NAMES  # noqa: E402

DEFAULT_OUT = ROOT / "examples" / "proc"

PROCESSES: List[Dict[str, Any]] = [
    {
        "pid": 1,
        "ppid": 0,
        "name": "systemd",
        "comm": "systemd",
        "cmdline": ["/sbin/init"],
        "state": "S",
        "uid": 0,
        "gid": 0,
        "threads": 1,
        "rss_kb": 10240,
        "vsize_kb": 167936,
        "start_time": 10,
        "cgroup": "/init.scope",
        "exe": "/usr/lib/systemd/systemd",
        "cwd": "/",
        "fds": [
            (0, "/dev/null"),
            (1, "/dev/null"),
            (2, "/dev/null"),
            (3, "socket:[1001]"),
        ],
    },
    {
        "pid": 2,
        "ppid": 0,
        "name": "kthreadd",
        "comm": "kthreadd",
        "cmdline": [],
        "state": "S",
        "uid": 0,
        "gid": 0,
        "threads": 1,
        "rss_kb": None,
        "vsize_kb": None,
        "start_time": 0,
        "cgroup": "/",
        "exe": None,
        "cwd": None,
        "fds": None,
    },
    {
        "pid": 50,
        "ppid": 1,
        "name": "dnsmasq",
        "comm": "dnsmasq",
        "cmdline": ["/usr/sbin/dnsmasq", "--no-daemon"],
        "state": "S",
        "uid": 101,
        "gid": 101,
        "threads": 1,
        "rss_kb": 3072,
        "vsize_kb": 51200,
        "start_time": 200,
        "cgroup": "/system.slice/dnsmasq.service",
        "exe": "/usr/sbin/dnsmasq",
        "cwd": "/",
        "fds": [
            (0, "/dev/null"),
            (1, "/dev/null"),
            (2, "/dev/null"),
            (3, "socket:[4001]"),
            (4, "socket:[4002]"),
            (5, "socket:[4003]"),
        ],
    },
    {
        "pid": 100,
        "ppid": 1,
        "name": "sshd",
        "comm": "sshd",
        "cmdline": ["/usr/sbin/sshd", "-D"],
        "state": "S",
        "uid": 0,
        "gid": 0,
        "threads": 1,
        "rss_kb": 5120,
        "vsize_kb": 73728,
        "start_time": 300,
        "cgroup": "/system.slice/ssh.service",
        "exe": "/usr/sbin/sshd",
        "cwd": "/",
        "fds": [
            (0, "/dev/null"),
            (1, "/dev/null"),
            (2, "/dev/null"),
            (3, "socket:[2001]"),
        ],
    },
    {
        "pid": 200,
        "ppid": 100,
        "name": "sshd",
        "comm": "sshd",
        "cmdline": ["sshd: demo"],
        "state": "S",
        "uid": 1000,
        "gid": 1000,
        "threads": 1,
        "rss_kb": 4096,
        "vsize_kb": 65536,
        "start_time": 800,
        "cgroup": "/system.slice/ssh.service",
        "exe": "/usr/sbin/sshd",
        "cwd": "/home/demo",
        "fds": [
            (0, "/dev/pts/0"),
            (1, "/dev/pts/0"),
            (2, "/dev/pts/0"),
            (3, "socket:[2002]"),
        ],
    },
    {
        "pid": 300,
        "ppid": 1,
        "name": "nginx",
        "comm": "nginx",
        "cmdline": ["/usr/sbin/nginx", "-g", "daemon off;"],
        "state": "S",
        "uid": 0,
        "gid": 0,
        "threads": 1,
        "rss_kb": 6144,
        "vsize_kb": 86016,
        "start_time": 500,
        "cgroup": "/system.slice/nginx.service",
        "exe": "/usr/sbin/nginx",
        "cwd": "/",
        "fds": [
            (0, "/dev/null"),
            (1, "pipe:[7001]"),
            (2, "pipe:[7001]"),
            (3, "socket:[3001]"),
            (4, "socket:[3002]"),
        ],
    },
    {
        "pid": 301,
        "ppid": 300,
        "name": "nginx",
        "comm": "nginx",
        "cmdline": ["nginx: worker process"],
        "state": "R",
        "uid": 33,
        "gid": 33,
        "threads": 1,
        "rss_kb": 4096,
        "vsize_kb": 73728,
        "start_time": 520,
        "cgroup": "/system.slice/nginx.service",
        "exe": "/usr/sbin/nginx",
        "cwd": "/",
        "fds": [
            (0, "/dev/null"),
            (1, "pipe:[7001]"),
            (2, "pipe:[7001]"),
            (3, "socket:[3001]"),
            (4, "/var/log/nginx/access.log"),
            (5, "/var/log/nginx/error.log"),
        ],
    },
    {
        "pid": 500,
        "ppid": 2,
        "name": "kworker/0:0",
        "comm": "kworker/0:0",
        "cmdline": [],
        "state": "I",
        "uid": 0,
        "gid": 0,
        "threads": 1,
        "rss_kb": None,
        "vsize_kb": None,
        "start_time": 0,
        "cgroup": "/",
        "exe": None,
        "cwd": None,
        "fds": None,
    },
]

INET_ROWS: Dict[str, List[Tuple[str, int, str, int, str, int, int]]] = {
    "tcp": [
        ("0.0.0.0", 22, "0.0.0.0", 0, "0A", 0, 2001),
        ("10.0.0.2", 22, "10.0.0.5", 51422, "01", 1000, 2002),
        ("0.0.0.0", 80, "0.0.0.0", 0, "0A", 0, 3001),
    ],
    "tcp6": [
        ("::", 80, "::", 0, "0A", 0, 3002),
    ],
    "udp": [
        ("127.0.0.53", 53, "0.0.0.0", 0, "07", 101, 4001),
    ],
    "udp6": [
        ("::1", 53, "::", 0, "07", 101, 4002),
    ],
}

INET_HEADER = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode\n"
)

UNIX_ROWS: List[Tuple[int, str, str]] = [
    (1001, "01", "/run/systemd/notify"),
    (4003, "01", "/run/dnsmasq.sock"),
    (9000, "01", "/run/unowned.sock"),
]

UNIX_HEADER = "Num       RefCount Protocol Flags    Type St Inode Path\n"


def _stat_text(process: Dict[str, Any]) -> bytes:
    fields = ["0"] * 50
    fields[0] = process["state"]
    fields[1] = str(process["ppid"])
    fields[3] = "1"
    fields[17] = str(process["threads"])
    fields[19] = str(process["start_time"])
    if process["vsize_kb"] is not None:
        fields[20] = str(process["vsize_kb"] * 1024)
    if process["rss_kb"] is not None:
        fields[21] = str(process["rss_kb"] // 4)
    line = "{} ({}) {}".format(process["pid"], process["comm"], " ".join(fields))
    return (line + "\n").encode("utf-8")


def _status_text(process: Dict[str, Any]) -> bytes:
    uid = process["uid"]
    gid = process["gid"]
    state_name = STATE_NAMES.get(process["state"], "unknown")
    lines = [
        "Name:\t{}".format(process["name"]),
        "Umask:\t0022",
        "State:\t{} ({})".format(process["state"], state_name),
        "Tgid:\t{}".format(process["pid"]),
        "Ngid:\t0",
        "Pid:\t{}".format(process["pid"]),
        "PPid:\t{}".format(process["ppid"]),
        "TracerPid:\t0",
        "Uid:\t{0}\t{0}\t{0}\t{0}".format(uid),
        "Gid:\t{0}\t{0}\t{0}\t{0}".format(gid),
        "FDSize:\t64",
        "Threads:\t{}".format(process["threads"]),
    ]
    if process["vsize_kb"] is not None:
        lines.append("VmSize:\t{:>8} kB".format(process["vsize_kb"]))
    if process["rss_kb"] is not None:
        lines.append("VmRSS:\t{:>8} kB".format(process["rss_kb"]))
    return ("\n".join(lines) + "\n").encode("utf-8")


def _cmdline_bytes(arguments: List[str]) -> bytes:
    if not arguments:
        return b""
    return b"\0".join(argument.encode("utf-8") for argument in arguments) + b"\0"


def _encode_ipv4(address: str) -> str:
    return socket.inet_pton(socket.AF_INET, address)[::-1].hex().upper()


def _encode_ipv6(address: str) -> str:
    raw = socket.inet_pton(socket.AF_INET6, address)
    ordered = b"".join(raw[index : index + 4][::-1] for index in (0, 4, 8, 12))
    return ordered.hex().upper()


def _encode_port(port: int) -> str:
    return "{:04X}".format(port)


def _inet_text(protocol: str) -> bytes:
    family = 6 if protocol.endswith("6") else 4
    lines = [INET_HEADER]
    rows = INET_ROWS[protocol]
    for index, (local_ip, local_port, remote_ip, remote_port, state, uid, inode) in enumerate(rows):
        if family == 4:
            local = "{}:{}".format(_encode_ipv4(local_ip), _encode_port(local_port))
            remote = "{}:{}".format(_encode_ipv4(remote_ip), _encode_port(remote_port))
        else:
            local = "{}:{}".format(_encode_ipv6(local_ip), _encode_port(local_port))
            remote = "{}:{}".format(_encode_ipv6(remote_ip), _encode_port(remote_port))
        lines.append(
            "{:>4}: {} {} {} 00000000:00000000 00:00000000 00000000 {:>5}        0 "
            "{} 1 0000000000000000 100 0 0 10 0\n".format(index, local, remote, state, uid, inode)
        )
    return "".join(lines).encode("utf-8")


def _unix_text() -> bytes:
    lines = [UNIX_HEADER]
    for inode, state, path in UNIX_ROWS:
        lines.append(
            "ffff0000{:08x}: 00000002 00000000 00010000 0001 {} {} {}\n".format(
                inode, state, inode, path
            )
        )
    return "".join(lines).encode("utf-8")


def expected_tree() -> Tuple[List[str], Dict[str, Tuple[str, Any]]]:
    directories: List[str] = ["net"]
    entries: Dict[str, Tuple[str, Any]] = {}
    for name in ("tcp", "tcp6", "udp", "udp6"):
        entries["net/" + name] = ("file", _inet_text(name))
    entries["net/unix"] = ("file", _unix_text())
    for process in PROCESSES:
        base = str(process["pid"])
        directories.append(base)
        entries[base + "/stat"] = ("file", _stat_text(process))
        entries[base + "/status"] = ("file", _status_text(process))
        entries[base + "/comm"] = ("file", (process["name"] + "\n").encode("utf-8"))
        entries[base + "/cmdline"] = ("file", _cmdline_bytes(process["cmdline"]))
        entries[base + "/cgroup"] = (
            "file",
            ("0::" + process["cgroup"] + "\n").encode("utf-8"),
        )
        if process["exe"] is not None:
            entries[base + "/exe"] = ("link", process["exe"])
        if process["cwd"] is not None:
            entries[base + "/cwd"] = ("link", process["cwd"])
        if process["fds"] is not None:
            directories.append(base + "/fd")
            for fd, target in process["fds"]:
                entries["{}/fd/{}".format(base, fd)] = ("link", target)
    return sorted(directories), entries


def _ensure_dir(path: Path) -> None:
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        raise SystemExit("procscope demo: {} exists and is not a directory".format(path))
    path.mkdir(parents=True, exist_ok=True)


def write_demo(out: Path) -> int:
    directories, entries = expected_tree()
    _ensure_dir(out)
    for relative in directories:
        _ensure_dir(out / relative)
    for relative in sorted(entries):
        kind, value = entries[relative]
        target = out / relative
        if target.is_symlink() or target.is_file():
            target.unlink()
        elif target.exists():
            raise SystemExit("procscope demo: {} exists and cannot be replaced".format(target))
        if kind == "link":
            os.symlink(value, str(target))
        else:
            with open(str(target), "wb") as handle:
                handle.write(value)
    return len(entries)


def scan_tree(root: Path) -> Tuple[List[str], Dict[str, Tuple[str, Any]]]:
    directories: List[str] = []
    entries: Dict[str, Tuple[str, Any]] = {}

    def _walk(directory: Path, prefix: str) -> None:
        with os.scandir(str(directory)) as iterator:
            items = sorted(iterator, key=lambda item: item.name)
        for item in items:
            relative = item.name if not prefix else prefix + "/" + item.name
            if item.is_symlink():
                entries[relative] = ("link", os.readlink(item.path))
            elif item.is_dir(follow_symlinks=False):
                directories.append(relative)
                _walk(Path(item.path), relative)
            elif item.is_file(follow_symlinks=False):
                with open(item.path, "rb") as handle:
                    entries[relative] = ("file", handle.read())

    _walk(root, "")
    return sorted(directories), entries


def _display(path: Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def check_demo(out: Path) -> int:
    shown = _display(out)
    if not out.exists():
        print("{} does not exist; run tools/make_demo.py".format(shown))
        return 1
    if not out.is_dir():
        print("{} is not a directory; run tools/make_demo.py".format(shown))
        return 1
    expected_dirs, expected = expected_tree()
    actual_dirs, actual = scan_tree(out)
    problems: List[str] = []
    for relative in sorted(set(expected_dirs) - set(actual_dirs)):
        problems.append("missing    {}/".format(relative))
    for relative in sorted(set(actual_dirs) - set(expected_dirs)):
        problems.append("extra      {}/".format(relative))
    for relative in sorted(set(expected) | set(actual)):
        if relative not in actual:
            problems.append("missing    {}".format(relative))
        elif relative not in expected:
            problems.append("extra      {}".format(relative))
        elif actual[relative] != expected[relative]:
            actual_kind, actual_value = actual[relative]
            expected_kind, expected_value = expected[relative]
            if actual_kind == "link" and expected_kind == "link":
                detail = "link target {!r}, expected {!r}".format(actual_value, expected_value)
            elif actual_kind == "file" and expected_kind == "file":
                detail = "{} bytes, expected {} bytes".format(
                    len(actual_value), len(expected_value)
                )
            else:
                detail = "{} where {} expected".format(actual_kind, expected_kind)
            problems.append("changed    {} ({})".format(relative, detail))
    if problems:
        print("{} is out of date; run tools/make_demo.py".format(shown))
        for line in sorted(problems):
            print("  " + line)
        return 1
    print("{} is up to date ({} entries)".format(shown, len(expected)))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate the synthetic procscope example proc tree."
    )
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="proc root directory")
    parser.add_argument(
        "--check", action="store_true", help="verify the tree without writing files"
    )
    args = parser.parse_args(argv)
    out = Path(args.out)
    if args.check:
        return check_demo(out)
    count = write_demo(out)
    print("wrote {} entries to {}".format(count, out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
