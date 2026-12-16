"""Read-only parsing of Linux procfs process metadata, fds and cgroups."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from procscope.errors import InputError, ProcessNotFound
from procscope.textutil import ProcRoot, read_bytes, read_link_text, read_text

STATE_NAMES = {
    "R": "running",
    "S": "sleeping",
    "D": "disk-sleep",
    "Z": "zombie",
    "T": "stopped",
    "t": "tracing-stop",
    "X": "dead",
    "x": "dead",
    "K": "wakekill",
    "W": "waking",
    "P": "parked",
    "I": "idle",
}

PROCESS_FIELDS = (
    "pid",
    "ppid",
    "name",
    "command",
    "cmdline",
    "state",
    "state_name",
    "uid",
    "gid",
    "threads",
    "rss_kb",
    "vsize_kb",
    "start_time",
    "exe",
    "cwd",
    "cgroup",
    "fd_count",
)


def parse_stat(text: str) -> Dict[str, Any]:
    open_index = text.find("(")
    close_index = text.rfind(")")
    if open_index == -1 or close_index <= open_index:
        raise ValueError("stat has no comm field")
    comm = text[open_index + 1 : close_index]
    rest = text[close_index + 1 :].split()
    if len(rest) < 22:
        raise ValueError("stat has too few fields")
    state = rest[0]
    ppid = int(rest[1])
    threads = int(rest[17])
    start_time = int(rest[19])
    vsize = int(rest[20])
    rss_pages = int(rest[21])
    return {
        "comm": comm,
        "state": state,
        "ppid": ppid,
        "threads": threads,
        "start_time": start_time,
        "vsize_bytes": vsize,
        "rss_pages": rss_pages,
    }


def parse_status(text: str) -> Dict[str, str]:
    values: Dict[str, str] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        values[key.strip()] = value.strip()
    return values


def _status_int(values: Dict[str, str], key: str) -> Optional[int]:
    raw = values.get(key)
    if raw is None:
        return None
    parts = raw.split()
    if not parts:
        return None
    try:
        return int(parts[0], 10)
    except ValueError:
        return None


def _status_kb(values: Dict[str, str], key: str) -> Optional[int]:
    raw = values.get(key)
    if raw is None:
        return None
    parts = raw.split()
    if not parts:
        return None
    try:
        return int(parts[0], 10)
    except ValueError:
        return None


def parse_uids(values: Dict[str, str], key: str) -> Tuple[Optional[int], Optional[int]]:
    raw = values.get(key)
    if raw is None:
        return None, None
    parts = raw.split()
    try:
        real = int(parts[0], 10)
    except (IndexError, ValueError):
        real = None
    try:
        effective = int(parts[1], 10)
    except (IndexError, ValueError):
        effective = real
    return real, effective


def parse_cgroup(text: str) -> Optional[str]:
    entries: List[Tuple[str, str, str]] = []
    for line in text.splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        entries.append((parts[0], parts[1], parts[2]))
    if not entries:
        return None
    for hierarchy, controllers, path in entries:
        if hierarchy == "0" and controllers == "":
            return path or "/"
    return entries[0][2] or "/"


def read_cmdline(pid_dir: Any) -> Optional[List[str]]:
    raw = read_bytes(pid_dir / "cmdline")
    if raw is None:
        return None
    parts = raw.split(b"\0")
    while parts and parts[-1] == b"":
        parts.pop()
    return [part.decode("utf-8", "replace") for part in parts]


def classify_fd_target(target: str) -> Tuple[str, Optional[int]]:
    if target.startswith("socket:[") and target.endswith("]"):
        inner = target[len("socket:[") : -1]
        if inner.isdigit():
            return "socket", int(inner, 10)
    if target.startswith("pipe:["):
        return "pipe", None
    if target.startswith("anon_inode:"):
        return "anon", None
    return "file", None


def read_fds(pid_dir: Any) -> Optional[List[Dict[str, Any]]]:
    fd_dir = pid_dir / "fd"
    try:
        names = list(fd_dir.iterdir())
    except OSError:
        return None
    entries: List[Dict[str, Any]] = []
    for entry in names:
        if not entry.name.isdigit():
            continue
        target = read_link_text(entry)
        if target is None:
            continue
        kind, inode = classify_fd_target(target)
        fd = int(entry.name, 10)
        entries.append(
            {
                "fd": fd,
                "target": target,
                "kind": kind,
                "socket_inode": inode,
            }
        )
    entries.sort(key=lambda item: item["fd"])
    return entries


def load_process(proc: ProcRoot, pid: int) -> Dict[str, Any]:
    pid_dir = proc.pid_dir(pid)
    if not pid_dir.is_dir():
        raise ProcessNotFound("process {} not found".format(pid))
    stat_text = read_text(pid_dir / "stat")
    if stat_text is None:
        raise InputError("cannot read process {}: stat unavailable".format(pid))
    try:
        stat_fields = parse_stat(stat_text)
    except ValueError as exc:
        raise InputError("cannot read process {}: {}".format(pid, exc)) from None
    status_text = read_text(pid_dir / "status")
    status = parse_status(status_text) if status_text is not None else {}
    comm_text = read_text(pid_dir / "comm")
    comm = (comm_text or "").strip() or stat_fields["comm"]
    name = status.get("Name") or comm
    cmdline = read_cmdline(pid_dir)
    if cmdline is None:
        cmdline = []
    command = " ".join(cmdline) if cmdline else "[{}]".format(name)
    uid, _effective_uid = parse_uids(status, "Uid")
    gid, _effective_gid = parse_uids(status, "Gid")
    threads = stat_fields["threads"]
    if threads == 0:
        threads = _status_int(status, "Threads") or 0
    rss_kb = _status_kb(status, "VmRSS")
    vsize_kb = _status_kb(status, "VmSize")
    if vsize_kb is None and stat_fields["vsize_bytes"]:
        vsize_kb = stat_fields["vsize_bytes"] // 1024
    cgroup_text = read_text(pid_dir / "cgroup")
    cgroup = parse_cgroup(cgroup_text) if cgroup_text is not None else None
    fds = read_fds(pid_dir)
    state = stat_fields["state"]
    return {
        "pid": pid,
        "ppid": stat_fields["ppid"],
        "name": name,
        "command": command,
        "cmdline": cmdline,
        "state": state,
        "state_name": STATE_NAMES.get(state, "unknown"),
        "uid": uid,
        "gid": gid,
        "threads": threads,
        "rss_kb": rss_kb,
        "vsize_kb": vsize_kb,
        "start_time": stat_fields["start_time"],
        "exe": read_link_text(pid_dir / "exe"),
        "cwd": read_link_text(pid_dir / "cwd"),
        "cgroup": cgroup,
        "fd_count": len(fds) if fds is not None else None,
    }


def list_pids(proc: ProcRoot) -> List[int]:
    pids: List[int] = []
    try:
        entries = list(proc.path.iterdir())
    except OSError as exc:
        raise InputError(
            "cannot list proc root {}: {}".format(proc.label, exc.strerror or str(exc))
        ) from None
    for entry in entries:
        if entry.name.isdigit() and entry.is_dir():
            pids.append(int(entry.name, 10))
    pids.sort()
    return pids


def list_processes(proc: ProcRoot) -> List[Dict[str, Any]]:
    processes: List[Dict[str, Any]] = []
    for pid in list_pids(proc):
        try:
            processes.append(load_process(proc, pid))
        except (ProcessNotFound, InputError):
            continue
    processes.sort(key=lambda item: item["pid"])
    return processes


def build_forest(
    processes: List[Dict[str, Any]], root_pid: Optional[int] = None
) -> List[Dict[str, Any]]:
    """Return process dicts extended with nested ``children`` lists."""
    by_pid: Dict[int, Dict[str, Any]] = {}
    order = sorted(processes, key=lambda item: item["pid"])
    for process in order:
        node = dict(process)
        node["children"] = []
        by_pid[process["pid"]] = node
    roots: List[Dict[str, Any]] = []
    for node in by_pid.values():
        parent = by_pid.get(node["ppid"])
        if parent is not None and parent is not node:
            parent["children"].append(node)
        else:
            roots.append(node)
    for node in by_pid.values():
        node["children"].sort(key=lambda item: item["pid"])
    roots.sort(key=lambda item: item["pid"])
    if root_pid is None:
        return roots
    target = by_pid.get(root_pid)
    if target is None:
        raise ProcessNotFound("process {} not found".format(root_pid))
    return [target]


def count_forest(forest: List[Dict[str, Any]]) -> int:
    total = 0
    for node in forest:
        total += 1 + count_forest(node["children"])
    return total


def group_cgroups(processes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    groups: Dict[Optional[str], List[int]] = {}
    for process in processes:
        groups.setdefault(process["cgroup"], []).append(process["pid"])
    ordered = sorted(groups.items(), key=lambda pair: (pair[0] is None, pair[0] or ""))
    return [
        {
            "path": path,
            "count": len(pids),
            "pids": sorted(pids),
        }
        for path, pids in ordered
    ]


def find_process(processes: List[Dict[str, Any]], pid: int) -> Optional[Dict[str, Any]]:
    for process in processes:
        if process["pid"] == pid:
            return process
    return None
