"""Parse /proc/net/* socket tables and attribute inodes to processes."""

from __future__ import annotations

import socket
from typing import Any, Dict, List, Optional, Set, Tuple

from procscope.procfs import read_fds
from procscope.textutil import ProcRoot, read_text

INET_FILES = (
    ("tcp", "tcp", 4),
    ("tcp6", "tcp6", 6),
    ("udp", "udp", 4),
    ("udp6", "udp6", 6),
)

PROTOCOLS = ("all", "tcp", "tcp6", "udp", "udp6", "unix")

TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
    "0C": "NEW_SYN_RECV",
}


def decode_ipv4(hex_text: str) -> str:
    raw = bytes.fromhex(hex_text)
    if len(raw) != 4:
        raise ValueError("IPv4 address must have 8 hex characters")
    return socket.inet_ntop(socket.AF_INET, raw[::-1])


def decode_ipv6(hex_text: str) -> str:
    raw = bytes.fromhex(hex_text)
    if len(raw) != 16:
        raise ValueError("IPv6 address must have 32 hex characters")
    ordered = b"".join(raw[index : index + 4][::-1] for index in (0, 4, 8, 12))
    return socket.inet_ntop(socket.AF_INET6, ordered)


def decode_endpoint(token: str, family: int) -> Tuple[str, int]:
    address_hex, port_hex = token.split(":", 1)
    if family == 4:
        host = decode_ipv4(address_hex)
    else:
        host = decode_ipv6(address_hex)
    port = int(port_hex, 16)
    if family == 6:
        return "[{}]:{}".format(host, port), port
    return "{}:{}".format(host, port), port


def map_state(protocol: str, raw_state: str) -> str:
    code = raw_state.upper()
    if protocol.startswith("udp") and code == "07":
        return "UNCONN"
    return TCP_STATES.get(code, code)


def _parse_inet(root: ProcRoot, filename: str, protocol: str, family: int) -> List[Dict[str, Any]]:
    text = read_text(root.path / "net" / filename)
    if text is None:
        return []
    sockets: List[Dict[str, Any]] = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10:
            continue
        try:
            local, _local_port = decode_endpoint(fields[1], family)
            remote, _remote_port = decode_endpoint(fields[2], family)
            state = map_state(protocol, fields[3])
            uid = int(fields[7], 10)
            inode = int(fields[9], 10)
        except ValueError:
            continue
        if inode <= 0:
            continue
        sockets.append(
            {
                "protocol": protocol,
                "local": local,
                "remote": remote,
                "state": state,
                "uid": uid,
                "inode": inode,
                "owners": [],
            }
        )
    return sockets


def _parse_unix(root: ProcRoot) -> List[Dict[str, Any]]:
    text = read_text(root.path / "net" / "unix")
    if text is None:
        return []
    sockets: List[Dict[str, Any]] = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 7:
            continue
        try:
            state = fields[5]
            inode = int(fields[6], 10)
        except ValueError:
            continue
        if inode <= 0:
            continue
        path = fields[7] if len(fields) >= 8 else None
        sockets.append(
            {
                "protocol": "unix",
                "local": path,
                "remote": None,
                "state": state,
                "uid": None,
                "inode": inode,
                "owners": [],
            }
        )
    return sockets


def read_sockets(root: ProcRoot) -> List[Dict[str, Any]]:
    sockets: List[Dict[str, Any]] = []
    for filename, protocol, family in INET_FILES:
        sockets.extend(_parse_inet(root, filename, protocol, family))
    sockets.extend(_parse_unix(root))
    sockets.sort(
        key=lambda item: (
            item["protocol"],
            item["local"] or "",
            item["remote"] or "",
            item["inode"],
        )
    )
    return sockets


def attribute_sockets(
    root: ProcRoot,
    sockets: List[Dict[str, Any]],
    processes: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Attach owning pids to sockets by matching fd ``socket:[inode]`` targets."""
    owners: Dict[int, Dict[int, Dict[str, Any]]] = {}
    for process in processes:
        pid = process["pid"]
        fds = read_fds(root.pid_dir(pid))
        if not fds:
            continue
        for entry in fds:
            inode = entry["socket_inode"]
            if inode is None:
                continue
            owners.setdefault(inode, {})[pid] = {
                "pid": pid,
                "name": process["name"],
                "command": process["command"],
            }
    result: List[Dict[str, Any]] = []
    for entry in sockets:
        inode = entry["inode"]
        attached = dict(entry)
        attached["owners"] = sorted(owners.get(inode, {}).values(), key=lambda item: item["pid"])
        result.append(attached)
    return result


def filter_sockets(
    sockets: List[Dict[str, Any]],
    protocol: str = "all",
    pid: Optional[int] = None,
) -> List[Dict[str, Any]]:
    selected: List[Dict[str, Any]] = []
    for entry in sockets:
        if protocol != "all" and entry["protocol"] != protocol:
            continue
        if pid is not None and not any(owner["pid"] == pid for owner in entry["owners"]):
            continue
        selected.append(entry)
    return selected


def socket_inodes_for_pid(
    root: ProcRoot, pid: int
) -> Tuple[Optional[List[Dict[str, Any]]], Set[int]]:
    fds = read_fds(root.pid_dir(pid))
    inodes: Set[int] = set()
    if fds is not None:
        for entry in fds:
            if entry["socket_inode"] is not None:
                inodes.add(entry["socket_inode"])
    return fds, inodes
