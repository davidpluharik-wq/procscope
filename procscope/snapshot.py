"""Assemble read-only process, cgroup and socket snapshots."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from procscope.procfs import build_forest, group_cgroups, list_processes
from procscope.sockets import attribute_sockets, read_sockets
from procscope.textutil import ProcRoot


def summarize(
    processes: List[Dict[str, Any]],
    cgroups: List[Dict[str, Any]],
    sockets: List[Dict[str, Any]],
) -> Dict[str, int]:
    return {
        "processes": len(processes),
        "cgroups": len(cgroups),
        "sockets": len(sockets),
        "attached_sockets": sum(1 for entry in sockets if entry["owners"]),
        "threads": sum(process["threads"] for process in processes),
        "rss_kb": sum(process["rss_kb"] for process in processes if process["rss_kb"] is not None),
    }


def collect(
    root: ProcRoot,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return ``(processes, cgroups, sockets)`` for one proc root."""
    processes = list_processes(root)
    cgroups = group_cgroups(processes)
    sockets = attribute_sockets(root, read_sockets(root), processes)
    return processes, cgroups, sockets


def build_snapshot(root: ProcRoot, root_pid: Optional[int] = None) -> Dict[str, Any]:
    processes, cgroups, sockets = collect(root)
    forest = build_forest(processes, root_pid)
    stats = summarize(processes, cgroups, sockets)
    return {
        "proc_root": root.label,
        "stats": stats,
        "processes": processes,
        "forest": forest,
        "cgroups": cgroups,
        "sockets": sockets,
    }
