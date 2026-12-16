"""Deterministic text rendering for procscope views."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence


def _plural(count: int, word: str) -> str:
    if count == 1:
        return "1 {}".format(word)
    if word == "process":
        return "{} processes".format(count)
    return "{} {}s".format(count, word)


def _display(value: Optional[Any]) -> str:
    if value is None:
        return "-"
    return str(value)


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]], right: Sequence[int] = ()) -> str:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            if len(cell) > widths[index]:
                widths[index] = len(cell)
    right_columns = set(right)
    lines: List[str] = []
    for cells in [list(headers)] + [list(row) for row in rows]:
        parts: List[str] = []
        for index, cell in enumerate(cells):
            if index in right_columns:
                parts.append(cell.rjust(widths[index]))
            else:
                parts.append(cell.ljust(widths[index]))
        lines.append("  ".join(parts).rstrip())
    return "\n".join(lines)


def render_processes(processes: List[Dict[str, Any]]) -> str:
    if not processes:
        return "no processes\n"
    rows = [
        [
            str(process["pid"]),
            str(process["ppid"]),
            _display(process["uid"]),
            process["state_name"],
            str(process["threads"]),
            _display(process["rss_kb"]),
            process["command"],
        ]
        for process in processes
    ]
    table = _table(
        ["pid", "ppid", "uid", "state", "threads", "rss_kb", "command"],
        rows,
        right=(0, 1, 2, 4, 5),
    )
    return "{}\n\n{}\n".format(table, _plural(len(processes), "process"))


def _tree_lines(forest: List[Dict[str, Any]], depth: int, lines: List[str]) -> None:
    for node in forest:
        lines.append(
            "{}{} {} ({})".format("  " * depth, node["pid"], node["command"], node["state_name"])
        )
        _tree_lines(node["children"], depth + 1, lines)


def render_tree(forest: List[Dict[str, Any]]) -> str:
    if not forest:
        return "no processes\n"
    lines: List[str] = []
    _tree_lines(forest, 0, lines)
    count = 0

    def _visit(nodes: List[Dict[str, Any]]) -> None:
        nonlocal count
        for node in nodes:
            count += 1
            _visit(node["children"])

    _visit(forest)
    return "{}\n\n{}\n".format("\n".join(lines), _plural(count, "process"))


def render_cgroups(groups: List[Dict[str, Any]]) -> str:
    if not groups:
        return "no cgroups\n"
    rows = [
        [
            "(unknown)" if group["path"] is None else group["path"],
            str(group["count"]),
            ", ".join(str(pid) for pid in group["pids"]),
        ]
        for group in groups
    ]
    table = _table(["cgroup", "count", "pids"], rows, right=(1,))
    return "{}\n\n{}\n".format(table, _plural(len(groups), "cgroup"))


def _owners_text(owners: List[Dict[str, Any]]) -> str:
    if not owners:
        return "-"
    return ", ".join("{}:{}".format(owner["pid"], owner["name"]) for owner in owners)


def render_sockets(sockets: List[Dict[str, Any]]) -> str:
    if not sockets:
        return "no sockets\n"
    rows = [
        [
            socket["protocol"],
            _display(socket["local"]),
            _display(socket["remote"]),
            socket["state"],
            _display(socket["uid"]),
            str(socket["inode"]),
            _owners_text(socket["owners"]),
        ]
        for socket in sockets
    ]
    table = _table(
        ["protocol", "local", "remote", "state", "uid", "inode", "owners"],
        rows,
        right=(4, 5),
    )
    attributed = sum(1 for socket in sockets if socket["owners"])
    return "{}\n\n{} ({} attributed)\n".format(table, _plural(len(sockets), "socket"), attributed)


def render_fds(fds: List[Dict[str, Any]]) -> str:
    if not fds:
        return "no file descriptors\n"
    rows = [[str(entry["fd"]), entry["kind"], entry["target"]] for entry in fds]
    table = _table(["fd", "kind", "target"], rows, right=(0,))
    return "{}\n\n{}\n".format(table, _plural(len(fds), "file descriptor"))


def render_stats(stats: Dict[str, Any]) -> str:
    return (
        "processes: {}\ncgroups: {}\nsockets: {}\nattached sockets: {}\nthreads: {}\nrss kb: {}\n"
    ).format(
        stats["processes"],
        stats["cgroups"],
        stats["sockets"],
        stats["attached_sockets"],
        stats["threads"],
        stats["rss_kb"],
    )


def render_snapshot(snapshot: Dict[str, Any]) -> str:
    sections = [
        "== stats ==\n" + render_stats(snapshot["stats"]),
        "== processes ==\n" + render_processes(snapshot["processes"]),
        "== forest ==\n" + render_tree(snapshot["forest"]),
        "== cgroups ==\n" + render_cgroups(snapshot["cgroups"]),
        "== sockets ==\n" + render_sockets(snapshot["sockets"]),
    ]
    return "\n".join(sections)
