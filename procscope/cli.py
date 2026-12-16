"""Command line interface for procscope."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List, Optional, Tuple

from procscope import __version__
from procscope.errors import InputError, ProcScopeError
from procscope.procfs import (
    build_forest,
    count_forest,
    group_cgroups,
    list_processes,
    read_fds,
)
from procscope.render import (
    render_cgroups,
    render_fds,
    render_processes,
    render_snapshot,
    render_sockets,
    render_stats,
    render_tree,
)
from procscope.snapshot import build_snapshot, collect, summarize
from procscope.sockets import (
    PROTOCOLS,
    attribute_sockets,
    filter_sockets,
    read_sockets,
)
from procscope.textutil import ProcRoot, validate_pid

DEFAULT_ROOT = "/proc"
COMMANDS = ("ps", "tree", "cgroups", "sockets", "fds", "stats", "snapshot")


class CliParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        sys.stderr.write("procscope: {}\n".format(message))
        raise SystemExit(2)


def _extract_json(argv: List[str]) -> Tuple[bool, List[str]]:
    json_mode = False
    cleaned: List[str] = []
    literal = False
    for token in argv:
        if token == "--" and not literal:
            literal = True
            cleaned.append(token)
            continue
        if not literal and token == "--json":
            json_mode = True
            continue
        cleaned.append(token)
    return json_mode, cleaned


def _emit_json(payload: Any) -> None:
    sys.stdout.write(json.dumps(payload, indent=2) + "\n")


def _cmd_ps(args: argparse.Namespace, json_mode: bool) -> int:
    root = ProcRoot(args.root)
    processes = list_processes(root)
    if json_mode:
        _emit_json(
            {
                "ok": True,
                "proc_root": root.label,
                "count": len(processes),
                "processes": processes,
            }
        )
    else:
        sys.stdout.write(render_processes(processes))
    return 0


def _cmd_tree(args: argparse.Namespace, json_mode: bool) -> int:
    root_pid = validate_pid(args.pid) if args.pid is not None else None
    root = ProcRoot(args.root)
    processes = list_processes(root)
    forest = build_forest(processes, root_pid)
    if json_mode:
        _emit_json(
            {
                "ok": True,
                "proc_root": root.label,
                "root_pid": root_pid,
                "count": count_forest(forest),
                "forest": forest,
            }
        )
    else:
        sys.stdout.write(render_tree(forest))
    return 0


def _cmd_cgroups(args: argparse.Namespace, json_mode: bool) -> int:
    root = ProcRoot(args.root)
    processes = list_processes(root)
    groups = group_cgroups(processes)
    if json_mode:
        _emit_json(
            {
                "ok": True,
                "proc_root": root.label,
                "count": len(groups),
                "cgroups": groups,
            }
        )
    else:
        sys.stdout.write(render_cgroups(groups))
    return 0


def _cmd_sockets(args: argparse.Namespace, json_mode: bool) -> int:
    pid = validate_pid(args.pid) if args.pid is not None else None
    root = ProcRoot(args.root)
    if pid is not None:
        root.require_pid(pid)
    processes = list_processes(root)
    sockets = attribute_sockets(root, read_sockets(root), processes)
    selected = filter_sockets(sockets, protocol=args.protocol, pid=pid)
    if json_mode:
        _emit_json(
            {
                "ok": True,
                "proc_root": root.label,
                "protocol": args.protocol,
                "pid": pid,
                "count": len(selected),
                "sockets": selected,
            }
        )
    else:
        sys.stdout.write(render_sockets(selected))
    return 0


def _cmd_fds(args: argparse.Namespace, json_mode: bool) -> int:
    pid = validate_pid(args.pid)
    root = ProcRoot(args.root)
    pid_dir = root.require_pid(pid)
    fds = read_fds(pid_dir)
    if fds is None:
        raise InputError("cannot read file descriptors for process {}".format(pid))
    if json_mode:
        _emit_json(
            {
                "ok": True,
                "proc_root": root.label,
                "pid": pid,
                "count": len(fds),
                "fds": fds,
            }
        )
    else:
        sys.stdout.write(render_fds(fds))
    return 0


def _cmd_stats(args: argparse.Namespace, json_mode: bool) -> int:
    root = ProcRoot(args.root)
    processes, cgroups, sockets = collect(root)
    stats = summarize(processes, cgroups, sockets)
    if json_mode:
        _emit_json({"ok": True, "proc_root": root.label, "stats": stats})
    else:
        sys.stdout.write(render_stats(stats))
    return 0


def _cmd_snapshot(args: argparse.Namespace, json_mode: bool) -> int:
    root = ProcRoot(args.root)
    snapshot = build_snapshot(root)
    if json_mode:
        payload: Dict[str, Any] = {"ok": True}
        payload.update(snapshot)
        _emit_json(payload)
    else:
        sys.stdout.write(render_snapshot(snapshot))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = CliParser(
        prog="procscope",
        description=(
            "Read-only Linux process-tree explorer with cgroup grouping, fd and "
            "socket attribution and deterministic text or JSON snapshots."
        ),
    )
    parser.add_argument("--version", action="version", version="procscope {}".format(__version__))
    parser.add_argument(
        "--root",
        default=DEFAULT_ROOT,
        metavar="PATH",
        help="proc filesystem root (default /proc)",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")
    common = CliParser(add_help=False)
    common.add_argument(
        "--root",
        default=argparse.SUPPRESS,
        metavar="PATH",
        help="proc filesystem root (default /proc)",
    )

    subparsers.add_parser("ps", parents=[common], help="list processes from the proc root")

    tree_parser = subparsers.add_parser(
        "tree", parents=[common], help="print the process forest, optionally rooted at one PID"
    )
    tree_parser.add_argument(
        "pid", nargs="?", default=None, metavar="PID", help="show this process and its descendants"
    )

    subparsers.add_parser("cgroups", parents=[common], help="group processes by cgroup path")

    sockets_parser = subparsers.add_parser(
        "sockets", parents=[common], help="list sockets with owning processes"
    )
    sockets_parser.add_argument(
        "--protocol",
        default="all",
        choices=PROTOCOLS,
        help="only show sockets of this protocol (default all)",
    )
    sockets_parser.add_argument(
        "--pid", default=None, metavar="PID", help="only show sockets owned by this process"
    )

    fds_parser = subparsers.add_parser(
        "fds", parents=[common], help="list open file descriptors of one process"
    )
    fds_parser.add_argument("pid", metavar="PID", help="process id")

    subparsers.add_parser("stats", parents=[common], help="show process, cgroup and socket counts")
    subparsers.add_parser(
        "snapshot", parents=[common], help="emit the complete process, cgroup and socket snapshot"
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    json_mode, cleaned = _extract_json(arguments)
    parser = build_parser()
    try:
        args = parser.parse_args(cleaned)
    except SystemExit as exc:
        return int(exc.code or 0)
    if args.command is None:
        sys.stderr.write("procscope: a command is required ({})\n".format(", ".join(COMMANDS)))
        return 2
    handlers = {
        "ps": _cmd_ps,
        "tree": _cmd_tree,
        "cgroups": _cmd_cgroups,
        "sockets": _cmd_sockets,
        "fds": _cmd_fds,
        "stats": _cmd_stats,
        "snapshot": _cmd_snapshot,
    }
    try:
        return handlers[args.command](args, json_mode)
    except ProcScopeError as exc:
        sys.stderr.write("procscope: {}\n".format(exc))
        return exc.exit_code
