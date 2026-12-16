"""Tests for deterministic text rendering."""

from __future__ import annotations

import unittest

from procscope.render import (
    render_cgroups,
    render_fds,
    render_processes,
    render_snapshot,
    render_sockets,
    render_stats,
    render_tree,
)


def process_one():
    return {
        "pid": 7,
        "ppid": 1,
        "uid": 1000,
        "state_name": "running",
        "threads": 2,
        "rss_kb": 4096,
        "command": "worker --serve",
    }


def process_two():
    return {
        "pid": 50,
        "ppid": 0,
        "uid": None,
        "state_name": "sleeping",
        "threads": 1,
        "rss_kb": None,
        "command": "[kthread]",
    }


def node(pid, command, state_name, children=None):
    return {
        "pid": pid,
        "command": command,
        "state_name": state_name,
        "children": children if children is not None else [],
    }


def forest_fixture():
    child = node(9, "child", "sleeping")
    root = node(7, "worker --serve", "running", [child])
    return [root, node(8, "[kthread]", "idle")]


def cgroups_fixture():
    return [
        {"path": "/system.slice/web.service", "count": 1, "pids": [7]},
        {"path": None, "count": 2, "pids": [10, 20]},
    ]


def socket_one():
    return {
        "protocol": "tcp",
        "local": "127.0.0.1:80",
        "remote": "0.0.0.0:0",
        "state": "LISTEN",
        "uid": 0,
        "inode": 501,
        "owners": [{"pid": 7, "name": "web", "command": "/usr/bin/web"}],
    }


def sockets_fixture():
    return [
        socket_one(),
        {
            "protocol": "unix",
            "local": None,
            "remote": None,
            "state": "01",
            "uid": None,
            "inode": 502,
            "owners": [
                {"pid": 7, "name": "web", "command": "/usr/bin/web"},
                {"pid": 8, "name": "worker", "command": "worker"},
            ],
        },
        {
            "protocol": "udp",
            "local": "127.0.0.53:53",
            "remote": "0.0.0.0:0",
            "state": "UNCONN",
            "uid": 101,
            "inode": 503,
            "owners": [],
        },
    ]


def fds_fixture():
    return [
        {"fd": 0, "kind": "file", "target": "/dev/null", "socket_inode": None},
        {"fd": 10, "kind": "socket", "target": "socket:[501]", "socket_inode": 501},
    ]


def stats_fixture():
    return {
        "processes": 3,
        "cgroups": 2,
        "sockets": 1,
        "attached_sockets": 0,
        "threads": 5,
        "rss_kb": 8192,
    }


class ProcessRenderTests(unittest.TestCase):
    def test_single_process(self):
        self.assertEqual(
            render_processes([process_one()]),
            "pid  ppid   uid  state    threads  rss_kb  command\n"
            "  7     1  1000  running        2    4096  worker --serve\n"
            "\n"
            "1 process\n",
        )

    def test_multiple_processes(self):
        self.assertEqual(
            render_processes([process_one(), process_two()]),
            "pid  ppid   uid  state     threads  rss_kb  command\n"
            "  7     1  1000  running         2    4096  worker --serve\n"
            " 50     0     -  sleeping        1       -  [kthread]\n"
            "\n"
            "2 processes\n",
        )

    def test_empty_processes(self):
        self.assertEqual(render_processes([]), "no processes\n")


class TreeRenderTests(unittest.TestCase):
    def test_nested_forest(self):
        self.assertEqual(
            render_tree(forest_fixture()),
            "7 worker --serve (running)\n  9 child (sleeping)\n8 [kthread] (idle)\n\n3 processes\n",
        )

    def test_single_node(self):
        self.assertEqual(
            render_tree([node(5, "[idle]", "idle")]),
            "5 [idle] (idle)\n\n1 process\n",
        )

    def test_empty_forest(self):
        self.assertEqual(render_tree([]), "no processes\n")


class CgroupRenderTests(unittest.TestCase):
    def test_groups_with_unknown_path(self):
        self.assertEqual(
            render_cgroups(cgroups_fixture()),
            "cgroup                     count  pids\n"
            "/system.slice/web.service      1  7\n"
            "(unknown)                      2  10, 20\n"
            "\n"
            "2 cgroups\n",
        )

    def test_single_group(self):
        groups = [{"path": "/", "count": 1, "pids": [1]}]
        self.assertEqual(
            render_cgroups(groups), "cgroup  count  pids\n/           1  1\n\n1 cgroup\n"
        )

    def test_empty_groups(self):
        self.assertEqual(render_cgroups([]), "no cgroups\n")


class SocketRenderTests(unittest.TestCase):
    def test_sockets_table(self):
        self.assertEqual(
            render_sockets(sockets_fixture()),
            "protocol  local          remote     state   uid  inode  owners\n"
            "tcp       127.0.0.1:80   0.0.0.0:0  LISTEN    0    501  7:web\n"
            "unix      -              -          01        -    502  7:web, 8:worker\n"
            "udp       127.0.0.53:53  0.0.0.0:0  UNCONN  101    503  -\n"
            "\n"
            "3 sockets (2 attributed)\n",
        )

    def test_single_socket(self):
        self.assertEqual(
            render_sockets([socket_one()]),
            "protocol  local         remote     state   uid  inode  owners\n"
            "tcp       127.0.0.1:80  0.0.0.0:0  LISTEN    0    501  7:web\n"
            "\n"
            "1 socket (1 attributed)\n",
        )

    def test_empty_sockets(self):
        self.assertEqual(render_sockets([]), "no sockets\n")


class FdRenderTests(unittest.TestCase):
    def test_fds_table(self):
        self.assertEqual(
            render_fds(fds_fixture()),
            "fd  kind    target\n"
            " 0  file    /dev/null\n"
            "10  socket  socket:[501]\n"
            "\n"
            "2 file descriptors\n",
        )

    def test_single_fd(self):
        fds = [{"fd": 0, "kind": "file", "target": "/dev/null", "socket_inode": None}]
        self.assertEqual(
            render_fds(fds), "fd  kind  target\n 0  file  /dev/null\n\n1 file descriptor\n"
        )

    def test_empty_fds(self):
        self.assertEqual(render_fds([]), "no file descriptors\n")


class StatsAndSnapshotRenderTests(unittest.TestCase):
    def test_stats(self):
        self.assertEqual(
            render_stats(stats_fixture()),
            "processes: 3\ncgroups: 2\nsockets: 1\nattached sockets: 0\nthreads: 5\nrss kb: 8192\n",
        )

    def test_snapshot_sections_in_order(self):
        snapshot = {
            "proc_root": "demo",
            "stats": stats_fixture(),
            "processes": [process_one(), process_two()],
            "forest": forest_fixture(),
            "cgroups": cgroups_fixture(),
            "sockets": [socket_one()],
        }
        text = render_snapshot(snapshot)
        self.assertEqual(
            text,
            "== stats ==\n"
            "processes: 3\n"
            "cgroups: 2\n"
            "sockets: 1\n"
            "attached sockets: 0\n"
            "threads: 5\n"
            "rss kb: 8192\n"
            "\n"
            "== processes ==\n"
            "pid  ppid   uid  state     threads  rss_kb  command\n"
            "  7     1  1000  running         2    4096  worker --serve\n"
            " 50     0     -  sleeping        1       -  [kthread]\n"
            "\n"
            "2 processes\n"
            "\n"
            "== forest ==\n"
            "7 worker --serve (running)\n"
            "  9 child (sleeping)\n"
            "8 [kthread] (idle)\n"
            "\n"
            "3 processes\n"
            "\n"
            "== cgroups ==\n"
            "cgroup                     count  pids\n"
            "/system.slice/web.service      1  7\n"
            "(unknown)                      2  10, 20\n"
            "\n"
            "2 cgroups\n"
            "\n"
            "== sockets ==\n"
            "protocol  local         remote     state   uid  inode  owners\n"
            "tcp       127.0.0.1:80  0.0.0.0:0  LISTEN    0    501  7:web\n"
            "\n"
            "1 socket (1 attributed)\n",
        )
        positions = [
            text.index("== stats =="),
            text.index("== processes =="),
            text.index("== forest =="),
            text.index("== cgroups =="),
            text.index("== sockets =="),
        ]
        self.assertEqual(positions, sorted(positions))


if __name__ == "__main__":
    unittest.main()
