"""Tests for snapshot assembly and the checked-in example proc tree."""

from __future__ import annotations

import json
import unittest

from procscope.errors import ProcessNotFound
from procscope.procfs import count_forest
from procscope.snapshot import build_snapshot, collect, summarize
from procscope.textutil import ProcRoot
from tests.support import ROOT, TempDirTestCase, add_process, write_net

INET_HEADER = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode\n"
)
UNIX_HEADER = "Num       RefCount Protocol Flags    Type St Inode Path\n"


def simple_tcp_text():
    return INET_HEADER + (
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
        "     0        0 501 1 0 100 0 0 10 0\n"
    )


def simple_unix_text():
    return UNIX_HEADER + ("ffff000000000001: 00000002 00000000 00010000 0001 01 502 /run/x\n")


class SummarizeTests(unittest.TestCase):
    def test_summarize(self):
        processes = [
            {"pid": 1, "threads": 2, "rss_kb": 1000},
            {"pid": 2, "threads": 3, "rss_kb": None},
            {"pid": 3, "threads": 1, "rss_kb": 500},
        ]
        cgroups = [{"path": "/a"}, {"path": "/b"}]
        sockets = [
            {"inode": 1, "owners": [{"pid": 1}]},
            {"inode": 2, "owners": []},
            {"inode": 3, "owners": []},
        ]
        self.assertEqual(
            summarize(processes, cgroups, sockets),
            {
                "processes": 3,
                "cgroups": 2,
                "sockets": 3,
                "attached_sockets": 1,
                "threads": 6,
                "rss_kb": 1500,
            },
        )

    def test_summarize_empty(self):
        self.assertEqual(
            summarize([], [], []),
            {
                "processes": 0,
                "cgroups": 0,
                "sockets": 0,
                "attached_sockets": 0,
                "threads": 0,
                "rss_kb": 0,
            },
        )


class SnapshotAssemblyTests(TempDirTestCase):
    def setUp(self):
        super().setUp()
        add_process(
            self.tmp,
            1,
            ppid=0,
            name="init",
            cmdline=["/sbin/init"],
            rss_kb=1024,
            threads=1,
            cgroup="/",
        )
        add_process(
            self.tmp,
            10,
            ppid=1,
            name="web",
            cmdline=["/usr/bin/web"],
            rss_kb=4096,
            threads=2,
            cgroup="/c/a",
            fds=[(3, "socket:[501]")],
        )
        add_process(
            self.tmp,
            20,
            ppid=1,
            name="worker",
            cmdline=["worker"],
            rss_kb=None,
            vsize_kb=None,
            threads=1,
            cgroup="/c/b",
            fds=[],
        )
        write_net(self.tmp, "tcp", simple_tcp_text())
        write_net(self.tmp, "unix", simple_unix_text())

    def test_collect_processes_cgroups_sockets(self):
        root = ProcRoot(str(self.tmp))
        processes, cgroups, sockets = collect(root)
        self.assertEqual([process["pid"] for process in processes], [1, 10, 20])
        self.assertEqual(
            cgroups,
            [
                {"path": "/", "count": 1, "pids": [1]},
                {"path": "/c/a", "count": 1, "pids": [10]},
                {"path": "/c/b", "count": 1, "pids": [20]},
            ],
        )
        self.assertEqual(
            [(entry["protocol"], entry["inode"]) for entry in sockets],
            [("tcp", 501), ("unix", 502)],
        )
        self.assertEqual(
            sockets[0]["owners"],
            [{"pid": 10, "name": "web", "command": "/usr/bin/web"}],
        )
        self.assertEqual(sockets[1]["owners"], [])

    def test_build_snapshot_payload(self):
        root = ProcRoot(str(self.tmp))
        snapshot = build_snapshot(root)
        self.assertEqual(
            list(snapshot),
            ["proc_root", "stats", "processes", "forest", "cgroups", "sockets"],
        )
        self.assertEqual(snapshot["proc_root"], str(self.tmp))
        self.assertEqual(
            snapshot["stats"],
            {
                "processes": 3,
                "cgroups": 3,
                "sockets": 2,
                "attached_sockets": 1,
                "threads": 4,
                "rss_kb": 5120,
            },
        )
        self.assertEqual([process["pid"] for process in snapshot["processes"]], [1, 10, 20])
        self.assertEqual([node["pid"] for node in snapshot["forest"]], [1])
        self.assertEqual([node["pid"] for node in snapshot["forest"][0]["children"]], [10, 20])
        self.assertEqual(count_forest(snapshot["forest"]), 3)
        self.assertEqual(json.loads(json.dumps(snapshot)), snapshot)

    def test_build_snapshot_with_root_pid(self):
        root = ProcRoot(str(self.tmp))
        snapshot = build_snapshot(root, 10)
        self.assertEqual([node["pid"] for node in snapshot["forest"]], [10])
        self.assertEqual([process["pid"] for process in snapshot["processes"]], [1, 10, 20])
        self.assertEqual(snapshot["stats"]["processes"], 3)

    def test_build_snapshot_unknown_root_pid(self):
        root = ProcRoot(str(self.tmp))
        with self.assertRaises(ProcessNotFound) as caught:
            build_snapshot(root, 999)
        self.assertEqual(str(caught.exception), "process 999 not found")

    def test_build_snapshot_deterministic(self):
        root = ProcRoot(str(self.tmp))
        first = json.dumps(build_snapshot(root), indent=2)
        second = json.dumps(build_snapshot(root), indent=2)
        self.assertEqual(first, second)


class ExampleSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.root = ProcRoot(str(ROOT / "examples" / "proc"))
        self.snapshot = build_snapshot(self.root)

    def test_example_stats(self):
        self.assertEqual(
            self.snapshot["stats"],
            {
                "processes": 8,
                "cgroups": 5,
                "sockets": 9,
                "attached_sockets": 8,
                "threads": 8,
                "rss_kb": 32768,
            },
        )
        self.assertEqual(self.snapshot["proc_root"], "examples/proc")

    def test_example_processes(self):
        processes = {process["pid"]: process for process in self.snapshot["processes"]}
        self.assertEqual(sorted(processes), [1, 2, 50, 100, 200, 300, 301, 500])
        web = processes[301]
        self.assertEqual(web["name"], "nginx")
        self.assertEqual(web["command"], "nginx: worker process")
        self.assertEqual(web["state"], "R")
        self.assertEqual(web["state_name"], "running")
        self.assertEqual(web["uid"], 33)
        self.assertEqual(web["gid"], 33)
        self.assertEqual(web["rss_kb"], 4096)
        self.assertEqual(web["vsize_kb"], 73728)
        self.assertEqual(web["exe"], "/usr/sbin/nginx")
        self.assertEqual(web["cwd"], "/")
        self.assertEqual(web["cgroup"], "/system.slice/nginx.service")
        self.assertEqual(web["fd_count"], 6)
        self.assertEqual(web["start_time"], 520)
        self.assertEqual(web["cmdline"], ["nginx: worker process"])
        kthreadd = processes[2]
        self.assertEqual(kthreadd["command"], "[kthreadd]")
        self.assertIsNone(kthreadd["rss_kb"])
        self.assertIsNone(kthreadd["vsize_kb"])
        self.assertIsNone(kthreadd["exe"])
        self.assertIsNone(kthreadd["cwd"])
        self.assertEqual(kthreadd["fd_count"], 0)
        self.assertEqual(kthreadd["cgroup"], "/")
        kworker = processes[500]
        self.assertEqual(kworker["command"], "[kworker/0:0]")
        self.assertEqual(kworker["state_name"], "idle")
        self.assertIsNone(kworker["fd_count"])
        sshd = processes[200]
        self.assertEqual(sshd["command"], "sshd: demo")
        self.assertEqual(sshd["uid"], 1000)
        self.assertEqual(sshd["cwd"], "/home/demo")

    def test_example_forest(self):
        roots = {node["pid"]: node for node in self.snapshot["forest"]}
        self.assertEqual(sorted(roots), [1, 2])
        self.assertEqual([node["pid"] for node in roots[1]["children"]], [50, 100, 300])
        sshd = roots[1]["children"][1]
        self.assertEqual([node["pid"] for node in sshd["children"]], [200])
        nginx = roots[1]["children"][2]
        self.assertEqual([node["pid"] for node in nginx["children"]], [301])
        self.assertEqual([node["pid"] for node in roots[2]["children"]], [500])
        self.assertEqual(count_forest(self.snapshot["forest"]), 8)

    def test_example_cgroups(self):
        self.assertEqual(
            [(group["path"], group["count"], group["pids"]) for group in self.snapshot["cgroups"]],
            [
                ("/", 2, [2, 500]),
                ("/init.scope", 1, [1]),
                ("/system.slice/dnsmasq.service", 1, [50]),
                ("/system.slice/nginx.service", 2, [300, 301]),
                ("/system.slice/ssh.service", 2, [100, 200]),
            ],
        )

    def test_example_sockets(self):
        sockets = {(entry["protocol"], entry["inode"]): entry for entry in self.snapshot["sockets"]}
        self.assertEqual(len(sockets), 9)
        shared = sockets[("tcp", 3001)]
        self.assertEqual(shared["local"], "0.0.0.0:80")
        self.assertEqual(shared["state"], "LISTEN")
        self.assertEqual(
            [(owner["pid"], owner["name"]) for owner in shared["owners"]],
            [(300, "nginx"), (301, "nginx")],
        )
        self.assertEqual([owner["pid"] for owner in sockets[("tcp6", 3002)]["owners"]], [300])
        self.assertEqual(sockets[("tcp", 2002)]["local"], "10.0.0.2:22")
        self.assertEqual(sockets[("tcp", 2002)]["remote"], "10.0.0.5:51422")
        self.assertEqual(sockets[("tcp", 2002)]["state"], "ESTABLISHED")
        self.assertEqual(sockets[("udp", 4001)]["state"], "UNCONN")
        self.assertEqual(sockets[("udp6", 4002)]["local"], "[::1]:53")
        self.assertEqual(sockets[("unix", 1001)]["local"], "/run/systemd/notify")
        self.assertEqual(sockets[("unix", 9000)]["owners"], [])
        self.assertEqual(
            [(entry["protocol"], entry["inode"]) for entry in self.snapshot["sockets"]],
            [
                ("tcp", 2001),
                ("tcp", 3001),
                ("tcp", 2002),
                ("tcp6", 3002),
                ("udp", 4001),
                ("udp6", 4002),
                ("unix", 4003),
                ("unix", 1001),
                ("unix", 9000),
            ],
        )


if __name__ == "__main__":
    unittest.main()
