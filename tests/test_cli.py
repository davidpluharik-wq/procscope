"""Tests for the procscope command line interface."""

from __future__ import annotations

import json
import unittest

from procscope import __version__
from procscope.procfs import (
    PROCESS_FIELDS,
    build_forest,
    group_cgroups,
    list_processes,
    read_fds,
)
from procscope.render import (
    render_cgroups,
    render_fds,
    render_processes,
    render_snapshot,
    render_tree,
)
from procscope.snapshot import build_snapshot
from procscope.textutil import ProcRoot
from tests.support import (
    TempDirTestCase,
    add_process,
    invoke_cli,
    run_cli,
    run_tool,
    write_net,
)

EXAMPLES = "examples/proc"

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


class BasicCliTests(TempDirTestCase):
    def test_version_in_process(self):
        code, out, err = invoke_cli("--version")
        self.assertEqual(code, 0)
        self.assertEqual(out, "procscope {}\n".format(__version__))
        self.assertEqual(err, "")

    def test_version_subprocess(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "procscope 0.1.0\n")
        self.assertEqual(proc.stderr, "")

    def test_help(self):
        code, out, err = invoke_cli("--help")
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("usage: procscope", out)
        for name in ("ps", "tree", "cgroups", "sockets", "fds", "stats", "snapshot"):
            self.assertIn(name, out)

    def test_subcommand_help(self):
        for name in ("ps", "tree", "cgroups", "sockets", "fds", "stats", "snapshot"):
            with self.subTest(command=name):
                code, out, err = invoke_cli(name, "--help")
                self.assertEqual(code, 0)
                self.assertEqual(err, "")
                self.assertIn("usage: procscope", out)

    def test_no_command_is_error(self):
        code, out, err = invoke_cli()
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(
            err,
            "procscope: a command is required (ps, tree, cgroups, sockets, fds, stats, snapshot)\n",
        )

    def test_unknown_command_and_missing_arguments(self):
        code, out, err = invoke_cli("frobnicate")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("procscope: "))
        self.assertIn("invalid choice", err)
        code, out, err = invoke_cli("fds")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "procscope: the following arguments are required: PID\n")
        code, out, err = invoke_cli("ps", "--root")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "procscope: argument --root: expected one argument\n")

    def test_module_entry_point(self):
        proc = run_cli("--json", "stats", "--root", EXAMPLES)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["proc_root"], EXAMPLES)
        self.assertEqual(payload["stats"]["processes"], 8)

    def test_json_flag_before_and_after_subcommand(self):
        first = invoke_cli("--json", "stats", "--root", EXAMPLES)
        second = invoke_cli("stats", "--root", EXAMPLES, "--json")
        third = invoke_cli("--root", EXAMPLES, "--json", "stats")
        self.assertEqual(first, second)
        self.assertEqual(first, third)
        code, out, err = first
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out)["stats"]["sockets"], 9)

    def test_root_option_before_and_after_subcommand(self):
        first = invoke_cli("--root", EXAMPLES, "ps", "--json")
        second = invoke_cli("ps", "--root", EXAMPLES, "--json")
        self.assertEqual(first, second)
        self.assertEqual(first[0], 0)
        self.assertEqual(json.loads(first[1])["count"], 8)

    def test_json_after_double_dash_is_positional(self):
        code, out, err = invoke_cli("tree", "--root", EXAMPLES, "--", "--json")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "procscope: pid must be a positive integer\n")


class FixtureCliTests(TempDirTestCase):
    def setUp(self):
        super().setUp()
        self.root = self.tmp / "proc"
        self.root.mkdir()
        add_process(
            self.root,
            1,
            ppid=0,
            name="init",
            cmdline=["/sbin/init"],
            rss_kb=1024,
            vsize_kb=4096,
            threads=1,
            cgroup="/",
            uid=0,
            gid=0,
            start_time=1,
        )
        add_process(
            self.root,
            10,
            ppid=1,
            name="web",
            cmdline=["/usr/bin/web", "--serve"],
            state="R",
            uid=1000,
            gid=1000,
            threads=2,
            rss_kb=2048,
            vsize_kb=8192,
            cgroup="/system.slice/web.service",
            start_time=2,
            exe="/usr/bin/web",
            cwd="/srv",
            fds=[(0, "/dev/null"), (3, "socket:[501]"), (4, "pipe:[77]")],
        )
        add_process(
            self.root,
            20,
            ppid=1,
            name="worker",
            cmdline=[],
            state="I",
            rss_kb=None,
            vsize_kb=None,
            cgroup=None,
            exe=None,
            cwd=None,
            write_status=False,
            create_fd_dir=False,
        )
        add_process(
            self.root,
            30,
            ppid=99,
            name="orphan",
            cmdline=["/usr/bin/orphan"],
            cgroup="/",
            rss_kb=None,
            vsize_kb=None,
            fds=[],
        )
        write_net(self.root, "tcp", simple_tcp_text())
        write_net(self.root, "unix", simple_unix_text())
        self.root_arg = str(self.root)

    def run_ok(self, *args):
        code, out, err = invoke_cli(*args)
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        return out

    def run_json(self, *args):
        code, out, err = invoke_cli(*args, "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertTrue(out.endswith("\n"))
        return json.loads(out)

    def test_ps_text(self):
        out = self.run_ok("ps", "--root", self.root_arg)
        expected = render_processes(list_processes(ProcRoot(self.root_arg)))
        self.assertEqual(out, expected)
        self.assertIn("/usr/bin/web --serve", out)
        self.assertIn("[worker]", out)
        self.assertTrue(out.endswith("\n\n4 processes\n"))

    def test_ps_json(self):
        payload = self.run_json("ps", "--root", self.root_arg)
        self.assertEqual(list(payload), ["ok", "proc_root", "count", "processes"])
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["proc_root"], self.root_arg)
        self.assertEqual(payload["count"], 4)
        self.assertEqual([process["pid"] for process in payload["processes"]], [1, 10, 20, 30])
        for process in payload["processes"]:
            self.assertEqual(list(process), list(PROCESS_FIELDS))
        processes = {process["pid"]: process for process in payload["processes"]}
        web = processes[10]
        self.assertEqual(web["name"], "web")
        self.assertEqual(web["command"], "/usr/bin/web --serve")
        self.assertEqual(web["cmdline"], ["/usr/bin/web", "--serve"])
        self.assertEqual(web["state"], "R")
        self.assertEqual(web["state_name"], "running")
        self.assertEqual(web["uid"], 1000)
        self.assertEqual(web["gid"], 1000)
        self.assertEqual(web["threads"], 2)
        self.assertEqual(web["rss_kb"], 2048)
        self.assertEqual(web["vsize_kb"], 8192)
        self.assertEqual(web["start_time"], 2)
        self.assertEqual(web["exe"], "/usr/bin/web")
        self.assertEqual(web["cwd"], "/srv")
        self.assertEqual(web["cgroup"], "/system.slice/web.service")
        self.assertEqual(web["fd_count"], 3)
        worker = processes[20]
        self.assertEqual(worker["name"], "worker")
        self.assertEqual(worker["command"], "[worker]")
        self.assertEqual(worker["state_name"], "idle")
        self.assertIsNone(worker["rss_kb"])
        self.assertIsNone(worker["vsize_kb"])
        self.assertIsNone(worker["uid"])
        self.assertIsNone(worker["exe"])
        self.assertIsNone(worker["cwd"])
        self.assertIsNone(worker["cgroup"])
        self.assertIsNone(worker["fd_count"])
        self.assertEqual(processes[30]["ppid"], 99)

    def test_ps_skips_unreadable_process_directory(self):
        (self.root / "99").mkdir()
        payload = self.run_json("ps", "--root", self.root_arg)
        self.assertEqual(payload["count"], 4)
        self.assertEqual([process["pid"] for process in payload["processes"]], [1, 10, 20, 30])

    def test_tree_text(self):
        out = self.run_ok("tree", "--root", self.root_arg)
        expected = render_tree(build_forest(list_processes(ProcRoot(self.root_arg))))
        self.assertEqual(out, expected)
        self.assertTrue(out.startswith("1 /sbin/init (sleeping)\n"))
        self.assertIn("  10 /usr/bin/web --serve (running)\n", out)
        self.assertIn("  20 [worker] (idle)\n", out)
        self.assertIn("30 /usr/bin/orphan (sleeping)\n", out)
        self.assertTrue(out.endswith("\n\n4 processes\n"))

    def test_tree_root_pid_text_and_json(self):
        out = self.run_ok("tree", "10", "--root", self.root_arg)
        self.assertTrue(out.startswith("10 /usr/bin/web --serve (running)\n"))
        self.assertNotIn("orphan", out)
        self.assertTrue(out.endswith("\n\n1 process\n"))
        payload = self.run_json("tree", "1", "--root", self.root_arg)
        self.assertEqual(list(payload), ["ok", "proc_root", "root_pid", "count", "forest"])
        self.assertEqual(payload["root_pid"], 1)
        self.assertEqual(payload["count"], 3)
        self.assertEqual([node["pid"] for node in payload["forest"]], [1])
        self.assertEqual([node["pid"] for node in payload["forest"][0]["children"]], [10, 20])
        payload = self.run_json("tree", "--root", self.root_arg)
        self.assertIsNone(payload["root_pid"])
        self.assertEqual(payload["count"], 4)
        self.assertEqual([node["pid"] for node in payload["forest"]], [1, 30])

    def test_tree_missing_and_invalid_pid(self):
        code, out, err = invoke_cli("tree", "999", "--root", self.root_arg)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "procscope: process 999 not found\n")
        for pid in ("0", "abc"):
            with self.subTest(pid=pid):
                code, out, err = invoke_cli("tree", pid, "--root", self.root_arg)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertEqual(err, "procscope: pid must be a positive integer\n")

    def test_cgroups_text_and_json(self):
        out = self.run_ok("cgroups", "--root", self.root_arg)
        expected = render_cgroups(group_cgroups(list_processes(ProcRoot(self.root_arg))))
        self.assertEqual(out, expected)
        self.assertIn("/system.slice/web.service", out)
        self.assertIn("(unknown)", out)
        self.assertTrue(out.endswith("\n\n3 cgroups\n"))
        payload = self.run_json("cgroups", "--root", self.root_arg)
        self.assertEqual(list(payload), ["ok", "proc_root", "count", "cgroups"])
        self.assertEqual(payload["count"], 3)
        self.assertEqual(
            payload["cgroups"],
            [
                {"path": "/", "count": 2, "pids": [1, 30]},
                {"path": "/system.slice/web.service", "count": 1, "pids": [10]},
                {"path": None, "count": 1, "pids": [20]},
            ],
        )

    def test_sockets_text_and_json(self):
        out = self.run_ok("sockets", "--root", self.root_arg)
        self.assertIn("protocol", out)
        self.assertIn("127.0.0.1:8080", out)
        self.assertIn("/run/x", out)
        self.assertIn("10:web", out)
        self.assertTrue(out.endswith("\n\n2 sockets (1 attributed)\n"))
        payload = self.run_json("sockets", "--root", self.root_arg)
        self.assertEqual(
            list(payload),
            ["ok", "proc_root", "protocol", "pid", "count", "sockets"],
        )
        self.assertEqual(payload["protocol"], "all")
        self.assertIsNone(payload["pid"])
        self.assertEqual(payload["count"], 2)
        self.assertEqual([socket["inode"] for socket in payload["sockets"]], [501, 502])
        self.assertEqual(
            list(payload["sockets"][0]),
            ["protocol", "local", "remote", "state", "uid", "inode", "owners"],
        )
        self.assertEqual(
            payload["sockets"][0]["owners"],
            [{"pid": 10, "name": "web", "command": "/usr/bin/web --serve"}],
        )
        self.assertEqual(payload["sockets"][1]["owners"], [])

    def test_sockets_filters(self):
        payload = self.run_json("sockets", "--protocol", "tcp", "--root", self.root_arg)
        self.assertEqual(payload["protocol"], "tcp")
        self.assertEqual(payload["count"], 1)
        payload = self.run_json("sockets", "--protocol", "unix", "--root", self.root_arg)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["sockets"][0]["protocol"], "unix")
        payload = self.run_json("sockets", "--pid", "10", "--root", self.root_arg)
        self.assertEqual(payload["pid"], 10)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["sockets"][0]["inode"], 501)
        payload = self.run_json(
            "sockets", "--protocol", "tcp", "--pid", "10", "--root", self.root_arg
        )
        self.assertEqual(payload["count"], 1)
        self.assertEqual(
            self.run_ok("sockets", "--pid", "1", "--root", self.root_arg),
            "no sockets\n",
        )
        payload = self.run_json("sockets", "--protocol", "udp", "--root", self.root_arg)
        self.assertEqual(payload["count"], 0)
        self.assertEqual(payload["sockets"], [])

    def test_sockets_example_filters(self):
        for protocol, expected in (
            ("all", 9),
            ("tcp", 3),
            ("tcp6", 1),
            ("udp", 1),
            ("udp6", 1),
            ("unix", 3),
        ):
            with self.subTest(protocol=protocol):
                payload = self.run_json("sockets", "--protocol", protocol, "--root", EXAMPLES)
                self.assertEqual(payload["count"], expected)
        for pid, expected in ((300, 2), (301, 1), (50, 3), (2, 0)):
            with self.subTest(pid=pid):
                payload = self.run_json("sockets", "--pid", str(pid), "--root", EXAMPLES)
                self.assertEqual(payload["count"], expected)

    def test_sockets_errors(self):
        code, out, err = invoke_cli("sockets", "--protocol", "sctp", "--root", self.root_arg)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("procscope: argument --protocol: invalid choice:"))
        self.assertIn("'all', 'tcp', 'tcp6', 'udp', 'udp6', 'unix'", err)
        code, out, err = invoke_cli("sockets", "--pid", "999", "--root", self.root_arg)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "procscope: process 999 not found\n")
        for pid in ("0", "abc"):
            with self.subTest(pid=pid):
                code, out, err = invoke_cli("sockets", "--pid", pid, "--root", self.root_arg)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertEqual(err, "procscope: pid must be a positive integer\n")

    def test_fds_text_and_json(self):
        out = self.run_ok("fds", "10", "--root", self.root_arg)
        expected = render_fds(read_fds(self.root / "10"))
        self.assertEqual(out, expected)
        self.assertIn("socket:[501]", out)
        self.assertTrue(out.endswith("\n\n3 file descriptors\n"))
        payload = self.run_json("fds", "10", "--root", self.root_arg)
        self.assertEqual(list(payload), ["ok", "proc_root", "pid", "count", "fds"])
        self.assertEqual(payload["pid"], 10)
        self.assertEqual(payload["count"], 3)
        self.assertEqual(
            payload["fds"],
            [
                {
                    "fd": 0,
                    "target": "/dev/null",
                    "kind": "file",
                    "socket_inode": None,
                },
                {
                    "fd": 3,
                    "target": "socket:[501]",
                    "kind": "socket",
                    "socket_inode": 501,
                },
                {
                    "fd": 4,
                    "target": "pipe:[77]",
                    "kind": "pipe",
                    "socket_inode": None,
                },
            ],
        )

    def test_fds_empty_and_errors(self):
        self.assertEqual(self.run_ok("fds", "1", "--root", self.root_arg), "no file descriptors\n")
        payload = self.run_json("fds", "1", "--root", self.root_arg)
        self.assertEqual(payload["count"], 0)
        self.assertEqual(payload["fds"], [])
        code, out, err = invoke_cli("fds", "20", "--root", self.root_arg)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "procscope: cannot read file descriptors for process 20\n")
        code, out, err = invoke_cli("fds", "999", "--root", self.root_arg)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "procscope: process 999 not found\n")
        for pid in ("0", "abc"):
            with self.subTest(pid=pid):
                code, out, err = invoke_cli("fds", pid, "--root", self.root_arg)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertEqual(err, "procscope: pid must be a positive integer\n")

    def test_stats_text_and_json(self):
        out = self.run_ok("stats", "--root", self.root_arg)
        self.assertEqual(
            out,
            "processes: 4\ncgroups: 3\nsockets: 2\nattached sockets: 1\nthreads: 5\nrss kb: 3072\n",
        )
        payload = self.run_json("stats", "--root", self.root_arg)
        self.assertEqual(list(payload), ["ok", "proc_root", "stats"])
        self.assertEqual(
            payload["stats"],
            {
                "processes": 4,
                "cgroups": 3,
                "sockets": 2,
                "attached_sockets": 1,
                "threads": 5,
                "rss_kb": 3072,
            },
        )
        self.assertEqual(
            list(payload["stats"]),
            [
                "processes",
                "cgroups",
                "sockets",
                "attached_sockets",
                "threads",
                "rss_kb",
            ],
        )

    def test_snapshot_text_and_json(self):
        out = self.run_ok("snapshot", "--root", self.root_arg)
        expected_snapshot = build_snapshot(ProcRoot(self.root_arg))
        self.assertEqual(out, render_snapshot(expected_snapshot))
        positions = [
            out.index("== stats =="),
            out.index("== processes =="),
            out.index("== forest =="),
            out.index("== cgroups =="),
            out.index("== sockets =="),
        ]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("2 sockets (1 attributed)", out)
        payload = self.run_json("snapshot", "--root", self.root_arg)
        expected_payload = {"ok": True}
        expected_payload.update(expected_snapshot)
        self.assertEqual(payload, expected_payload)
        self.assertEqual(
            list(payload),
            ["ok", "proc_root", "stats", "processes", "forest", "cgroups", "sockets"],
        )
        self.assertEqual(payload["proc_root"], self.root_arg)
        self.assertEqual(payload["stats"]["processes"], 4)
        self.assertEqual([node["pid"] for node in payload["forest"]], [1, 30])
        self.assertEqual(payload["cgroups"][-1]["path"], None)
        self.assertEqual(payload["sockets"][0]["inode"], 501)

    def test_invalid_root_for_all_commands(self):
        missing = str(self.tmp / "missing")
        expected = "procscope: cannot read proc root {}: file not found\n".format(missing)
        for args in (
            ("ps",),
            ("tree",),
            ("cgroups",),
            ("sockets",),
            ("fds", "1"),
            ("stats",),
            ("snapshot",),
        ):
            with self.subTest(command=args[0]):
                code, out, err = invoke_cli(*args, "--root", missing)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertEqual(err, expected)
        regular = self.tmp / "file"
        regular.write_text("x", encoding="utf-8")
        code, out, err = invoke_cli("ps", "--root", str(regular))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(
            err, "procscope: cannot read proc root {}: not a directory\n".format(regular)
        )


class EmptyRootCliTests(TempDirTestCase):
    def setUp(self):
        super().setUp()
        self.root = str(self.tmp)

    def test_text_outputs(self):
        self.assertEqual(invoke_cli("ps", "--root", self.root)[:2], (0, "no processes\n"))
        self.assertEqual(invoke_cli("tree", "--root", self.root)[:2], (0, "no processes\n"))
        self.assertEqual(invoke_cli("cgroups", "--root", self.root)[:2], (0, "no cgroups\n"))
        self.assertEqual(invoke_cli("sockets", "--root", self.root)[:2], (0, "no sockets\n"))
        code, out, err = invoke_cli("stats", "--root", self.root)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            "processes: 0\ncgroups: 0\nsockets: 0\nattached sockets: 0\nthreads: 0\nrss kb: 0\n",
        )
        code, out, err = invoke_cli("snapshot", "--root", self.root)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        for phrase in (
            "== stats ==",
            "processes: 0",
            "== processes ==\nno processes",
            "== forest ==\nno processes",
            "== cgroups ==\nno cgroups",
            "== sockets ==\nno sockets",
        ):
            self.assertIn(phrase, out)

    def test_json_outputs(self):
        for command, count_key in (
            ("ps", "processes"),
            ("cgroups", "cgroups"),
            ("sockets", "sockets"),
        ):
            with self.subTest(command=command):
                code, out, err = invoke_cli("--json", command, "--root", self.root)
                self.assertEqual(code, 0)
                self.assertEqual(err, "")
                payload = json.loads(out)
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["count"], 0)
                self.assertEqual(payload[count_key], [])
        code, out, err = invoke_cli("--json", "tree", "--root", self.root)
        payload = json.loads(out)
        self.assertEqual(code, 0)
        self.assertIsNone(payload["root_pid"])
        self.assertEqual(payload["count"], 0)
        self.assertEqual(payload["forest"], [])
        code, out, err = invoke_cli("--json", "stats", "--root", self.root)
        self.assertEqual(json.loads(out)["stats"]["sockets"], 0)
        code, out, err = invoke_cli("--json", "snapshot", "--root", self.root)
        payload = json.loads(out)
        self.assertEqual(payload["processes"], [])
        self.assertEqual(payload["cgroups"], [])
        self.assertEqual(payload["sockets"], [])
        self.assertEqual(payload["forest"], [])

    def test_missing_process_errors(self):
        code, out, err = invoke_cli("tree", "1", "--root", self.root)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "procscope: process 1 not found\n")
        code, out, err = invoke_cli("fds", "1", "--root", self.root)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, "procscope: process 1 not found\n")


class SubprocessCliTests(unittest.TestCase):
    def test_errors_and_version_through_subprocess(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "procscope 0.1.0\n")
        self.assertEqual(proc.stderr, "")
        proc = run_cli("tree", "999", "--root", EXAMPLES)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(proc.stderr, "procscope: process 999 not found\n")
        proc = run_tool("-m", "procscope", "ps", "--root", "no-such-root")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(
            proc.stderr, "procscope: cannot read proc root no-such-root: file not found\n"
        )

    def test_example_commands_through_subprocess(self):
        for args, expected_code in (
            (("ps", "--root", EXAMPLES), 0),
            (("tree", "300", "--root", EXAMPLES), 0),
            (("cgroups", "--root", EXAMPLES), 0),
            (("sockets", "--root", EXAMPLES), 0),
            (("fds", "301", "--root", EXAMPLES), 0),
            (("stats", "--root", EXAMPLES), 0),
            (("snapshot", "--root", EXAMPLES), 0),
            (("fds", "500", "--root", EXAMPLES), 2),
        ):
            with self.subTest(args=args):
                proc = run_cli(*args)
                self.assertEqual(proc.returncode, expected_code, proc.stderr)
                self.assertEqual(proc.stderr == "", expected_code == 0)
                if expected_code == 0:
                    self.assertEqual(proc.stdout.count("\n") > 0, True)


if __name__ == "__main__":
    unittest.main()
