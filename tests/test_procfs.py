"""Tests for procfs parsing, forest building and process metadata."""

from __future__ import annotations

import errno
import os
import unittest

from procscope.errors import InputError, ProcessNotFound
from procscope.procfs import (
    PROCESS_FIELDS,
    build_forest,
    classify_fd_target,
    count_forest,
    find_process,
    group_cgroups,
    list_pids,
    list_processes,
    load_process,
    parse_cgroup,
    parse_stat,
    parse_status,
    parse_uids,
    read_cmdline,
    read_fds,
)
from procscope.textutil import (
    ProcRoot,
    describe_os_error,
    read_bytes,
    read_link_text,
    read_text,
    validate_pid,
)
from tests.support import TempDirTestCase, add_process, stat_line


class TextUtilTests(unittest.TestCase):
    def test_describe_os_error(self):
        cases = [
            (errno.ENOENT, "file not found"),
            (errno.EACCES, "permission denied"),
            (errno.EISDIR, "is a directory"),
            (errno.ENOTDIR, "not a directory"),
            (errno.EIO, "Input/output error"),
        ]
        for code, expected in cases:
            with self.subTest(code=code):
                self.assertEqual(describe_os_error(OSError(code, "message")), expected)

    def test_validate_pid_accepts_positive_values(self):
        for value, expected in ((1, 1), (12345, 12345), ("1", 1), ("042", 42)):
            with self.subTest(value=value):
                self.assertEqual(validate_pid(value), expected)

    def test_validate_pid_rejects_invalid_values(self):
        for value in (
            0,
            -1,
            True,
            False,
            None,
            1.0,
            "",
            "0",
            "-1",
            "abc",
            "1.5",
            " 1",
            "1 ",
            "²",
            "٢",
            "+1",
        ):
            with self.subTest(value=value):
                with self.assertRaises(InputError) as caught:
                    validate_pid(value)
                self.assertEqual(str(caught.exception), "pid must be a positive integer")


class ProcRootTests(TempDirTestCase):
    def test_valid_root_and_pid_helpers(self):
        directory = self.tmp / "proc"
        directory.mkdir()
        root = ProcRoot(str(directory))
        self.assertEqual(root.path, directory)
        self.assertEqual(root.label, str(directory))
        self.assertEqual(root.pid_dir(7), directory / "7")
        self.assertFalse(root.pid_exists(7))
        (directory / "7").mkdir()
        self.assertTrue(root.pid_exists(7))
        self.assertEqual(root.require_pid(7), directory / "7")

    def test_missing_pid_raises_process_not_found(self):
        directory = self.tmp / "proc"
        directory.mkdir()
        root = ProcRoot(str(directory))
        with self.assertRaises(ProcessNotFound) as caught:
            root.require_pid(42)
        self.assertEqual(str(caught.exception), "process 42 not found")
        self.assertEqual(caught.exception.exit_code, 1)

    def test_invalid_roots(self):
        missing = self.tmp / "missing"
        with self.assertRaises(InputError) as caught:
            ProcRoot(str(missing))
        self.assertEqual(
            str(caught.exception),
            "cannot read proc root {}: file not found".format(missing),
        )
        regular = self.tmp / "file"
        regular.write_text("x", encoding="utf-8")
        with self.assertRaises(InputError) as caught:
            ProcRoot(str(regular))
        self.assertEqual(
            str(caught.exception),
            "cannot read proc root {}: not a directory".format(regular),
        )

    def test_read_helpers(self):
        path = self.tmp / "data"
        path.write_bytes(b"hello\xff")
        self.assertEqual(read_bytes(path), b"hello\xff")
        self.assertEqual(read_text(path), "hello\ufffd")
        self.assertIsNone(read_bytes(self.tmp / "missing"))
        self.assertIsNone(read_text(self.tmp / "missing"))
        link = self.tmp / "link"
        os.symlink("/target", str(link))
        self.assertEqual(read_link_text(link), "/target")
        self.assertIsNone(read_link_text(self.tmp / "missing-link"))
        self.assertIsNone(read_link_text(path))


class StatAndStatusTests(unittest.TestCase):
    def test_parse_stat(self):
        parsed = parse_stat(
            stat_line(
                42,
                "worker",
                state="R",
                ppid=7,
                threads=4,
                start_time=1234,
                vsize_bytes=2097152,
                rss_pages=512,
            )
        )
        self.assertEqual(
            parsed,
            {
                "comm": "worker",
                "state": "R",
                "ppid": 7,
                "threads": 4,
                "start_time": 1234,
                "vsize_bytes": 2097152,
                "rss_pages": 512,
            },
        )

    def test_parse_stat_comm_with_spaces_and_parentheses(self):
        text = stat_line(7, "web (worker)", state="S", ppid=3, threads=2)
        parsed = parse_stat(text)
        self.assertEqual(parsed["comm"], "web (worker)")
        self.assertEqual(parsed["ppid"], 3)
        self.assertEqual(parsed["threads"], 2)

    def test_parse_stat_errors(self):
        for text in ("7 worker S 1 0", "7 (x S 1 0", "7 (x) S 1 0"):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    parse_stat(text)
        bad_number = "7 (x) S nope " + " ".join(["0"] * 40)
        with self.assertRaises(ValueError):
            parse_stat(bad_number)

    def test_parse_status(self):
        text = "Name:\tweb\nEmpty:\nNoColon\nKey: value: more\nA: 1\nA: 2\n"
        self.assertEqual(
            parse_status(text),
            {"Name": "web", "Empty": "", "Key": "value: more", "A": "2"},
        )

    def test_parse_uids(self):
        self.assertEqual(parse_uids({"Uid": "1000 1000 1000 1000"}, "Uid"), (1000, 1000))
        self.assertEqual(parse_uids({"Uid": "0 100 0 0"}, "Uid"), (0, 100))
        self.assertEqual(parse_uids({"Uid": "1000"}, "Uid"), (1000, 1000))
        self.assertEqual(parse_uids({"Uid": "x 100"}, "Uid"), (None, 100))
        self.assertEqual(parse_uids({"Uid": "1000 x"}, "Uid"), (1000, 1000))
        self.assertEqual(parse_uids({"Uid": ""}, "Uid"), (None, None))
        self.assertEqual(parse_uids({}, "Uid"), (None, None))

    def test_parse_cgroup(self):
        cases = [
            ("0::/system.slice/nginx.service\n", "/system.slice/nginx.service"),
            ("12:cpu,cpuacct:/a\n0::/b\n1:name=systemd:/c\n", "/b"),
            ("12:cpu:/a\n1:memory:/b\n", "/a"),
            ("0::\n", "/"),
            ("12:cpu:\n", "/"),
            ("garbage\n0:onlytwo\n", None),
            ("", None),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(parse_cgroup(text), expected)


class CmdlineAndFdTests(TempDirTestCase):
    def test_read_cmdline(self):
        directory = self.tmp / "12"
        directory.mkdir()
        path = directory / "cmdline"
        cases = [
            (b"/bin/sh\0-c\0echo hi\0", ["/bin/sh", "-c", "echo hi"]),
            (b"a\0b", ["a", "b"]),
            (b"a\0\0", ["a"]),
            (b"", []),
            (b"\0\0", []),
            (b"a\0\xff\0", ["a", "\ufffd"]),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                path.write_bytes(raw)
                self.assertEqual(read_cmdline(directory), expected)
        path.unlink()
        self.assertIsNone(read_cmdline(directory))

    def test_classify_fd_target(self):
        cases = [
            ("socket:[12345]", ("socket", 12345)),
            ("socket:[0]", ("socket", 0)),
            ("socket:[]", ("file", None)),
            ("socket:[12a]", ("file", None)),
            ("socket:[12", ("file", None)),
            ("pipe:[999]", ("pipe", None)),
            ("anon_inode:[eventpoll]", ("anon", None)),
            ("anon_inode:inotify", ("anon", None)),
            ("/dev/null", ("file", None)),
            ("socket:123", ("file", None)),
        ]
        for target, expected in cases:
            with self.subTest(target=target):
                self.assertEqual(classify_fd_target(target), expected)

    def test_read_fds_sorted_and_classified(self):
        add_process(
            self.tmp,
            5,
            fds=[
                (10, "socket:[7]"),
                (2, "/dev/null"),
                (0, "pipe:[3]"),
                (1, "socket:[9]"),
            ],
        )
        fd_dir = self.tmp / "5" / "fd"
        os.symlink("/dev/console", str(fd_dir / "weird"))
        (fd_dir / "3").write_text("not a link", encoding="utf-8")
        self.assertEqual(
            read_fds(self.tmp / "5"),
            [
                {"fd": 0, "target": "pipe:[3]", "kind": "pipe", "socket_inode": None},
                {"fd": 1, "target": "socket:[9]", "kind": "socket", "socket_inode": 9},
                {"fd": 2, "target": "/dev/null", "kind": "file", "socket_inode": None},
                {"fd": 10, "target": "socket:[7]", "kind": "socket", "socket_inode": 7},
            ],
        )

    def test_read_fds_missing_empty_and_absent(self):
        add_process(self.tmp, 5, create_fd_dir=False)
        self.assertIsNone(read_fds(self.tmp / "5"))
        add_process(self.tmp, 6, fds=[])
        self.assertEqual(read_fds(self.tmp / "6"), [])
        self.assertIsNone(read_fds(self.tmp / "99"))


class LoadProcessTests(TempDirTestCase):
    def test_load_process_full_metadata(self):
        add_process(
            self.tmp,
            10,
            ppid=1,
            name="web",
            comm="web",
            cmdline=["/usr/bin/web", "--port", "8080"],
            state="R",
            uid=33,
            gid=44,
            threads=3,
            rss_kb=5120,
            vsize_kb=20480,
            start_time=777,
            cgroup="/system.slice/web.service",
            exe="/usr/bin/web",
            cwd="/srv",
            fds=[(0, "/dev/null"), (3, "socket:[55]")],
        )
        process = load_process(ProcRoot(str(self.tmp)), 10)
        self.assertEqual(
            process,
            {
                "pid": 10,
                "ppid": 1,
                "name": "web",
                "command": "/usr/bin/web --port 8080",
                "cmdline": ["/usr/bin/web", "--port", "8080"],
                "state": "R",
                "state_name": "running",
                "uid": 33,
                "gid": 44,
                "threads": 3,
                "rss_kb": 5120,
                "vsize_kb": 20480,
                "start_time": 777,
                "exe": "/usr/bin/web",
                "cwd": "/srv",
                "cgroup": "/system.slice/web.service",
                "fd_count": 2,
            },
        )
        self.assertEqual(tuple(process), PROCESS_FIELDS)

    def test_kernel_thread_style_process(self):
        add_process(
            self.tmp,
            2,
            ppid=0,
            name="kworker/0:0",
            comm="kworker/0:0",
            cmdline=[],
            state="I",
            rss_kb=None,
            vsize_kb=None,
            cgroup="/",
            exe=None,
            cwd=None,
            create_fd_dir=False,
        )
        process = load_process(ProcRoot(str(self.tmp)), 2)
        self.assertEqual(process["name"], "kworker/0:0")
        self.assertEqual(process["command"], "[kworker/0:0]")
        self.assertEqual(process["state_name"], "idle")
        self.assertIsNone(process["rss_kb"])
        self.assertIsNone(process["vsize_kb"])
        self.assertIsNone(process["exe"])
        self.assertIsNone(process["cwd"])
        self.assertIsNone(process["fd_count"])
        self.assertEqual(process["cgroup"], "/")

    def test_status_name_wins_over_comm(self):
        add_process(
            self.tmp,
            11,
            name="status-name",
            comm="comm-name",
            cmdline=[],
            exe=None,
            cwd=None,
        )
        process = load_process(ProcRoot(str(self.tmp)), 11)
        self.assertEqual(process["name"], "status-name")
        self.assertEqual(process["command"], "[status-name]")

    def test_missing_status_falls_back_to_stat_and_comm(self):
        add_process(
            self.tmp,
            12,
            comm="fallback",
            write_status=False,
            threads=4,
            rss_kb=1024,
            vsize_kb=8192,
        )
        process = load_process(ProcRoot(str(self.tmp)), 12)
        self.assertEqual(process["name"], "fallback")
        self.assertIsNone(process["uid"])
        self.assertIsNone(process["gid"])
        self.assertEqual(process["threads"], 4)
        self.assertIsNone(process["rss_kb"])
        self.assertEqual(process["vsize_kb"], 8192)

    def test_missing_comm_uses_stat_comm(self):
        pid_dir = add_process(
            self.tmp,
            13,
            comm="stat-comm",
            write_status=False,
            name="ignored",
            cmdline=[],
        )
        (pid_dir / "comm").unlink()
        process = load_process(ProcRoot(str(self.tmp)), 13)
        self.assertEqual(process["name"], "stat-comm")
        self.assertEqual(process["command"], "[stat-comm]")

    def test_status_without_memory_uses_stat_vsize(self):
        add_process(
            self.tmp,
            14,
            name="tiny",
            status_lines=["Name:\ttiny", "Pid:\t14"],
            rss_kb=1024,
            vsize_kb=4096,
        )
        process = load_process(ProcRoot(str(self.tmp)), 14)
        self.assertIsNone(process["rss_kb"])
        self.assertEqual(process["vsize_kb"], 4096)
        self.assertIsNone(process["uid"])
        self.assertIsNone(process["gid"])
        self.assertEqual(process["threads"], 1)

    def test_missing_cgroup_and_unreadable_targets(self):
        add_process(
            self.tmp,
            15,
            cgroup=None,
            exe=None,
            cwd=None,
            fds=[],
        )
        process = load_process(ProcRoot(str(self.tmp)), 15)
        self.assertIsNone(process["cgroup"])
        self.assertIsNone(process["exe"])
        self.assertIsNone(process["cwd"])
        self.assertEqual(process["fd_count"], 0)

    def test_unknown_state_name(self):
        add_process(self.tmp, 16, state="Q")
        process = load_process(ProcRoot(str(self.tmp)), 16)
        self.assertEqual(process["state"], "Q")
        self.assertEqual(process["state_name"], "unknown")

    def test_load_process_errors(self):
        (self.tmp / "42").mkdir()
        (self.tmp / "43").mkdir()
        (self.tmp / "43" / "stat").write_text("garbage\n", encoding="utf-8")
        root = ProcRoot(str(self.tmp))
        with self.assertRaises(ProcessNotFound) as caught:
            load_process(root, 99)
        self.assertEqual(str(caught.exception), "process 99 not found")
        with self.assertRaises(InputError) as caught:
            load_process(root, 42)
        self.assertEqual(str(caught.exception), "cannot read process 42: stat unavailable")
        with self.assertRaises(InputError) as caught:
            load_process(root, 43)
        self.assertEqual(str(caught.exception), "cannot read process 43: stat has no comm field")


class ProcessListingTests(TempDirTestCase):
    def test_list_pids_sorted_numeric_directories_only(self):
        for name in ("5", "2", "10", "007", "sys", "net"):
            (self.tmp / name).mkdir()
        (self.tmp / "12").write_text("file", encoding="utf-8")
        self.assertEqual(list_pids(ProcRoot(str(self.tmp))), [2, 5, 7, 10])

    def test_list_processes_skips_unreadable(self):
        add_process(self.tmp, 20, ppid=0)
        add_process(self.tmp, 10, ppid=0)
        (self.tmp / "30").mkdir()
        (self.tmp / "40").write_text("numeric file", encoding="utf-8")
        processes = list_processes(ProcRoot(str(self.tmp)))
        self.assertEqual([process["pid"] for process in processes], [10, 20])

    def test_list_processes_empty_root(self):
        self.assertEqual(list_processes(ProcRoot(str(self.tmp))), [])


def make_node(pid: int, ppid: int, **extra: object) -> dict:
    node = {"pid": pid, "ppid": ppid}
    node.update(extra)
    return node


class ForestAndGroupTests(unittest.TestCase):
    def setUp(self):
        self.processes = [
            make_node(12, 10),
            make_node(1, 0),
            make_node(30, 30),
            make_node(10, 1),
            make_node(2, 0),
            make_node(11, 1),
            make_node(20, 99),
        ]

    def test_build_forest_structure(self):
        forest = build_forest(self.processes)
        self.assertEqual([node["pid"] for node in forest], [1, 2, 20, 30])
        self.assertEqual([node["pid"] for node in forest[0]["children"]], [10, 11])
        self.assertEqual([node["pid"] for node in forest[0]["children"][0]["children"]], [12])
        self.assertEqual(forest[1]["children"], [])
        self.assertEqual(forest[3]["children"], [])
        self.assertTrue(all("children" not in process for process in self.processes))
        self.assertIsNot(forest[0], self.processes[1])

    def test_build_forest_root_pid_subtree(self):
        processes = self.processes
        forest = build_forest(processes, 10)
        self.assertEqual([node["pid"] for node in forest], [10])
        self.assertEqual([node["pid"] for node in forest[0]["children"]], [12])
        forest = build_forest(processes, 1)
        self.assertEqual(count_forest(forest), 4)
        forest = build_forest(processes, 20)
        self.assertEqual([node["pid"] for node in forest], [20])
        with self.assertRaises(ProcessNotFound) as caught:
            build_forest(processes, 999)
        self.assertEqual(str(caught.exception), "process 999 not found")

    def test_build_forest_empty(self):
        self.assertEqual(build_forest([]), [])
        with self.assertRaises(ProcessNotFound):
            build_forest([], 1)

    def test_count_forest(self):
        forest = build_forest(self.processes)
        self.assertEqual(count_forest(forest), 7)
        self.assertEqual(count_forest(build_forest(self.processes, 10)), 2)
        self.assertEqual(count_forest([]), 0)

    def test_group_cgroups(self):
        processes = [
            {"pid": 5, "cgroup": None},
            {"pid": 3, "cgroup": "/b"},
            {"pid": 1, "cgroup": "/a"},
            {"pid": 4, "cgroup": None},
            {"pid": 2, "cgroup": "/b"},
            {"pid": 6, "cgroup": "/c"},
        ]
        self.assertEqual(
            group_cgroups(processes),
            [
                {"path": "/a", "count": 1, "pids": [1]},
                {"path": "/b", "count": 2, "pids": [2, 3]},
                {"path": "/c", "count": 1, "pids": [6]},
                {"path": None, "count": 2, "pids": [4, 5]},
            ],
        )
        self.assertEqual(group_cgroups([]), [])

    def test_find_process(self):
        processes = [{"pid": 1}, {"pid": 2}]
        self.assertEqual(find_process(processes, 2), {"pid": 2})
        self.assertIsNone(find_process(processes, 3))
        self.assertIsNone(find_process([], 1))


if __name__ == "__main__":
    unittest.main()
