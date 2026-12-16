"""Tests for /proc/net parsing, endpoint decoding and socket attribution."""

from __future__ import annotations

import unittest

from procscope.sockets import (
    TCP_STATES,
    attribute_sockets,
    decode_endpoint,
    decode_ipv4,
    decode_ipv6,
    filter_sockets,
    map_state,
    read_sockets,
    socket_inodes_for_pid,
)
from procscope.textutil import ProcRoot
from tests.support import TempDirTestCase, add_process, write_net

INET_HEADER = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode\n"
)
UNIX_HEADER = "Num       RefCount Protocol Flags    Type St Inode Path\n"

TCP_TEXT = INET_HEADER + (
    "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
    "     0        0 101 1 0000000000000000 100 0 0 10 0\n"
    "   1: 0200000A:0016 0500000A:01BB 01 00000000:00000000 00:00000000 00000000"
    "  1000        0 202 1 0000000000000000 100 0 0 10 0\n"
    "   2: 00000000:0000 00000000:0000 07 00000000:00000000 00:00000000 00000000"
    "     0        0 0 1 0000000000000000 100 0 0 10 0\n"
    "   3: 0100007F:1F90\n"
    "   4: ZZZZ:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
    "     0        0 404 1 0000000000000000 100 0 0 10 0\n"
    "   5: 0100007F:ZZZZ 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
    "     0        0 405 1 0000000000000000 100 0 0 10 0\n"
    "   6: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
    "   nope        0 406 1 0000000000000000 100 0 0 10 0\n"
    "   7: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
    "     0        0 -5 1 0000000000000000 100 0 0 10 0\n"
)

UDP_TEXT = INET_HEADER + (
    "   0: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000"
    "   101        0 401 1 0000000000000000 100 0 0 10 0\n"
    "   1: 0100007F:14E9 0500000A:0035 01 00000000:00000000 00:00000000 00000000"
    "   102        0 402 1 0000000000000000 100 0 0 10 0\n"
)

UNIX_TEXT = UNIX_HEADER + (
    "ffff000000000001: 00000002 00000000 00010000 0001 01 501 /run/demo.sock\n"
    "ffff000000000002: 00000002 00000000 00010000 0001 01 502\n"
    "bad line\n"
    "ffff000000000003: 00000002 00000000 00010000 0001 01 0 /run/kernel.sock\n"
    "ffff000000000004: 00000002 00000000 00010000 0001 01 nope /run/bad.sock\n"
)


class DecodeTests(unittest.TestCase):
    def test_decode_ipv4(self):
        self.assertEqual(decode_ipv4("0100007F"), "127.0.0.1")
        self.assertEqual(decode_ipv4("0200000A"), "10.0.0.2")
        self.assertEqual(decode_ipv4("00000000"), "0.0.0.0")
        self.assertEqual(decode_ipv4("0100007f"), "127.0.0.1")

    def test_decode_ipv4_errors(self):
        for value in ("0100", "GGGGGGGG", "0100007F00"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    decode_ipv4(value)

    def test_decode_ipv6(self):
        self.assertEqual(decode_ipv6("00" * 16), "::")
        self.assertEqual(decode_ipv6("00000000000000000000000001000000"), "::1")
        self.assertEqual(decode_ipv6("B80D0120000000000000000001000000"), "2001:db8::1")

    def test_decode_ipv6_errors(self):
        for value in ("00", "GG" * 16, "00" * 17):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    decode_ipv6(value)

    def test_decode_endpoint(self):
        self.assertEqual(decode_endpoint("0100007F:1F90", 4), ("127.0.0.1:8080", 8080))
        self.assertEqual(
            decode_endpoint("00000000000000000000000001000000:0035", 6),
            ("[::1]:53", 53),
        )
        self.assertEqual(
            decode_endpoint("00000000000000000000000000000000:0000", 6),
            ("[::]:0", 0),
        )

    def test_decode_endpoint_errors(self):
        for token, family in (
            ("0100007F", 4),
            ("0100007F:ZZZZ", 4),
            ("ZZZZ:0080", 4),
            ("00000000:0080", 6),
        ):
            with self.subTest(token=token):
                with self.assertRaises(ValueError):
                    decode_endpoint(token, family)

    def test_map_state_table(self):
        expected = {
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
        self.assertEqual(TCP_STATES, expected)
        for code, name in expected.items():
            with self.subTest(code=code):
                self.assertEqual(map_state("tcp", code), name)
        self.assertEqual(map_state("tcp", "0a"), "LISTEN")
        self.assertEqual(map_state("tcp", "FF"), "FF")
        self.assertEqual(map_state("udp", "07"), "UNCONN")
        self.assertEqual(map_state("udp6", "07"), "UNCONN")
        self.assertEqual(map_state("udp", "01"), "ESTABLISHED")
        self.assertEqual(map_state("tcp", "07"), "CLOSE")


class ReadSocketsTests(TempDirTestCase):
    def test_read_sockets_all_protocols(self):
        write_net(self.tmp, "tcp", TCP_TEXT)
        write_net(
            self.tmp,
            "tcp6",
            INET_HEADER
            + "   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A"
            " 00000000:00000000 00:00000000 00000000     0        0 301 1 0 100 0 0 10 0\n",
        )
        write_net(self.tmp, "udp", UDP_TEXT)
        write_net(
            self.tmp,
            "udp6",
            INET_HEADER
            + "   0: 00000000000000000000000000000000:0035 00000000000000000000000000000000:0000 07"
            " 00000000:00000000 00:00000000 00000000   101        0 403 1 0 100 0 0 10 0\n",
        )
        write_net(self.tmp, "unix", UNIX_TEXT)
        sockets = read_sockets(ProcRoot(str(self.tmp)))
        self.assertEqual(
            [
                (
                    socket["protocol"],
                    socket["local"],
                    socket["remote"],
                    socket["state"],
                    socket["uid"],
                    socket["inode"],
                    socket["owners"],
                )
                for socket in sockets
            ],
            [
                ("tcp", "10.0.0.2:22", "10.0.0.5:443", "ESTABLISHED", 1000, 202, []),
                ("tcp", "127.0.0.1:8080", "0.0.0.0:0", "LISTEN", 0, 101, []),
                ("tcp6", "[::1]:80", "[::]:0", "LISTEN", 0, 301, []),
                ("udp", "127.0.0.1:5353", "10.0.0.5:53", "ESTABLISHED", 102, 402, []),
                ("udp", "127.0.0.53:53", "0.0.0.0:0", "UNCONN", 101, 401, []),
                ("udp6", "[::]:53", "[::]:0", "UNCONN", 101, 403, []),
                ("unix", None, None, "01", None, 502, []),
                ("unix", "/run/demo.sock", None, "01", None, 501, []),
            ],
        )

    def test_missing_net_files_return_empty(self):
        root = ProcRoot(str(self.tmp))
        self.assertEqual(read_sockets(root), [])
        write_net(self.tmp, "udp", UDP_TEXT)
        sockets = read_sockets(root)
        self.assertEqual([socket["protocol"] for socket in sockets], ["udp", "udp"])
        self.assertEqual([socket["inode"] for socket in sockets], [402, 401])

    def test_malformed_and_empty_files(self):
        write_net(self.tmp, "tcp", INET_HEADER)
        write_net(self.tmp, "unix", "only header\n")
        self.assertEqual(read_sockets(ProcRoot(str(self.tmp))), [])


class AttributionTests(TempDirTestCase):
    def setUp(self):
        super().setUp()
        add_process(
            self.tmp,
            10,
            name="web",
            cmdline=["/usr/bin/web"],
            fds=[(3, "socket:[501]"), (4, "/dev/null"), (5, "socket:[502]")],
        )
        add_process(
            self.tmp,
            20,
            name="worker",
            cmdline=["worker", "--x"],
            fds=[(3, "socket:[501]")],
        )
        add_process(self.tmp, 30, create_fd_dir=False)
        add_process(self.tmp, 40, fds=[])
        self.sockets = [
            {
                "protocol": "tcp",
                "local": "127.0.0.1:80",
                "remote": "0.0.0.0:0",
                "state": "LISTEN",
                "uid": 0,
                "inode": 501,
                "owners": [],
            },
            {
                "protocol": "unix",
                "local": "/run/x",
                "remote": None,
                "state": "01",
                "uid": None,
                "inode": 502,
                "owners": [],
            },
            {
                "protocol": "tcp",
                "local": "127.0.0.1:81",
                "remote": "0.0.0.0:0",
                "state": "LISTEN",
                "uid": 0,
                "inode": 999,
                "owners": [],
            },
        ]

    def _processes(self):
        names = {10: ("web", "/usr/bin/web"), 20: ("worker", "worker --x")}
        return [
            {"pid": pid, "name": name, "command": command}
            for pid, (name, command) in sorted(names.items())
        ]

    def test_attribute_sockets(self):
        root = ProcRoot(str(self.tmp))
        result = attribute_sockets(root, self.sockets, self._processes())
        self.assertEqual(
            result[0]["owners"],
            [
                {"pid": 10, "name": "web", "command": "/usr/bin/web"},
                {"pid": 20, "name": "worker", "command": "worker --x"},
            ],
        )
        self.assertEqual(
            result[1]["owners"],
            [{"pid": 10, "name": "web", "command": "/usr/bin/web"}],
        )
        self.assertEqual(result[2]["owners"], [])
        self.assertEqual([entry["inode"] for entry in result], [501, 502, 999])
        self.assertTrue(all(entry["owners"] == [] for entry in self.sockets))

    def test_attribute_sockets_without_processes(self):
        root = ProcRoot(str(self.tmp))
        result = attribute_sockets(root, self.sockets, [])
        self.assertEqual([entry["owners"] for entry in result], [[], [], []])

    def test_filter_sockets(self):
        root = ProcRoot(str(self.tmp))
        result = attribute_sockets(root, self.sockets, self._processes())
        self.assertEqual([entry["inode"] for entry in filter_sockets(result)], [501, 502, 999])
        self.assertEqual(
            [entry["inode"] for entry in filter_sockets(result, protocol="tcp")],
            [501, 999],
        )
        self.assertEqual(
            [entry["inode"] for entry in filter_sockets(result, protocol="unix")],
            [502],
        )
        self.assertEqual([entry["inode"] for entry in filter_sockets(result, pid=20)], [501])
        self.assertEqual(
            [entry["inode"] for entry in filter_sockets(result, protocol="tcp", pid=10)],
            [501],
        )
        self.assertEqual(filter_sockets(result, protocol="unix", pid=20), [])

    def test_socket_inodes_for_pid(self):
        root = ProcRoot(str(self.tmp))
        fds, inodes = socket_inodes_for_pid(root, 10)
        self.assertEqual(len(fds), 3)
        self.assertEqual(inodes, {501, 502})
        fds, inodes = socket_inodes_for_pid(root, 30)
        self.assertIsNone(fds)
        self.assertEqual(inodes, set())
        fds, inodes = socket_inodes_for_pid(root, 40)
        self.assertEqual(fds, [])
        self.assertEqual(inodes, set())


if __name__ == "__main__":
    unittest.main()
