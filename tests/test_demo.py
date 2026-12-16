"""Examples, README output and packaging documentation stay in sync."""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Tuple

from procscope import __version__
from tests.support import ROOT, run_tool

EXAMPLES = ROOT / "examples" / "proc"
EXPECTED_UNIT_TESTS = 137

MIT_TEXT = (
    "MIT License\n"
    "\n"
    "Copyright (c) 2026 David Pluhařík\n"
    "\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    'of this software and associated documentation files (the "Software"), to deal\n'
    "in the Software without restriction, including without limitation the rights\n"
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
    "copies of the Software, and to permit persons to whom the Software is\n"
    "furnished to do so, subject to the following conditions:\n"
    "\n"
    "The above copyright notice and this permission notice shall be included in all\n"
    "copies or substantial portions of the Software.\n"
    "\n"
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n'
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
    "SOFTWARE.\n"
)


def scan_tree(root: Path) -> Tuple[List[str], Dict[str, Tuple[str, object]]]:
    directories: List[str] = []
    entries: Dict[str, Tuple[str, object]] = {}

    def walk(directory: Path, prefix: str) -> None:
        with os.scandir(str(directory)) as iterator:
            items = sorted(iterator, key=lambda item: item.name)
        for item in items:
            relative = item.name if not prefix else prefix + "/" + item.name
            if item.is_symlink():
                entries[relative] = ("link", os.readlink(item.path))
            elif item.is_dir(follow_symlinks=False):
                directories.append(relative)
                walk(Path(item.path), relative)
            elif item.is_file(follow_symlinks=False):
                with open(item.path, "rb") as handle:
                    entries[relative] = ("file", handle.read())

    walk(root, "")
    return sorted(directories), entries


class DemoTreeTests(unittest.TestCase):
    def test_make_demo_check_passes(self):
        proc = run_tool("tools/make_demo.py", "--check")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertEqual(proc.stdout, "examples/proc is up to date (86 entries)\n")
        self.assertEqual(proc.stderr, "")

    def test_example_tree_shape(self):
        directories, entries = scan_tree(EXAMPLES)
        files = sorted(name for name, item in entries.items() if item[0] == "file")
        links = sorted(name for name, item in entries.items() if item[0] == "link")
        self.assertEqual(len(files), 45)
        self.assertEqual(len(links), 41)
        self.assertEqual(len(entries), 86)
        self.assertEqual(
            directories,
            [
                "1",
                "1/fd",
                "100",
                "100/fd",
                "2",
                "2/fd",
                "200",
                "200/fd",
                "300",
                "300/fd",
                "301",
                "301/fd",
                "50",
                "50/fd",
                "500",
                "net",
            ],
        )
        self.assertEqual(
            [name for name in files if not name.startswith("net/") and name.count("/") == 1],
            [
                "1/cgroup",
                "1/cmdline",
                "1/comm",
                "1/stat",
                "1/status",
                "100/cgroup",
                "100/cmdline",
                "100/comm",
                "100/stat",
                "100/status",
                "2/cgroup",
                "2/cmdline",
                "2/comm",
                "2/stat",
                "2/status",
                "200/cgroup",
                "200/cmdline",
                "200/comm",
                "200/stat",
                "200/status",
                "300/cgroup",
                "300/cmdline",
                "300/comm",
                "300/stat",
                "300/status",
                "301/cgroup",
                "301/cmdline",
                "301/comm",
                "301/stat",
                "301/status",
                "50/cgroup",
                "50/cmdline",
                "50/comm",
                "50/stat",
                "50/status",
                "500/cgroup",
                "500/cmdline",
                "500/comm",
                "500/stat",
                "500/status",
            ],
        )
        for name in ("net/tcp", "net/tcp6", "net/udp", "net/udp6", "net/unix"):
            self.assertIn(name, files)

    def test_example_tree_contents(self):
        worker = EXAMPLES / "301"
        self.assertEqual(
            (worker / "stat").read_text(encoding="utf-8").splitlines()[0][:12],
            "301 (nginx) ",
        )
        self.assertEqual((worker / "cmdline").read_bytes(), b"nginx: worker process\x00")
        self.assertEqual(
            (worker / "status").read_text(encoding="utf-8").splitlines()[0],
            "Name:\tnginx",
        )
        self.assertEqual(
            (worker / "cgroup").read_text(encoding="utf-8"),
            "0::/system.slice/nginx.service\n",
        )
        self.assertEqual(os.readlink(str(worker / "exe")), "/usr/sbin/nginx")
        self.assertEqual(os.readlink(str(worker / "cwd")), "/")
        self.assertEqual(os.readlink(str(worker / "fd" / "3")), "socket:[3001]")
        self.assertEqual(os.readlink(str(worker / "fd" / "4")), "/var/log/nginx/access.log")
        self.assertEqual(os.readlink(str(EXAMPLES / "1" / "fd" / "3")), "socket:[1001]")
        self.assertFalse((EXAMPLES / "2" / "exe").exists())
        self.assertFalse((EXAMPLES / "2" / "cwd").exists())
        self.assertFalse((EXAMPLES / "500" / "fd").exists())
        unix_text = (EXAMPLES / "net" / "unix").read_text(encoding="utf-8")
        self.assertIn("/run/dnsmasq.sock", unix_text)
        self.assertIn("/run/unowned.sock", unix_text)
        tcp_text = (EXAMPLES / "net" / "tcp").read_text(encoding="utf-8")
        self.assertIn("0A", tcp_text)
        self.assertIn("2001", tcp_text)
        self.assertTrue((EXAMPLES / "net" / "tcp6").is_file())
        self.assertTrue((EXAMPLES / "net" / "udp").is_file())
        self.assertTrue((EXAMPLES / "net" / "udp6").is_file())

    def test_generator_writes_and_checks_temporary_tree(self):
        with tempfile.TemporaryDirectory(prefix="procscope-demo-test-") as tmp:
            out = Path(tmp) / "proc"
            proc = run_tool("tools/make_demo.py", "--out", str(out))
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertEqual(proc.stdout, "wrote 86 entries to {}\n".format(out))
            self.assertEqual(proc.stderr, "")
            self.assertEqual(scan_tree(out), scan_tree(EXAMPLES))
            check = run_tool("tools/make_demo.py", "--out", str(out), "--check")
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)

    def test_generator_is_deterministic(self):
        with tempfile.TemporaryDirectory(prefix="procscope-demo-a-") as first:
            with tempfile.TemporaryDirectory(prefix="procscope-demo-b-") as second:
                for directory in (first, second):
                    proc = run_tool("tools/make_demo.py", "--out", directory)
                    self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
                    self.assertEqual(proc.stderr, "")
                self.assertEqual(scan_tree(Path(first)), scan_tree(Path(second)))

    def test_check_demo_detects_extra_missing_or_modified_entries(self):
        for case in (
            "extra_file",
            "extra_dir",
            "missing_file",
            "changed_file",
            "changed_link",
        ):
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory(prefix="procscope-demo-stale-") as tmp:
                    copy = Path(tmp) / "proc"
                    shutil.copytree(str(EXAMPLES), str(copy), symlinks=True)
                    if case == "extra_file":
                        (copy / "extra.txt").write_text("stray", encoding="utf-8")
                    elif case == "extra_dir":
                        (copy / "999").mkdir()
                    elif case == "missing_file":
                        (copy / "net" / "unix").unlink()
                    elif case == "changed_file":
                        path = copy / "301" / "comm"
                        path.write_text("other\n", encoding="utf-8")
                    else:
                        path = copy / "301" / "exe"
                        path.unlink()
                        os.symlink("/usr/bin/other", str(path))
                    proc = run_tool("tools/make_demo.py", "--out", str(copy), "--check")
                    self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                    self.assertIn("out of date", proc.stdout)
                    self.assertEqual(proc.stderr, "")
                    if case == "extra_file":
                        self.assertIn("extra      extra.txt", proc.stdout)
                    elif case == "extra_dir":
                        self.assertIn("extra      999/", proc.stdout)
                    elif case == "missing_file":
                        self.assertIn("missing    net/unix", proc.stdout)
                    elif case == "changed_file":
                        self.assertIn("changed    301/comm", proc.stdout)
                    else:
                        self.assertIn("changed    301/exe", proc.stdout)
                        self.assertIn("link target '/usr/bin/other'", proc.stdout)

    def test_check_demo_missing_or_non_directory(self):
        with tempfile.TemporaryDirectory(prefix="procscope-demo-missing-") as tmp:
            missing = Path(tmp) / "proc-not-here"
            proc = run_tool("tools/make_demo.py", "--out", str(missing), "--check")
            self.assertEqual(proc.returncode, 1)
            self.assertIn("does not exist", proc.stdout)
            self.assertEqual(proc.stderr, "")
            regular = Path(tmp) / "file"
            regular.write_text("x", encoding="utf-8")
            proc = run_tool("tools/make_demo.py", "--out", str(regular), "--check")
            self.assertEqual(proc.returncode, 1)
            self.assertIn("is not a directory", proc.stdout)
            self.assertEqual(proc.stderr, "")


class DocumentationTests(unittest.TestCase):
    def test_check_readme_script_matches_current_output(self):
        proc = run_tool("scripts/check_readme.py")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "6 of 6 documented command blocks match real output\n")
        self.assertEqual(proc.stderr, "")

    def test_readme_documents_commands_sections_and_behavior(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        for phrase in (
            "# procscope",
            "## Purpose",
            "## Problem",
            "## Features",
            "## How it works",
            "## Requirements",
            "## Installation",
            "## Quick start",
            "## CLI reference",
            "## JSON output",
            "## Configuration",
            "## Security notes",
            "## Limitations",
            "## Development",
            "## License",
            "procscope ps [options]",
            "procscope tree [PID] [options]",
            "procscope cgroups [options]",
            "procscope sockets [--protocol P] [--pid PID] [options]",
            "procscope fds PID [options]",
            "procscope stats [options]",
            "procscope snapshot [options]",
            "procscope --json stats --root examples/proc",
            "--root",
            "--json",
            "--protocol",
            "--pid",
            "Python 3.9",
            "No third-party packages",
            "MIT",
            "0.1.0",
            "read-only",
            "offline",
            "deterministic",
            "attached_sockets",
            "socket:[inode]",
            "proc_root",
            "Exit codes",
            "examples/proc",
            "tcp6",
            "udp6",
            "unix",
            "cannot read file descriptors for process N",
            "pid must be a positive integer",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("@@" + "media", text)
        self.assertNotIn("TO" + "DO", text)

    def test_readme_console_blocks_are_only_the_checked_ones(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        blocks = text.split("```console\n")[1:]
        self.assertEqual(len(blocks), 6)
        commands = [block.splitlines()[0] for block in blocks]
        self.assertEqual(
            commands,
            [
                "$ procscope ps --root examples/proc",
                "$ procscope tree 300 --root examples/proc",
                "$ procscope cgroups --root examples/proc",
                "$ procscope sockets --root examples/proc",
                "$ procscope fds 301 --root examples/proc",
                "$ procscope --json stats --root examples/proc",
            ],
        )

    def test_readme_json_example_matches_cli(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        parts = text.split("```json\n")
        blocks = [part.split("```")[0] for part in parts[1:]]
        self.assertEqual(len(blocks), 1)
        documented = json.loads(blocks[0])
        proc = run_tool("-m", "procscope", "--json", "stats", "--root", "examples/proc")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), documented)
        self.assertEqual(list(documented), ["ok", "proc_root", "stats"])
        self.assertTrue(documented["ok"])
        self.assertEqual(documented["proc_root"], "examples/proc")
        self.assertEqual(
            list(documented["stats"]),
            [
                "processes",
                "cgroups",
                "sockets",
                "attached_sockets",
                "threads",
                "rss_kb",
            ],
        )
        self.assertEqual(documented["stats"]["processes"], 8)
        self.assertEqual(documented["stats"]["attached_sockets"], 8)

    def test_changelog_is_current(self):
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertTrue(
            text.startswith("# Changelog\n\n## 0.1.0 — 2026-12-16\n\nInitial release.\n")
        )
        for phrase in (
            "`procscope ps`",
            "`tree [PID]`",
            "`snapshot`",
            "Process metadata",
            "accepted before or after the subcommand",
            "File descriptor classification",
            "attribution through `socket:[inode]` links",
            "IPv4, IPv6 and Unix socket tables",
            "Deterministic synthetic proc tree",
            "matrix for Python 3.9, 3.11, 3.13 and 3.14.",
            "Python 3.9, 3.11, 3.13 and 3.14.",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertEqual(
            text.rstrip("\n").splitlines()[-1],
            "- Python 3.9+, zero runtime dependencies, {} unit tests; MIT licensed.".format(
                EXPECTED_UNIT_TESTS
            ),
        )

    def test_ci_workflow_shape(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for phrase in (
            'python-version: ["3.9", "3.11", "3.13", "3.14"]',
            "actions/checkout@v7",
            "actions/setup-python@v7",
            "python -m pip install -e .",
            "python -m unittest discover -s tests -t . -v",
            "procscope --version",
            "procscope ps --root examples/proc",
            "procscope tree 300 --root examples/proc",
            "procscope cgroups --root examples/proc",
            "procscope sockets --root examples/proc",
            "procscope sockets --protocol tcp --pid 301 --root examples/proc",
            "procscope fds 301 --root examples/proc",
            "procscope --json stats --root examples/proc",
            "procscope snapshot --root examples/proc",
            "procscope fds 500 --root examples/proc",
            "procscope sockets --protocol icmp --root examples/proc",
            "test $? -eq 1",
            "test $? -eq 2",
            'python-version: "3.12"',
            "python tools/make_demo.py --check",
            "python scripts/check_readme.py",
            "ruff==0.17.7",
            "ruff check .",
            "ruff format --check .",
        ):
            self.assertIn(phrase, text, phrase)

    def test_publish_script_metadata(self):
        path = ROOT / "publish.sh"
        text = path.read_text(encoding="utf-8")
        for phrase in (
            'REPO="davidpluharik-wq/procscope"',
            "v0.1.0",
            "Read-only Linux process-tree explorer with cgroup grouping, fd and socket attribution",
            '"linux","procfs","processes","system-monitoring","cli","cgroups","sockets","diagnostics"',
            "8 topics",
            "repository exists",
            "already exists",
            "set -euo pipefail",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("git push --force", text)
        self.assertEqual(text.count('"names":'), 1)
        self.assertTrue(path.stat().st_mode & 0o111)
        proc = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)


class PackagingTests(unittest.TestCase):
    def pyproject(self) -> str:
        return (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    def test_readme_is_shipped_as_project_readme(self):
        pyproject = self.pyproject()
        self.assertIn('readme = "README.md"', pyproject)
        self.assertIn('procscope = "procscope.cli:main"', pyproject)
        self.assertIn('license-files = ["LICENSE"]', pyproject)
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        for phrase in (
            "include LICENSE",
            "include README.md",
            "include CHANGELOG.md",
            "include examples/proc/net/tcp",
            "include examples/proc/*/stat",
            "include examples/proc/*/cwd",
            "include examples/proc/*/fd/*",
            "recursive-include tests *.py",
            "recursive-include scripts *.py",
            "recursive-include tools *.py",
        ):
            self.assertIn(phrase, manifest, phrase)
        self.assertNotIn("recursive-include examples", manifest)

    def test_pyproject_metadata(self):
        pyproject = self.pyproject()
        for phrase in (
            'name = "procscope"',
            'version = "0.1.0"',
            'requires-python = ">=3.9"',
            'license = "MIT"',
            "David Pluhařík",
            "https://github.com/davidpluharik-wq/procscope",
            "Read-only Linux process-tree explorer",
            "line-length = 100",
            'target-version = "py39"',
            'select = ["E", "F", "I", "B"]',
            'ignore = ["E501"]',
            'known-first-party = ["procscope"]',
            'procscope = ["py.typed"]',
            'packages = ["procscope"]',
            '"procfs"',
            '"cgroups"',
            '"sockets"',
            '"cli"',
            '"file-descriptors"',
        ):
            self.assertIn(phrase, pyproject, phrase)

    def test_no_runtime_dependencies_declared(self):
        pyproject = self.pyproject()
        self.assertNotIn("dependencies =", pyproject)
        self.assertNotIn("[project.optional-dependencies]", pyproject)

    def test_package_imports_only_stdlib(self):
        allowed = {
            "__future__",
            "argparse",
            "errno",
            "json",
            "os",
            "pathlib",
            "socket",
            "stat",
            "sys",
            "typing",
            "procscope",
        }
        for path in sorted((ROOT / "procscope").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                for name in names:
                    self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_package_module_list(self):
        names = sorted(path.name for path in (ROOT / "procscope").glob("*.py"))
        self.assertEqual(
            names,
            [
                "__init__.py",
                "__main__.py",
                "cli.py",
                "errors.py",
                "procfs.py",
                "render.py",
                "snapshot.py",
                "sockets.py",
                "textutil.py",
            ],
        )

    def test_tools_and_scripts_import_only_stdlib(self):
        allowed = {
            "__future__",
            "argparse",
            "os",
            "pathlib",
            "socket",
            "subprocess",
            "sys",
            "typing",
            "procscope",
        }
        for directory in ("tools", "scripts"):
            for path in sorted((ROOT / directory).glob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    names = []
                    if isinstance(node, ast.Import):
                        names = [alias.name.split(".")[0] for alias in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        names = [node.module.split(".")[0]]
                    for name in names:
                        self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_tests_import_only_stdlib_or_package(self):
        allowed = {
            "__future__",
            "ast",
            "contextlib",
            "errno",
            "io",
            "json",
            "os",
            "pathlib",
            "shutil",
            "subprocess",
            "sys",
            "tempfile",
            "typing",
            "unittest",
            "procscope",
            "tests",
        }
        for path in sorted((ROOT / "tests").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                for name in names:
                    self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_version_is_consistent(self):
        self.assertEqual(__version__, "0.1.0")
        init = (ROOT / "procscope" / "__init__.py").read_text(encoding="utf-8")
        self.assertIn('__version__ = "0.1.0"', init)
        self.assertTrue((ROOT / "procscope" / "py.typed").is_file())
        self.assertEqual((ROOT / "procscope" / "py.typed").read_bytes(), b"")
        self.assertEqual((ROOT / "LICENSE").read_text(encoding="utf-8"), MIT_TEXT)


if __name__ == "__main__":
    unittest.main()
