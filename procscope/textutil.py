"""Small file, symlink and pid helpers with stable error messages."""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path
from typing import Optional

from procscope.errors import InputError, ProcessNotFound


def describe_os_error(exc: OSError) -> str:
    if exc.errno == errno.ENOENT:
        return "file not found"
    if exc.errno == errno.EACCES:
        return "permission denied"
    if exc.errno == errno.EISDIR:
        return "is a directory"
    if exc.errno == errno.ENOTDIR:
        return "not a directory"
    if exc.errno == errno.EIO:
        return "Input/output error"
    return exc.strerror or str(exc)


def validate_pid(value: object) -> int:
    if isinstance(value, bool):
        raise InputError("pid must be a positive integer")
    if isinstance(value, int):
        pid = value
    elif isinstance(value, str):
        if not value or any(character not in "0123456789" for character in value):
            raise InputError("pid must be a positive integer")
        pid = int(value, 10)
    else:
        raise InputError("pid must be a positive integer")
    if pid < 1:
        raise InputError("pid must be a positive integer")
    return pid


def read_bytes(path: Path) -> Optional[bytes]:
    try:
        with open(str(path), "rb") as handle:
            return handle.read()
    except OSError:
        return None


def read_text(path: Path) -> Optional[str]:
    raw = read_bytes(path)
    if raw is None:
        return None
    return raw.decode("utf-8", "replace")


def read_link_text(path: Path) -> Optional[str]:
    try:
        return os.readlink(str(path))
    except OSError:
        return None


class ProcRoot:
    """Resolve a proc filesystem root and validate that it is a directory."""

    def __init__(self, root: str) -> None:
        self.path = Path(root)
        try:
            info = os.stat(str(self.path))
        except OSError as exc:
            raise InputError(
                "cannot read proc root {}: {}".format(root, describe_os_error(exc))
            ) from None
        if not stat.S_ISDIR(info.st_mode):
            raise InputError("cannot read proc root {}: not a directory".format(root))
        self.label = root
        if self.path.is_absolute():
            try:
                self.label = self.path.relative_to(Path.cwd()).as_posix()
            except ValueError:
                self.label = root

    def pid_dir(self, pid: int) -> Path:
        return self.path / str(pid)

    def pid_exists(self, pid: int) -> bool:
        return self.pid_dir(pid).is_dir()

    def require_pid(self, pid: int) -> Path:
        if not self.pid_exists(pid):
            raise ProcessNotFound("process {} not found".format(pid))
        return self.pid_dir(pid)
