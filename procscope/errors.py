"""Error types shared by procscope's reader, renderer and CLI."""

from __future__ import annotations


class ProcScopeError(Exception):
    """Base class for expected procscope failures."""

    exit_code = 2


class InputError(ProcScopeError):
    """Invalid command line input or unreadable proc root."""


class ProcessNotFound(ProcScopeError):
    """A requested process id does not exist in the proc root."""

    exit_code = 1
