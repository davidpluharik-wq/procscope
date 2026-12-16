"""Run the procscope command line interface as a module."""

from __future__ import annotations

import sys

from procscope.cli import main

if __name__ == "__main__":
    sys.exit(main())
