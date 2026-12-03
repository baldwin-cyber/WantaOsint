"""Wanta OSINT - Windows/Linux/macOS masaustu giris noktasi."""

import os
import sys

_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "src")
if os.path.isdir(_SRC) and _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from wanta_osint.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
