"""Shared test setup: the synthetic-evidence builders in ``tests/fixtures`` import by module name.

Appended, never prepended, so no fixture module shadows a standard-library or installed module.
"""

import sys
from pathlib import Path

_FIXTURES = Path(__file__).resolve().parent / "fixtures"
if str(_FIXTURES) not in sys.path:
    sys.path.append(str(_FIXTURES))
