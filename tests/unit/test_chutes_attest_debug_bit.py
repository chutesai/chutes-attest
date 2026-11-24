"""TDX DEBUG-bit parsing.

dcap-qvl serializes td_attributes in little-endian memory order (byte[0] first), so the DEBUG bit
(TDX_ATTR_DEBUG_BIT = bit 0) lives in the first hex byte. Parsing the hex string big-endian
(int(x, 16)) tests the wrong end and lets a debug TD, whose memory the host can read, pass.
"""

import sys
from pathlib import Path

import pytest

_ATTEST_SRC = Path(__file__).resolve().parents[2]
if str(_ATTEST_SRC) not in sys.path:
    sys.path.insert(0, str(_ATTEST_SRC))

verifier = pytest.importorskip("chutes_attest.verifier")


def test_debug_td_rejected():
    """'0100000000000000' is a debug TD (DEBUG bit set in byte[0]); must be flagged."""
    assert verifier._is_debug("0100000000000000") is True


def test_normal_gcp_td_not_debug():
    """The normal GCP value (SEPT_VE_DISABLE, bit 28) must NOT be flagged as debug."""
    assert verifier._is_debug("0000001000000000") is False


def test_endianness_no_false_positive():
    """A bit in the LAST byte (bit 56+) is not DEBUG; big-endian parsing would misread it."""
    assert verifier._is_debug("0000000000000001") is False


def test_missing_or_unparseable_fails_closed():
    assert verifier._is_debug("") is True
    assert verifier._is_debug("zz") is True
