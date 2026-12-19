"""The QE ISVSVN of a TDX quote's authenticated QE report, at the offsets the quote's version gives.

The module-identity fallback (``resolve_authenticated_qe_tcb_status``) reads it after dcap-qvl
verified the quote. A v4 quote's authentication data follows its TD 1.0 report; a v5 quote's
follows the body its descriptor names (a TD 1.0 or a TD 1.5 report). Any other version or body is
refused, never read at the v4 offsets.
"""

import base64
import struct

import pytest

from chutes_attest import tdx_policy
from tests.unit import inference_vectors as vec

HEADER, TD10, TD15 = 48, 584, 648


def _v4() -> bytes:
    return base64.b64decode(vec.load("h200-1.6.0").entry()["quote"])


def _v5(v4: bytes, body_type: int, size: int, padding: int) -> bytes:
    header = struct.pack("<H", 5) + v4[2:HEADER]
    body = v4[HEADER : HEADER + TD10] + bytes(padding)
    return header + struct.pack("<HI", body_type, size) + body + v4[HEADER + TD10 :]


def test_a_v5_quote_is_read_at_its_own_offsets():
    v4 = _v4()
    expected = tdx_policy.extract_tdx_v4_qe_isv_svn(v4)
    assert tdx_policy.extract_tdx_v4_qe_isv_svn(_v5(v4, 2, TD10, 0)) == expected
    assert tdx_policy.extract_tdx_v4_qe_isv_svn(_v5(v4, 3, TD15, TD15 - TD10)) == expected
    # Read at the v4 offsets, the same v5 bytes name no QE report.
    shifted = struct.pack("<H", 4) + _v5(v4, 2, TD10, 0)[2:]
    with pytest.raises(tdx_policy.TdxPolicyError):
        tdx_policy.extract_tdx_v4_qe_isv_svn(shifted)


@pytest.mark.parametrize(
    "change",
    [
        lambda v4: struct.pack("<H", 3) + v4[2:],
        lambda v4: struct.pack("<H", 6) + v4[2:],
        lambda v4: _v5(v4, 2, TD15, TD15 - TD10),
        lambda v4: _v5(v4, 1, TD10, 0),
        lambda v4: (struct.pack("<H", 5) + v4[2:HEADER])[: HEADER + 2],
    ],
)
def test_another_version_or_body_is_refused(change):
    with pytest.raises(tdx_policy.TdxPolicyError):
        tdx_policy.extract_tdx_v4_qe_isv_svn(change(_v4()))
