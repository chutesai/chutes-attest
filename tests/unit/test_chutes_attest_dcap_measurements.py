"""DCAP-authenticated TDX measurements must all match the locally parsed quote."""

import sys
from pathlib import Path

import pytest

_ATTEST_SRC = Path(__file__).resolve().parents[2]
if str(_ATTEST_SRC) not in sys.path:
    sys.path.insert(0, str(_ATTEST_SRC))

verifier = pytest.importorskip("chutes_attest.verifier")

_PARSED = {
    "mrtd": "A" * 96,
    "rtmr0": "B" * 96,
    "rtmr1": "C" * 96,
    "rtmr2": "D" * 96,
    "rtmr3": "E" * 96,
}
_DCAP = {
    "mr_td": _PARSED["mrtd"],
    "rt_mr0": _PARSED["rtmr0"],
    "rt_mr1": _PARSED["rtmr1"],
    "rt_mr2": _PARSED["rtmr2"],
    "rt_mr3": _PARSED["rtmr3"],
}


def test_requires_all_dcap_measurements_and_accepts_case_normalization():
    assert verifier.dcap_measurements_match(
        {name: value.lower() for name, value in _DCAP.items()},
        _PARSED,
    )


@pytest.mark.parametrize("field", tuple(_DCAP))
def test_rejects_each_missing_mandatory_dcap_measurement(field):
    dcap = dict(_DCAP)
    del dcap[field]
    assert verifier.dcap_measurements_match(dcap, _PARSED) is False


@pytest.mark.parametrize("bad_value", ("", None, 1, [], {}))
def test_rejects_malformed_mandatory_dcap_measurement(bad_value):
    dcap = dict(_DCAP)
    dcap["rt_mr2"] = bad_value
    assert verifier.dcap_measurements_match(dcap, _PARSED) is False


@pytest.mark.parametrize("field", tuple(_DCAP))
def test_rejects_each_mismatched_dcap_measurement(field):
    dcap = dict(_DCAP)
    dcap[field] = "F" * 96
    assert verifier.dcap_measurements_match(dcap, _PARSED) is False
