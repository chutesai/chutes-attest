"""The SNP policy vectors evaluate as recorded on this package's snp_policy module."""

import hashlib
import json
from pathlib import Path

import pytest
from chutes_attest.snp_policy import (
    SNP_ABI_REVISION_RECONCILED,
    SNP_POLICY_MODULE_VERSION,
    SUPPORTED_REPORT_VERSIONS,
    SnpPinPolicy,
    SnpPlatformBaseline,
    evaluate_snp_policy,
    extract_report_fields,
)

REPO = Path(__file__).resolve().parents[2]
VECTOR_DIR = (
    REPO / "tests" / "vectors" / "snp_policy" / f"v{SNP_POLICY_MODULE_VERSION}"
)


def test_index_pins_every_vector():
    index = json.loads((VECTOR_DIR / "index.json").read_text())
    assert index["module_version"] == SNP_POLICY_MODULE_VERSION == 3
    assert index["abi_revision"] == SNP_ABI_REVISION_RECONCILED == "1.59"
    assert SUPPORTED_REPORT_VERSIONS == frozenset({2, 3, 5})
    for name, digest in index["files"].items():
        assert (
            hashlib.sha256((VECTOR_DIR / name).read_bytes()).hexdigest() == digest
        ), name


@pytest.mark.parametrize(
    "vector_name",
    sorted(
        path.stem for path in VECTOR_DIR.glob("*.json") if path.name != "index.json"
    ),
)
def test_each_vector_matches_expected_checks(vector_name):
    """Every vector's checks and verdict match its recorded expectation."""
    vector = json.loads(
        (VECTOR_DIR / f"{vector_name}.json").read_text(encoding="utf-8")
    )
    assert vector["name"] == vector_name
    assert vector["source"] in {"real", "synthetic"}
    if "expected_error" in vector:
        assert vector["expected_error"] == "from_mapping"
        with pytest.raises(ValueError):
            SnpPinPolicy.from_mapping(vector["pin"])
        return
    signed_data = bytes.fromhex(vector["signed_data_hex"])
    assert len(signed_data) == 0x2A0
    fields = extract_report_fields(signed_data + b"\x00" * (1184 - len(signed_data)))
    assert fields.signed_data == signed_data
    baseline = (
        SnpPlatformBaseline(**vector["baseline"])
        if vector["baseline"] is not None
        else None
    )
    checks = evaluate_snp_policy(
        fields,
        SnpPinPolicy.from_mapping(vector["pin"]),
        baseline,
        matched_model=vector["matched_model"],
        vcek_product_name=vector["vcek_product_name"],
        expected_chip_id=vector["expected_chip_id"],
    )
    assert [{"name": check.name, "passed": check.passed} for check in checks] == vector[
        "expected_checks"
    ]
