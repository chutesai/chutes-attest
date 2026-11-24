"""chutes-attest's report_data tag table: every vector of the fixture recomputes from it."""

import json
from pathlib import Path

from chutes_attest import report_data_tags as tags

ROOT = Path(__file__).resolve().parents[2]
_FIXTURE = ROOT / "tests" / "fixtures" / "report_data_tags_v1.json"



def test_copy_matches_fixture():
    """Every protocol, grammar and vector of the fixture."""
    fixture = json.loads(_FIXTURE.read_text(encoding="ascii"))
    assert fixture["version"] == tags.REPORT_DATA_TAG_VERSION == 1
    assert (
        fixture["grammar"] == tags.TAG_GRAMMAR == "chutes-report-data/{protocol}-v1\0"
    )
    assert fixture["label_grammar"] == tags.TAG_LABEL_GRAMMAR
    assert fixture["signature_domain_grammar"] == tags.SIGNATURE_DOMAIN_GRAMMAR
    assert fixture["protocols"] == list(tags.PROTOCOLS)
    assert set(fixture["applied"]) == tags.APPLIED
    assert set(fixture["defined"]) == tags.DEFINED
    assert set(fixture["reserved"]) == tags.RESERVED
    assert {
        name: value.encode("ascii") for name, value in fixture["legacy_tags"].items()
    } == tags.LEGACY_TAGS
    assert fixture["vectors"], "fixture carries no vectors"
    for vector in fixture["vectors"]:
        protocol = vector["protocol"]
        assert tags.tag(protocol).decode("ascii") == vector["tag"]
        assert tags.tag_label(protocol) == vector["label"]
        slot = tags.report_data_nonce(
            protocol, vector["nonce"], vector["commitment_sha256"]
        )
        assert slot == vector["slot"], protocol
    assert tags.PUBLIC_QUOTE_TAG == tags.tag("public-quote")
    assert "public-quote" in tags.APPLIED
