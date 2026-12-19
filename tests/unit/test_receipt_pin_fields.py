"""Which fields of a receipt's ``expected_measurements`` row, and of a served platform-contract pin,
a verifier reads: only those a signed payload covers.

``verify_receipt`` compares a row's measurement values with the signed provenance (and, for a row
captured on hardware, with the capture's digest). A row with any other field is refused, so a
verifier never reads a value only the receipt key signed; ``runtime_verifier.measurement_manifest``
reads the row's own top-level values only. An SNP row's
VMPL and ID-key digest are compared with the signed launch contract, and a VMPL no signed payload
covers must be 0. A served pin carries only the signed row's values (``runtime_events`` included)
and the serving configuration's labels.

The receipts here are minimal and unsigned by cosign: ``_signed_record`` is replaced by a reader
of the payload, and the envelope is signed by a throwaway Ed25519 key. A receipt that passes the
row checks stops at the L0 publication (it carries none), which is how the tests tell the two
apart.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chutes_attest import receipt as receipts
from chutes_attest import runtime_verifier as runtime
from tests.unit import runtime_bundle_kit as kit

HEX96 = "A" * 96
IMAGE = "e" * 64
CREATED = "2026-12-19T00:00:00.000000Z"
L0_REFUSAL = "receipt_l0_signature: receipt carries no L0 publication"


@pytest.fixture
def unsigned_records(monkeypatch):
    """Provenance, reproduction and qualification payloads read without cosign."""
    monkeypatch.setattr(
        receipts, "_signed_record", lambda entry, *args, **kwargs: json.loads(entry["payload"])
    )


@pytest.fixture
def receipt_key(tmp_path):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "receipt.pub"
    path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return key, path


def _provenance(tee_type: str, *, provider="bare-metal", schema_version=2, launch=None):
    if tee_type == "tdx":
        values = {
            "mrtd": HEX96,
            "boot_rtmrs": {"RTMR0": HEX96, "RTMR1": HEX96, "RTMR2": HEX96, "RTMR3": "0" * 96},
            "runtime_rtmrs": {"RTMR3": HEX96},
        }
    else:
        values = {"measurement": HEX96}
    document = {
        "schema_version": schema_version,
        "image": {"sha256": IMAGE},
        "role": "chute",
        "tee_type": tee_type,
        "provider": provider,
        "version": "1.0.0",
        "build_flags": {"debug_build": False},
        "measurements": [{"name": "shape", "values": values}],
    }
    if launch is not None:
        document["launch_contract"] = launch
    return document


def _row(tee_type: str, *, provider="bare-metal", **changes):
    row = {
        "name": "shape",
        "role": "chute",
        "image_sha256": IMAGE,
        "tee_type": tee_type,
        "provider": provider,
        "origin": "provider-published" if provider == "gcp" else "predicted-only",
        "reproduced": False,
        "config_fingerprint": "c" * 64,
        **{field: None for field in receipts.CAPTURE_PIN_VALUE_FIELDS},
    }
    if tee_type == "tdx":
        row.update(
            mrtd=HEX96, rtmr0=HEX96, rtmr1=HEX96, rtmr2=HEX96, boot_rtmr3="0" * 96,
            runtime_rtmr3=HEX96,
        )  # fmt: skip
    else:
        row.update(
            measurement=HEX96,
            policy=196608,
            processor_model="Genoa",
            min_tcb={"bootloader": 12, "tee": 0, "snp": 30, "microcode": 88},
            expected_vmpl=0,
        )
    row.update(changes)
    return row


def _receipt(key, provenance: dict, row: dict) -> receipts.ReleaseReceipt:
    payload = receipts.canonical_bytes(provenance).decode("ascii")
    body = {
        "schema": "chutes.release-receipt.v1",
        "version": 1,
        "release_id": "release",
        "channel": "stable",
        "tee_type": provenance["tee_type"],
        "compute_type": "cpu",
        "supersedes_receipt_id": None,
        "source": {"status": "not-declared"},
        "build_inputs": {"status": "not-declared"},
        "artifacts": [{"role": "chute", "sha256": IMAGE, "version": "1.0.0", "debug": False}],
        "l0": None,
        "launch_profiles": [
            {
                "role": "chute",
                "measurement_name": "shape",
                "profile_id": "shape",
                "shape_id": None,
                "gpu_count": 0,
                "expected_gpus": [],
            }
        ],
        "expected_measurements": [row],
        "provenance": [
            {
                "role": "chute",
                "payload": payload,
                "payload_sha256": hashlib.sha256(payload.encode()).hexdigest(),
                "signature": "unchecked",
            }
        ],
        "reproduction": {"records": [], "matched": False},
        "qualification": {"status": "predicted-only", "bundles": [], "records": []},
        "posture": {"debug": False, "rc": False, "dev_overrides_applied": False, "unsigned_debug": False},
    }  # fmt: skip
    receipt_id = hashlib.sha256(receipts.canonical_bytes(body)).hexdigest()
    transparency = {"mode": "none", "entries": []}
    private, _ = key
    signature = private.sign(receipts.receipt_envelope_message(receipt_id, CREATED, transparency))
    return receipts.ReleaseReceipt(
        receipt_id=receipt_id,
        document=body,
        created_at=CREATED,
        transparency=transparency,
        receipt_signature={
            "key_id": receipts._key_id(private.public_key()),
            "algorithm": "ed25519",
            "version": 2,
            "signature": base64.b64encode(signature).decode(),
        },
    )


def _outcome(receipt_key, provenance, row) -> str:
    with pytest.raises(receipts.ReceiptVerificationError) as raised:
        receipts.verify_receipt(
            _receipt(receipt_key, provenance, row),
            provenance_pubkey="unused.pub",
            receipt_pubkey=receipt_key[1],
            require_transparency=False,
        )
    return str(raised.value)


SNP_LAUNCH = {"policy": 196608, "expected_vmpl": 0, "id_key_digest": None}


def test_rows_of_only_covered_fields_pass_the_row_checks(unsigned_records, receipt_key):
    assert _outcome(receipt_key, _provenance("tdx"), _row("tdx")) == L0_REFUSAL
    assert (
        _outcome(receipt_key, _provenance("tdx"), _row("tdx", runtime_events="chutes-runtime-events/v1"))
        == L0_REFUSAL
    )
    assert (
        _outcome(receipt_key, _provenance("sev-snp", launch=SNP_LAUNCH), _row("sev-snp"))
        == L0_REFUSAL
    )


@pytest.mark.parametrize(
    "extra",
    [
        # A nested block of values the provenance never signed.
        {"measurements": {"mrtd": "B" * 96, "rtmr0": "B" * 96, "rtmr1": "B" * 96,
                          "rtmr2": "B" * 96, "runtime_rtmr3": "B" * 96}},
        {"td_identity": {"mr_owner": "C" * 96}},
        {"rtmr0_alternatives": ["D" * 96]},
        {"anything_else": 1},
    ],
)  # fmt: skip
def test_a_row_with_a_field_no_signed_payload_covers_is_refused(unsigned_records, receipt_key, extra):
    outcome = _outcome(receipt_key, _provenance("tdx"), _row("tdx", **extra))
    assert outcome == (
        "receipt_provenance_signature: an expected measurement carries a field no signed "
        "payload covers"
    )


def test_an_unknown_runtime_event_protocol_is_refused(unsigned_records, receipt_key):
    outcome = _outcome(receipt_key, _provenance("tdx"), _row("tdx", runtime_events="v2"))
    assert "unknown runtime-event protocol" in outcome


def test_an_snp_rows_vmpl_and_id_key_follow_the_signed_launch_contract(unsigned_records, receipt_key):
    provenance = _provenance("sev-snp", launch=SNP_LAUNCH)
    for change in ({"expected_vmpl": 1}, {"id_key_digest": "F" * 96}):
        outcome = _outcome(receipt_key, provenance, _row("sev-snp", **change))
        assert outcome == (
            "receipt_provenance_signature: expected measurements differ from signed provenance"
        )
    signed = dict(SNP_LAUNCH, id_key_digest="F" * 96)
    assert (
        _outcome(receipt_key, _provenance("sev-snp", launch=signed), _row("sev-snp", id_key_digest="F" * 96))
        == L0_REFUSAL
    )


def test_a_vmpl_no_signed_payload_covers_must_be_zero(unsigned_records, receipt_key):
    """A Google Cloud SNP row: its provenance carries no launch contract and no capture binds it."""
    provenance = _provenance("sev-snp", provider="gcp", schema_version=1)
    assert _outcome(receipt_key, provenance, _row("sev-snp", provider="gcp")) == L0_REFUSAL
    outcome = _outcome(receipt_key, provenance, _row("sev-snp", provider="gcp", expected_vmpl=2))
    assert outcome == (
        "receipt_provenance_signature: an SNP expected measurement names a VMPL no signed "
        "payload covers"
    )


# ---------------------------------------------------------------- the manifest a row stands for


PLATFORM = SimpleNamespace(
    image_sha256=IMAGE, image_version="1.0.0", provider="bare-metal", tee_type="tdx"
)


def test_the_manifest_reads_the_rows_own_values():
    manifest = runtime.measurement_manifest(_row("tdx"), PLATFORM)
    assert manifest.measurements.as_upper()["mrtd"] == HEX96
    assert manifest.measurements.td_identity is None
    assert manifest.runtime_events is None
    events = runtime.measurement_manifest(
        _row("tdx", runtime_events="chutes-runtime-events/v1"), PLATFORM
    )
    assert events.runtime_events.protocol == "chutes-runtime-events/v1"


@pytest.mark.parametrize(
    "extra",
    [
        {"measurements": {"mrtd": "B" * 96}},
        {"td_identity": {"mr_owner": "C" * 96}},
        {"rtmr0_alternatives": ["D" * 96]},
    ],
)
def test_the_manifest_never_reads_a_field_no_signed_payload_covers(extra):
    with pytest.raises(ValueError, match="no signed payload covers"):
        runtime.measurement_manifest(_row("tdx", **extra), PLATFORM)


def test_the_manifest_names_only_a_known_runtime_event_protocol():
    for value in ("v2", {"protocol": "chutes-runtime-events/v1"}):
        with pytest.raises(ValueError, match="unknown runtime-event protocol"):
            runtime.measurement_manifest(_row("tdx", runtime_events=value), PLATFORM)


def test_a_nested_block_in_the_selected_row_fails_the_runtime_verification(monkeypatch):
    """With the receipt check stubbed as passing, a row carrying a nested block of other values is
    refused, never read."""
    kit.stub_verdicts(monkeypatch)
    value, _key = kit.signed_bundle()
    receipt = kit.release_receipt(value)
    changed = copy.deepcopy(receipt.document)
    changed["expected_measurements"][0]["measurements"] = {
        name: "B" * 96 for name in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "runtime_rtmr3")
    }
    receipt = receipt.model_copy(update={"document": changed})
    result = asyncio.run(
        runtime.verify_runtime_bundle(
            value,
            nonce="c" * 64,
            intent=kit.intent(receipt),
            receipts=[receipt],
            receipt_pubkey="receipt.pub",
            provenance_pubkey="provenance.pub",
        )
    )
    assert result.passed is False
    assert result.checks[-1].name == "runtime_evidence"
    assert "no signed payload covers" in result.checks[-1].detail


# ----------------------------------------------------------------------- served platform pins


def _served(row: dict, **extra) -> dict:
    pin = {field: row.get(field) for field in receipts.SIGNED_PIN_FIELDS}
    pin.update(name=row["name"], image_sha256=row["image_sha256"], version="1.0.0", vcpus=1)
    pin.update(extra)
    return {key: value for key, value in pin.items() if value is not None or key in row}


def _document(row: dict) -> dict:
    return {"expected_measurements": [row], "posture": {"debug": False}}


def test_a_served_pin_of_the_signed_values_and_labels_binds():
    for row in (_row("tdx"), _row("tdx", runtime_events="chutes-runtime-events/v1"), _row("sev-snp")):
        receipts._bind_served_pins({"pins": [_served(row)]}, _document(row), row["tee_type"])


@pytest.mark.parametrize(
    "extra",
    [
        {"td_identity": {"mr_owner": "C" * 96}},
        {"measurements": {"mrtd": "B" * 96}},
        {"rtmr0_alternatives": ["D" * 96]},
        {"gcp_rtmr0_alternatives": [{"profile_id": "x"}]},
        {"gcp_firmware": {"acceptance": "endorsed"}},
        {"unknown": True},
    ],
)
def test_a_served_pin_with_a_field_the_signed_row_lacks_is_refused(extra):
    row = _row("tdx")
    with pytest.raises(receipts.ReceiptVerificationError, match="no field of the signed receipt"):
        receipts._bind_served_pins({"pins": [_served(row, **extra)]}, _document(row), "tdx")


def test_a_served_pin_must_carry_the_signed_rows_runtime_events():
    row = _row("tdx", runtime_events="chutes-runtime-events/v1")
    dropped = _served(row)
    dropped.pop("runtime_events")
    plain = _row("tdx")
    added = _served(plain, runtime_events="chutes-runtime-events/v1")
    for pin, signed in ((dropped, row), (added, plain)):
        with pytest.raises(receipts.ReceiptVerificationError, match="not in the signed receipt"):
            receipts._bind_served_pins({"pins": [pin]}, _document(signed), "tdx")
