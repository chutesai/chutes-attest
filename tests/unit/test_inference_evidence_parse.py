"""The inference-evidence parsers refuse malformed input whole: the evidence document and its
signed attested body, the chute-wide answer, the measurement list and the image-digest list."""

from __future__ import annotations

import base64
import json

import pytest

from chutes_attest.inference_evidence import chute_evidence, common, evidence, measurements, nras
from tests.unit import inference_vectors as vec


@pytest.fixture
def bound():
    return vec.load("h200-1.6.0")


@pytest.fixture
def unbound():
    return vec.load("h200-1.5.0")


def _attested(entry: dict) -> dict:
    return json.loads(base64.b64decode(entry["attested_body"]))


def _with_attested(entry: dict, value: dict) -> dict:
    entry["attested_body"] = base64.b64encode(json.dumps(value).encode()).decode()
    return entry


# ---------------------------------------------------------------------------- the document


def test_the_recorded_documents_parse(bound, unbound):
    for case in (bound, unbound):
        parsed = evidence.parse_evidence(json.dumps(case.entry()).encode())
        assert parsed.instance_id == case.instance_id
        assert parsed.tee_type == "tdx"
        assert parsed.quote.version == 4
        body = evidence.parse_attested_body(parsed.attested_body)
        assert body.nonce == case.nonce
        assert body.quote == parsed.quote.raw
    assert evidence.parse_evidence(json.dumps(bound.entry()).encode()).workload is not None
    assert evidence.parse_evidence(json.dumps(unbound.entry()).encode()).workload is None


def test_the_attested_body_names_by_vm_image(bound, unbound):
    new = evidence.parse_attested_body(base64.b64decode(bound.entry()["attested_body"]))
    old = evidence.parse_attested_body(base64.b64decode(unbound.entry()["attested_body"]))
    assert (new.quote_field, new.gpu_field) == ("quote", "gpu_evidence")
    assert (old.quote_field, old.gpu_field) == ("quote", "nvtrust_evidence")
    assert new.workload is not None and new.nvswitch_text is not None
    assert old.workload is None and old.nvswitch_text is None


@pytest.mark.parametrize("tee_type", ["snp", "sev", "TDX", 1])
def test_evidence_of_another_tee_type_is_refused(bound, tee_type):
    entry = bound.entry()
    entry["tee_type"] = tee_type
    with pytest.raises(evidence.EvidenceError) as raised:
        evidence.parse_evidence(json.dumps(entry).encode())
    assert raised.value.code == "tee_type_refused"


@pytest.mark.parametrize(
    "change",
    [
        lambda e: e.update(quote="not base64!"),
        lambda e: e.update(gpu_evidence={}),
        lambda e: e.update(gpu_evidence=[1]),
        lambda e: e.update(gpu_evidence_raw="[]"),
        lambda e: e.update(gpu_evidence_raw=1),
        lambda e: e.update(nvswitch_evidence_raw=["x"]),
        lambda e: e.update(instance_id="-bad"),
        lambda e: e.update(signature=None),
        lambda e: e.update(attested_body=None),
        lambda e: e.update(certificate=None),
        lambda e: e.update(
            workload={"image_digest": "sha256:" + "A" * 64, "chute_id": "c", "config_id": "c"}
        ),
        lambda e: e.update(
            workload={"image_digest": "sha256:" + "a" * 64, "chute_id": "", "config_id": "c"}
        ),
        lambda e: e.update(workload=[]),
    ],
)
def test_a_malformed_document_is_refused(bound, change):
    entry = bound.entry()
    change(entry)
    with pytest.raises(evidence.EvidenceError):
        evidence.parse_evidence(json.dumps(entry).encode())


def test_a_document_with_a_duplicate_key_or_nan_is_refused(bound):
    text = json.dumps(bound.entry())
    with pytest.raises(evidence.EvidenceError):
        evidence.parse_evidence(('{"quote": "x", ' + text[1:]).encode())
    with pytest.raises(evidence.EvidenceError):
        evidence.parse_evidence(b'{"quote": NaN}')
    with pytest.raises(evidence.EvidenceError):
        evidence.parse_evidence(b"\xff")


def test_an_oversized_document_is_refused():
    with pytest.raises(evidence.EvidenceError) as raised:
        evidence.parse_evidence(b" " * (evidence.MAX_EVIDENCE_BYTES + 1))
    assert raised.value.code == "too_large"


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b["evidence"].update(tdx_quote=b["evidence"]["quote"]),
        lambda b: b["evidence"].pop("quote"),
        lambda b: b["evidence"].update(nvtrust_evidence=b["evidence"]["gpu_evidence"]),
        lambda b: b["evidence"].pop("gpu_evidence"),
        lambda b: b["evidence"].update(gpu_evidence=[]),
        lambda b: b["evidence"].update(nvswitch_evidence=[]),
        lambda b: b["evidence"].update(workload={"chute_id": 1}),
        lambda b: b.update(nonce=1),
        lambda b: b.update(evidence=[]),
    ],
)
def test_a_malformed_attested_body_is_refused(bound, change):
    body = _attested(bound.entry())
    change(body)
    with pytest.raises(evidence.EvidenceError) as raised:
        evidence.parse_attested_body(json.dumps(body).encode())
    assert raised.value.code == "attested_body_refused"


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\x04\x00\x02\x00\x00\x00\x00\x00" + bytes(40),  # SGX tee_type
        b"\x03\x00\x02\x00\x81\x00\x00\x00" + bytes(1000),  # version 3
        b"\x04\x00\x01\x00\x81\x00\x00\x00" + bytes(1000),  # attestation key type 1
        b"\x05\x00\x02\x00\x81\x00\x00\x00" + bytes(40) + b"\x01\x00" + (584).to_bytes(4, "little"),
    ],
)
def test_a_quote_that_is_not_a_tdx_quote_is_refused(raw):
    with pytest.raises(evidence.EvidenceError) as raised:
        evidence.parse_tdx_quote(raw)
    assert raised.value.code == "quote_refused"


def test_a_v5_quote_with_a_td_report_parses(bound):
    v4 = base64.b64decode(bound.entry()["quote"])
    body = v4[48 : 48 + 584]
    signature = v4[48 + 584 :]
    v5 = (
        b"\x05\x00"
        + v4[2:48]
        + (2).to_bytes(2, "little")
        + (584).to_bytes(4, "little")
        + body
        + signature
    )
    parsed = evidence.parse_tdx_quote(v5)
    original = evidence.parse_tdx_quote(v4)
    assert (parsed.mrtd, parsed.rtmrs, parsed.report_data) == (
        original.mrtd,
        original.rtmrs,
        original.report_data,
    )


# ---------------------------------------------------------------------- the chute-wide answer


def test_the_chute_answer_statuses(unbound):
    body = dict(unbound.answer)
    body["failed_instance_ids"] = ["11111111-1111-1111-1111-111111111111"]
    body["excluded_instance_ids"] = ["22222222-2222-2222-2222-222222222222"]
    parsed = chute_evidence.parse_chute_evidence(json.dumps(body).encode(), unbound.chute_id)
    assert parsed.status(unbound.instance_id) == "entry"
    assert parsed.status("11111111-1111-1111-1111-111111111111") == "failed"
    assert parsed.status("22222222-2222-2222-2222-222222222222") == "excluded"
    assert parsed.status("33333333-3333-3333-3333-333333333333") == "missing"
    assert parsed.record()["entries"] == [unbound.instance_id]


@pytest.mark.parametrize(
    "change",
    [
        lambda b, e: b.update(evidence=[e, e]),
        lambda b, e: b.update(failed_instance_ids=[e["instance_id"]]),
        lambda b, e: b.update(failed_instance_ids=["x", "x"]),
        lambda b, e: b.update(excluded_instance_ids="x"),
        lambda b, e: e.pop("instance_id"),
        lambda b, e: b.update(evidence={}),
        lambda b, e: e.update(tee_type="snp"),
    ],
)
def test_a_malformed_chute_answer_is_refused_whole(unbound, change):
    entry = unbound.entry()
    body = {"evidence": [entry], "failed_instance_ids": [], "excluded_instance_ids": []}
    change(body, entry)
    with pytest.raises(chute_evidence.ChuteEvidenceError):
        chute_evidence.parse_chute_evidence(json.dumps(body).encode(), unbound.chute_id)


def test_the_chute_answer_needs_a_chute_id(unbound):
    with pytest.raises(chute_evidence.ChuteEvidenceError):
        chute_evidence.parse_chute_evidence(json.dumps(unbound.answer).encode(), "")


# ----------------------------------------------------------------------- the measurement list


def test_the_recorded_measurement_list_parses():
    rows = vec.measurement_list()
    assert len(rows.rows) == 67
    assert {row.version for row in rows.rows} == {"1.4.0", "1.4.1", "1.5.0", "1.6.0"}


@pytest.mark.parametrize(
    "change",
    [
        lambda rows: rows.clear(),
        lambda rows: rows[0].update(mrtd="00"),
        lambda rows: rows[0].update(rtmr3=None),
        lambda rows: rows[0].update(gpu_count=-1),
        lambda rows: rows[0].update(gpu_count=True),
        lambda rows: rows[0].update(nvswitch_count="4"),
        lambda rows: rows[0].update(expected_gpus="h200"),
        lambda rows: rows[0].update(version=1),
        lambda rows: rows.append("row"),
    ],
)
def test_a_malformed_measurement_list_is_refused_whole(change):
    with pytest.raises(measurements.MeasurementListError):
        vec.measurement_list(change)


@pytest.mark.parametrize("source", ["", "x" * 201, None])
def test_a_measurement_list_names_its_source(source):
    with pytest.raises(measurements.MeasurementListError):
        measurements.parse_measurements(b"[]", source=source)  # type: ignore[arg-type]


def test_a_measurement_list_that_is_not_a_list_is_refused():
    with pytest.raises(measurements.MeasurementListError):
        measurements.parse_measurements(b"{}", source="live")


# ------------------------------------------------------------------------ the image digests


def test_the_recorded_image_digests_parse(bound):
    digests = vec.image_digests()
    assert (
        digests.digest(bound.chute_id, bound.meta["version"])
        == bound.entry()["workload"]["image_digest"]
    )
    assert digests.digest(bound.chute_id, "another") is None


@pytest.mark.parametrize(
    "items",
    [
        [{"chute_id": "c", "versions": [{"version": "v", "image_digest": "sha256:00"}]}],
        [{"chute_id": "c", "versions": [{"version": "v"}]}],
        [{"chute_id": "c"}],
        [
            {"chute_id": "c", "versions": [{"version": "v", "image_digest": "sha256:" + "a" * 64}]},
            {"chute_id": "c", "versions": [{"version": "v", "image_digest": "sha256:" + "b" * 64}]},
        ],
    ],
)
def test_a_malformed_image_digest_list_is_refused(items):
    with pytest.raises(measurements.ImageDigestsError):
        measurements.parse_image_digests(json.dumps({"items": items}).encode())


# --------------------------------------------------------------------- keys, nonces, NVIDIA


def test_the_listed_key_must_be_canonical_mlkem768():
    key = vec.PLACEHOLDER_KEY
    assert len(common.e2e_public_key(key)) == 1184
    for bad in (key.rstrip("="), key + "\n", base64.b64encode(bytes(1185)).decode(), 1):
        with pytest.raises(common.InferenceEvidenceError) as raised:
            common.e2e_public_key(bad)
        assert raised.value.code == "key_refused"


def test_random_nonces_have_the_sent_form():
    nonce = common.random_nonce()
    assert common.check_nonce(nonce) == nonce
    assert nonce != common.random_nonce()
    with pytest.raises(common.InferenceEvidenceError):
        common.check_nonce(nonce.upper())


def test_the_gpu_request_is_nvidias_form(bound):
    entry = bound.entry()
    request = json.loads(nras.gpu_request(entry["gpu_evidence"], "ab" * 32))
    assert request["nonce"] == "ab" * 32
    assert request["arch"] == "HOPPER" and request["claims_version"] == "3.0"
    assert len(request["evidence_list"]) == 8
    with pytest.raises(nras.GpuVerdictError):
        nras.gpu_request(entry["gpu_evidence"], "AB" * 32)
    with pytest.raises(nras.GpuVerdictError):
        nras.gpu_request([], "ab" * 32)


def test_the_nras_key_set_must_name_keys():
    with pytest.raises(nras.GpuVerdictError):
        nras.parse_gpu_keys(b'{"keys": []}')
    with pytest.raises(nras.GpuVerdictError):
        nras.parse_gpu_keys(b"[]")
