"""The inference-evidence checks on real production evidence (``tests/assets/inference``): each
recorded case passes as recorded, and each one-field change is refused by the check that owns it.

Every test runs with the network denied. Intel DCAP (I3) runs over the recorded collateral at the
evidence instant, and NVIDIA's answer (I7) is appraised with the packaged policy and the recorded
key set at the recorded time: nothing is stubbed except, for the two cases recorded without a
listing, the key binding ``n`` (``inference_vectors.patch_key_binding``).
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import socket

import pytest

from chutes_attest.inference_evidence import checks, chute_evidence, report_data
from chutes_attest.inference_evidence.common import InferenceEvidenceError, key_binding
from tests.unit import inference_vectors as vec


def _deny(*args, **kwargs):
    raise AssertionError("inference-evidence verification touched the network")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(socket.socket, "connect_ex", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)


@pytest.fixture(params=vec.CASES)
def case(request, monkeypatch):
    loaded = vec.load(request.param)
    vec.patch_key_binding(monkeypatch, loaded)
    return loaded


@pytest.fixture
def bound(monkeypatch):
    loaded = vec.load("h200-1.6.0")
    vec.patch_key_binding(monkeypatch, loaded)
    return loaded


@pytest.fixture
def unbound():
    return vec.load("h200-1.5.0")


ALL_PASS = {id: checks.PASS for id in checks.CHECKS}


# ----------------------------------------------------------------------------- as recorded


def test_each_recorded_case_passes(case):
    verdict = vec.verify(case)
    expected = dict(ALL_PASS)
    if report_data.layout(case.meta["measurement"]["version"]) == report_data.UNBOUND:
        expected["P8"] = checks.NOT_APPLICABLE
    assert vec.results(verdict) == expected, verdict.detail
    assert verdict.verdict == "pass" and verdict.code == "ok" and verdict.admitted
    assert verdict.measurement["version"] == case.meta["measurement"]["version"]
    assert verdict.measurement["name"] == case.meta["measurement"]["name"]
    assert verdict.tcb_status == "UpToDate"


def test_the_per_instance_answer_passes_as_the_chute_entry_does(case):
    entry = case.entry()
    entry.pop("instance_id")
    verdict = vec.verify(case, entry=entry, as_bytes=True)
    assert verdict.verdict == "pass", verdict.detail


def test_the_unbound_case_computes_the_key_binding_from_the_listed_key(unbound):
    """The 1.5.0 case was recorded with its listing: REPORTDATA[0:32] is sha256(nonce + key)."""
    quote = base64.b64decode(unbound.entry()["quote"])
    assert quote[vec.REPORT_DATA : vec.REPORT_DATA + 32] == key_binding(unbound.nonce, unbound.key)
    verdict = vec.verify(unbound)
    assert verdict.layout == report_data.UNBOUND
    assert verdict.workload is None
    assert verdict.gpu_mode == "ppcie-per-gpu"


def test_the_bound_case_binds_the_workload_and_both_evidence_texts(bound):
    entry = bound.entry()
    quote = base64.b64decode(entry["quote"])
    workload = (
        chute_evidence.parse_chute_evidence(
            json.dumps({"evidence": [entry]}).encode(), bound.chute_id
        )
        .entries[0]
        .workload
    )
    expected = report_data.bound_value(
        bound.n, workload, entry["gpu_evidence_raw"], entry["nvswitch_evidence_raw"]
    )
    assert quote[vec.REPORT_DATA : vec.REPORT_DATA + 32] == expected
    assert quote[vec.REPORT_DATA : vec.REPORT_DATA + 32] != bound.n
    verdict = vec.verify(bound)
    assert verdict.layout == report_data.BOUND
    assert verdict.workload == entry["workload"]
    assert verdict.measurement["nvswitch_count"] == 4


def test_the_one_gpu_pod_names_its_shared_vm(monkeypatch):
    case = vec.load("pro6000-1.5.0-one-gpu")
    vec.patch_key_binding(monkeypatch, case)
    verdict = vec.verify(case)
    assert verdict.verdict == "pass", verdict.detail
    assert verdict.gpu_mode == "nvle" and verdict.gpu.one_gpu
    assert "shared VM: 1 of 8 GPUs attested" in verdict.detail


def test_the_verdict_record(bound):
    now = bound.at + dt.timedelta(seconds=5)
    verdict = vec.verify(bound, now=now, max_age=600)
    record = verdict.record()
    assert record["profile"] == checks.PROFILE == "inference-v1"
    assert record["verified_at"] == now.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert record["valid_until"] == (now + dt.timedelta(seconds=600)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert record["measurement_list"]["source"] == "live"
    assert record["measurement_list"]["rows"] == 67
    assert record["gpu"]["verifier"] == "nras"
    assert record["gpu"]["policy_sha256"] == checks.appraise.__globals__["POLICY_SHA256"]
    assert set(record["checks"]) == set(checks.CHECKS)
    json.dumps(record)


# ----------------------------------------------------------------- one byte, one refusal


def _gpu_flipped(entry: dict) -> dict:
    gpus = (
        json.loads(entry["gpu_evidence_raw"])
        if entry.get("gpu_evidence_raw")
        else entry["gpu_evidence"]
    )
    report = bytearray(base64.b64decode(gpus[0]["evidence"]))
    report[-1] ^= 0x01
    gpus[0]["evidence"] = base64.b64encode(bytes(report)).decode()
    entry["gpu_evidence"] = gpus
    if entry.get("gpu_evidence_raw") is not None:
        entry["gpu_evidence_raw"] = json.dumps(gpus)
    return entry


def _signature_flipped(entry: dict) -> dict:
    signature = bytearray(base64.b64decode(entry["signature"]))
    signature[10] ^= 0x01
    entry["signature"] = base64.b64encode(bytes(signature)).decode()
    return entry


def _certificate_flipped(entry: dict) -> dict:
    """One byte of the certificate's public key (REPORTDATA[32:64] binds only the key: the rest of
    the certificate is not evidence)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    certificate = bytearray(base64.b64decode(entry["certificate"]))
    spki = (
        x509.load_der_x509_certificate(bytes(certificate))
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    at = bytes(certificate).index(spki) + len(spki) // 2
    certificate[at] ^= 0x01
    entry["certificate"] = base64.b64encode(bytes(certificate)).decode()
    return entry


def _relabelled_v2(der: bytes) -> bytes:
    """``der`` with its X.509 version field set to v2, which cryptography refuses to load
    (``x509.InvalidVersion``, not a ``ValueError``)."""
    v3 = bytes.fromhex("a003020102")
    assert v3 in der
    return der.replace(v3, bytes.fromhex("a003020101"), 1)


def _certificate_v2(entry: dict) -> dict:
    entry["certificate"] = base64.b64encode(
        _relabelled_v2(base64.b64decode(entry["certificate"]))
    ).decode()
    return entry


def _gpu_certificate_v2(entry: dict) -> dict:
    """GPU 0's certificate chain with its leaf relabelled as v2."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    gpus = (
        json.loads(entry["gpu_evidence_raw"])
        if entry.get("gpu_evidence_raw")
        else entry["gpu_evidence"]
    )
    chain = x509.load_pem_x509_certificates(base64.b64decode(gpus[0]["certificate"]))
    blocks = [c.public_bytes(serialization.Encoding.DER) for c in chain]
    blocks[0] = _relabelled_v2(blocks[0])
    pem = b"".join(
        b"-----BEGIN CERTIFICATE-----\n"
        + base64.encodebytes(block)
        + b"-----END CERTIFICATE-----\n"
        for block in blocks
    )
    gpus[0]["certificate"] = base64.b64encode(pem).decode()
    entry["gpu_evidence"] = gpus
    if entry.get("gpu_evidence_raw") is not None:
        entry["gpu_evidence_raw"] = json.dumps(gpus)
    return entry


def _workload_changed(entry: dict) -> dict:
    entry["workload"] = dict(entry["workload"], config_id="00000000-0000-0000-0000-000000000000")
    return entry


MUTATIONS = {
    # name: (change, checks that must fail)
    "report_data_key_slot": (lambda e: vec.flip_quote(e, vec.REPORT_DATA), {"I3", "I4", "I5"}),
    "report_data_certificate_slot": (
        lambda e: vec.flip_quote(e, vec.REPORT_DATA + 40),
        {"I3", "I5"},
    ),
    "mrtd": (lambda e: vec.flip_quote(e, vec.MRTD), {"I3", "I5", "I6"}),
    "td_attributes_debug": (lambda e: vec.flip_quote(e, vec.TD_ATTRIBUTES), {"I3", "I5"}),
    "signature": (_signature_flipped, {"I5"}),
    "certificate": (_certificate_flipped, {"I5"}),
    "gpu_evidence": (_gpu_flipped, {"I4", "I5", "I7"}),
    "workload": (_workload_changed, {"I4", "I5", "P8"}),
}


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_a_one_field_change_is_refused_by_its_checks(bound, name):
    change, failing = MUTATIONS[name]
    verdict = vec.verify(bound, entry=change(bound.entry()))
    got = {id for id, result in vec.results(verdict).items() if result == checks.FAIL}
    assert failing <= got, (name, vec.results(verdict), verdict.detail)
    assert verdict.verdict == "fail" and not verdict.admitted
    assert verdict.valid_until == verdict.verified_at


@pytest.mark.parametrize("name", ["report_data_key_slot", "mrtd", "signature", "gpu_evidence"])
def test_a_one_field_change_is_refused_on_the_unbound_case(unbound, name):
    change, failing = MUTATIONS[name]
    verdict = vec.verify(unbound, entry=change(unbound.entry()))
    got = {id for id, result in vec.results(verdict).items() if result == checks.FAIL}
    assert (failing - {"I4"} if name == "gpu_evidence" else failing) <= got, verdict.detail
    assert verdict.verdict == "fail"


def test_an_evidence_certificate_of_another_x509_version_fails_i5(case):
    """A certificate cryptography refuses to load as v2 is a refusal of the certificate (I5,
    ``responder``), never an exception out of the verifier."""
    verdict = vec.verify(case, entry=_certificate_v2(case.entry()))
    assert verdict.checks["I5"].result == checks.FAIL
    assert verdict.code == "responder"
    assert verdict.verdict == "fail"
    assert verdict.checks["I3"].result == checks.PASS


def test_a_gpu_certificate_of_another_x509_version_fails_i7(case):
    verdict = vec.verify(case, entry=_gpu_certificate_v2(case.entry()))
    assert verdict.checks["I7"].result == checks.FAIL
    assert "certificate chain" in verdict.checks["I7"].detail
    assert verdict.verdict == "fail"


def test_the_debug_bit_names_its_code(bound):
    verdict = vec.verify(bound, entry=vec.flip_quote(bound.entry(), vec.TD_ATTRIBUTES))
    assert verdict.checks["I3"].code == "debug"
    assert verdict.code == "debug"


@pytest.mark.parametrize("form", ["truncated", "zeroed", "empty"])
def test_a_truncated_or_zeroed_quote_is_refused_whole(bound, form):
    entry = bound.entry()
    raw = base64.b64decode(entry["quote"])
    entry["quote"] = base64.b64encode(
        {"truncated": raw[: len(raw) // 2], "zeroed": bytes(len(raw)), "empty": b""}[form]
    ).decode()
    verdict = vec.verify(bound, entry=entry, as_bytes=True)
    assert verdict.verdict == "fail"
    assert all(verdict.checks[id].result == checks.FAIL for id in checks.CHECKS[1:])
    with pytest.raises(chute_evidence.ChuteEvidenceError):
        vec.verify(bound, entry=entry)


# --------------------------------------------------------------------- substitution and replay


def test_another_listed_key_is_refused(case):
    """The listing names a key the TD did not bind (the API substitutes a key)."""
    verdict = vec.verify(case, e2e_pubkey=vec.OTHER_KEY)
    assert verdict.checks["I4"].result == checks.FAIL
    assert verdict.checks["I7"].result == checks.FAIL
    assert verdict.checks["I3"].result == checks.PASS
    assert verdict.code == "key_binding"


def test_recorded_evidence_under_a_fresh_nonce_is_refused(case):
    """Old evidence served for a new request: the binding and the signed body name the old one."""
    verdict = vec.verify(case, nonce="ab" * 32)
    assert verdict.checks["I4"].result == checks.FAIL
    assert verdict.checks["I5"].result == checks.FAIL
    assert verdict.verdict == "fail"


def test_a_request_with_another_nonce_is_refused(bound):
    verdict = vec.verify(bound, requested_nonce="cd" * 32)
    assert verdict.checks["I2"].result == checks.FAIL


@pytest.mark.parametrize("nonce", ["AB" * 32, "ab" * 31, "zz" * 32])
def test_a_nonce_not_of_the_sent_form_is_refused(bound, nonce):
    verdict = vec.verify(bound, nonce=nonce, requested_nonce=nonce)
    assert verdict.checks["I2"].result == checks.FAIL


def test_evidence_naming_another_instance_is_refused(bound):
    verdict = vec.verify(bound, instance_id="00000000-0000-0000-0000-000000000000")
    assert verdict.checks["I1"].result == checks.FAIL
    assert verdict.code == "not_listed"


def test_a_chute_answer_asked_for_another_chute_is_refused(bound):
    verdict = vec.verify(bound, chute_id_asked="00000000-0000-0000-0000-000000000000")
    assert verdict.checks["I1"].result == checks.FAIL


@pytest.mark.parametrize("key", ["", "not base64", base64.b64encode(bytes(1183)).decode()])
def test_a_listed_key_that_is_not_an_mlkem768_key_is_refused(bound, key):
    verdict = vec.verify(bound, e2e_pubkey=key)
    assert verdict.checks["I1"].result == checks.FAIL


def test_an_instance_of_another_chute_is_refused_by_its_workload(bound):
    """A bound instance of chute A listed under chute B: the quote names A."""
    other = "00000000-0000-0000-0000-000000000000"
    verdict = vec.verify(bound, chute_id=other, chute_id_asked=other)
    assert verdict.checks["P8"].result == checks.FAIL
    assert verdict.checks["I4"].result == checks.PASS
    assert verdict.code == "workload"


# --------------------------------------------------------------------------- the layouts


@pytest.mark.parametrize(
    "version,expected",
    [
        ("1.6.0", report_data.BOUND),
        ("1.6.0-rc1", report_data.BOUND),
        ("1.10.0", report_data.BOUND),
        ("2.0.0", report_data.BOUND),
        ("1.5.9", report_data.UNBOUND),
        ("1.4.1", report_data.UNBOUND),
        ("", report_data.UNBOUND),
        (None, report_data.UNBOUND),
        ("v1.6.0", report_data.UNBOUND),
    ],
)
def test_the_row_version_chooses_the_layout(version, expected):
    assert report_data.layout(version) == expected


def _relabel(name: str, **fields):
    def change(rows):
        for row in rows:
            if row["name"] == name:
                row.update(fields)

    return change


def test_a_bound_quote_read_in_the_unbound_layout_is_refused(bound):
    rows = vec.measurement_list(_relabel(bound.meta["measurement"]["name"], version="1.5.9"))
    verdict = vec.verify(bound, measurements=rows)
    assert verdict.checks["I4"].result == checks.FAIL
    assert verdict.checks["P8"].result == checks.NOT_APPLICABLE


def test_an_unbound_quote_read_in_the_bound_layout_is_refused(unbound):
    rows = vec.measurement_list(
        _relabel(unbound.meta["measurement"]["name"], version="1.6.0", nvswitch_count=0)
    )
    verdict = vec.verify(unbound, measurements=rows)
    assert verdict.checks["I4"].result == checks.FAIL
    assert verdict.checks["P8"].result == checks.FAIL


@pytest.mark.parametrize("count", [None, 0, 3, 5])
def test_a_bound_quote_needs_the_rows_nvswitch_count(bound, count):
    rows = vec.measurement_list(_relabel(bound.meta["measurement"]["name"], nvswitch_count=count))
    verdict = vec.verify(bound, measurements=rows)
    assert verdict.checks["I4"].result == checks.FAIL


def test_a_bound_quote_without_its_evidence_texts_is_refused(bound):
    entry = bound.entry()
    entry["nvswitch_evidence_raw"] = None
    verdict = vec.verify(bound, entry=entry)
    assert verdict.checks["I4"].result == checks.FAIL
    assert verdict.checks["I5"].result == checks.FAIL


# ------------------------------------------------------------------------- the measurements


def test_no_measurement_list_is_unavailable(bound):
    verdict = vec.verify(bound, measurements=None)
    assert verdict.checks["I6"].result == checks.UNPROVEN
    assert verdict.checks["I4"].result == checks.UNPROVEN
    assert verdict.checks["I7"].result == checks.UNPROVEN
    assert verdict.verdict == "unavailable" and verdict.code == "unavailable"


def test_a_list_without_the_quotes_row_is_refused(bound):
    name = bound.meta["measurement"]["name"]

    def drop(rows):
        rows[:] = [r for r in rows if r["name"] != name or r["version"] != "1.6.0"]

    rows = vec.measurement_list(drop)
    verdict = vec.verify(bound, measurements=rows)
    assert verdict.checks["I6"].result == checks.FAIL
    assert verdict.code == "measurement"


def test_a_pinned_list_is_recorded_as_its_source(bound):
    rows = vec.measurement_list(source="file:pinned.json")
    verdict = vec.verify(bound, measurements=rows)
    assert verdict.verdict == "pass"
    assert verdict.record()["measurement_list"]["source"] == "file:pinned.json"


# ------------------------------------------------------------------------------ Intel DCAP


def test_no_collateral_is_unavailable(bound):
    verdict = vec.verify(bound, collateral=None)
    assert verdict.checks["I3"].result == checks.UNPROVEN
    assert verdict.verdict == "unavailable"


def test_stale_collateral_is_unavailable(bound):
    verdict = vec.verify(bound, at=bound.at + dt.timedelta(days=400))
    assert verdict.checks["I3"].result == checks.UNPROVEN


def test_malformed_collateral_is_unavailable(bound):
    verdict = vec.verify(bound, collateral="{}")
    assert verdict.checks["I3"].result == checks.UNPROVEN


def test_a_naive_evidence_instant_is_an_input_error(bound):
    with pytest.raises(ValueError):
        vec.verify(bound, at=dt.datetime(2026, 12, 18))


# --------------------------------------------------------------------------------- NVIDIA


def test_no_nvidia_answer_is_unavailable(bound):
    verdict = vec.verify(bound, gpu=None)
    assert verdict.checks["I7"].result == checks.UNPROVEN
    assert verdict.verdict == "unavailable"


@pytest.mark.parametrize(
    "changes", [{"status": 503}, {"status": None, "error": "timeout"}, {"keys": None}]
)
def test_an_nvidia_answer_without_a_verdict_is_unavailable(bound, changes):
    verdict = vec.verify(bound, gpu=vec.gpu_answer(bound, **changes))
    assert verdict.checks["I7"].result == checks.UNPROVEN


def test_an_nvidia_answer_read_after_its_tokens_expired_is_refused(bound):
    late = vec.gpu_answer(bound).answered_at + 2 * 3600
    verdict = vec.verify(bound, gpu=vec.gpu_answer(bound, answered_at=late))
    assert verdict.checks["I7"].result == checks.FAIL
    assert verdict.code == "gpu"


def test_an_nvidia_answer_under_another_key_set_is_refused(bound):
    from chutes_attest.inference_evidence import nras

    other = vec.load("pro6000-1.5.0-one-gpu").jwks
    verdict = vec.verify(bound, gpu=vec.gpu_answer(bound, keys=nras.parse_gpu_keys(other)))
    assert verdict.checks["I7"].result == checks.FAIL


def test_another_instances_nvidia_answer_is_refused(bound):
    other = vec.load("pro6000-1.5.0-one-gpu")
    verdict = vec.verify(bound, gpu=vec.gpu_answer(bound, body=other.nras_answer))
    assert verdict.checks["I7"].result == checks.FAIL


def test_more_gpus_than_the_row_is_refused(bound):
    rows = vec.measurement_list(_relabel(bound.meta["measurement"]["name"], gpu_count=4))
    verdict = vec.verify(bound, measurements=rows)
    assert verdict.checks["I7"].result == checks.FAIL


def test_gpus_of_another_type_than_the_row_are_refused(bound):
    rows = vec.measurement_list(_relabel(bound.meta["measurement"]["name"], expected_gpus=["b300"]))
    verdict = vec.verify(bound, measurements=rows)
    assert verdict.checks["I7"].result == checks.FAIL


# ------------------------------------------------------------------------------- workload


def test_no_listed_config_id_leaves_the_workload_unproven(bound):
    verdict = vec.verify(bound, config_id=None)
    assert verdict.checks["P8"].result == checks.UNPROVEN
    assert verdict.verdict == "unavailable"


def test_another_listed_config_id_is_refused(bound):
    verdict = vec.verify(bound, config_id="00000000-0000-0000-0000-000000000000")
    assert verdict.checks["P8"].result == checks.FAIL


def test_the_image_digest_pin(bound):
    digests = vec.image_digests()
    assert vec.verify(bound, image_digests=digests).verdict == "pass"
    missing = vec.verify(bound, image_digests=digests, version="no-such-version")
    assert missing.checks["P8"].result == checks.UNPROVEN
    unversioned = vec.verify(bound, image_digests=digests, version=None)
    assert unversioned.checks["P8"].result == checks.UNPROVEN
    key = (bound.chute_id, bound.meta["version"])
    digests.digests[key] = "sha256:" + "0" * 64
    assert vec.verify(bound, image_digests=digests).checks["P8"].result == checks.FAIL


def test_requiring_workload_binding_refuses_an_unbound_quote(unbound):
    verdict = vec.verify(unbound, require_workload_binding=True)
    assert verdict.checks["P8"].result == checks.FAIL
    assert verdict.code == "workload"


def test_requiring_workload_binding_admits_a_bound_quote(bound):
    assert vec.verify(bound, require_workload_binding=True).verdict == "pass"


# ------------------------------------------------------------------------------ input errors


def test_the_evidence_takes_bytes_or_an_entry(bound):
    with pytest.raises(TypeError):
        checks.verify_inference_instance(
            {"not": "evidence"},
            nonce=bound.nonce,
            chute_id=bound.chute_id,
            instance_id=bound.instance_id,
            e2e_pubkey=bound.key,
            measurements=None,
            collateral=None,
            gpu=None,
            at=bound.at,
        )
    with pytest.raises(ValueError):
        vec.verify(bound, max_age=0)


def test_key_binding_refuses_non_text():
    with pytest.raises(InferenceEvidenceError):
        key_binding(b"ab" * 32, "key")  # type: ignore[arg-type]
    with pytest.raises(InferenceEvidenceError):
        key_binding("ab" * 32, "kéy")


# --------------------------------------------------------------- Intel's report and policy


class _Verdict:
    """A stand-in for ``TdxVerdict``: a passing or failing policy over a given TD report."""

    def __init__(self, td10: dict, failing: tuple = ()):
        from chutes_attest.tdx_policy import PolicyCheck

        self.td10 = td10
        self.status = "OutOfDate" if "tcb_status" in failing else "UpToDate"
        self.checks = [
            PolicyCheck(name, name not in failing, "stand-in")
            for name in ("tcb_status", "advisories", "td_attributes", "not_debug")
        ]
        self.passed = not failing


def _td10(quote_b64: str) -> dict:
    from chutes_attest.inference_evidence.evidence import parse_tdx_quote

    quote = parse_tdx_quote(base64.b64decode(quote_b64))
    return {
        "mr_td": quote.mrtd.lower(),
        "rt_mr0": quote.rtmr0.lower(),
        "rt_mr1": quote.rtmr1.lower(),
        "rt_mr2": quote.rtmr2.lower(),
        "rt_mr3": quote.rtmr3.lower(),
        "report_data": quote.report_data.hex(),
        "td_attributes": quote.td_attributes.hex(),
    }


def test_the_stand_in_report_of_the_quote_passes(bound):
    td10 = _td10(bound.entry()["quote"])
    verdict = vec.verify(bound, verify_quote=lambda raw, collateral, *, now: _Verdict(td10))
    assert verdict.verdict == "pass", verdict.detail


@pytest.mark.parametrize("field", ["mr_td", "rt_mr3", "report_data", "td_attributes"])
def test_a_verified_report_that_differs_from_the_parsed_quote_is_refused(bound, field):
    td10 = _td10(bound.entry()["quote"])
    td10[field] = "00" * (len(td10[field]) // 2)
    verdict = vec.verify(bound, verify_quote=lambda raw, collateral, *, now: _Verdict(td10))
    assert verdict.checks["I3"].result == checks.FAIL
    assert verdict.code == "quote_invalid"


@pytest.mark.parametrize(
    "failing,code",
    [(("tcb_status",), "tcb"), (("advisories",), "tcb"), (("td_attributes",), "quote_invalid")],
)
def test_the_tdx_policys_refusal_names_its_code(bound, failing, code):
    td10 = _td10(bound.entry()["quote"])
    verdict = vec.verify(
        bound, verify_quote=lambda raw, collateral, *, now: _Verdict(td10, failing)
    )
    assert verdict.checks["I3"].result == checks.FAIL
    assert verdict.code == code


def test_a_non_debug_attribute_bit_flip_fails_intels_signature(bound):
    verdict = vec.verify(bound, entry=vec.flip_quote(bound.entry(), vec.TD_ATTRIBUTES + 4))
    assert verdict.checks["I3"].result == checks.FAIL
    assert verdict.checks["I3"].code == "quote_invalid"


# ---------------------------------------------------------------------------- valid_until


def test_valid_until_is_capped_by_nvidias_token_and_the_collateral(bound):
    from chutes_attest.inference_evidence import nras

    expiry = dt.datetime.fromtimestamp(nras.token_expiry(bound.nras_answer), dt.timezone.utc)
    verdict = vec.verify(bound, max_age=10 * 86400)
    assert verdict.valid_until == expiry
    short = vec.verify(bound, max_age=60)
    assert short.valid_until == short.verified_at + dt.timedelta(seconds=60)


def test_a_workload_id_without_utf8_is_refused(bound):
    entry = bound.entry()
    entry["workload"] = dict(entry["workload"], chute_id="\ud800x")
    with pytest.raises(chute_evidence.ChuteEvidenceError):
        vec.verify(bound, entry=entry)
    verdict = vec.verify(bound, entry=entry, as_bytes=True)
    assert verdict.verdict == "fail"


# ------------------------------------------------------------------- the GPUs' model and count


@pytest.mark.parametrize(
    "name,types",
    [
        # A row relabelled to another Blackwell type: the GB202 one-GPU pod is not a B200 or B300.
        ("pro6000-1.5.0-one-gpu", ["b200"]),
        ("pro6000-1.5.0-one-gpu", ["b300"]),
        ("h200-1.6.0", ["b200"]),
    ],
)
def test_gpus_of_another_model_than_the_rows_types_are_refused(monkeypatch, name, types):
    case = vec.load(name)
    vec.patch_key_binding(monkeypatch, case)
    rows = vec.measurement_list(_relabel(case.meta["measurement"]["name"], expected_gpus=types))
    verdict = vec.verify(case, measurements=rows)
    assert verdict.checks["I7"].result == checks.FAIL
    assert verdict.verdict == "fail" and verdict.code == "gpu"
    # Refused from the evidence itself, before (and whatever) NVIDIA answers.
    assert vec.verify(case, measurements=rows, gpu=None).checks["I7"].result == checks.FAIL


def test_the_model_check_reads_the_identity_chip_and_the_chip_info():
    from chutes_attest.inference_evidence import nras

    pod = vec.load("pro6000-1.5.0-one-gpu").entry()["gpu_evidence"]
    hopper = vec.load("h200-1.6.0").entry()["gpu_evidence"]
    assert nras.gpu_model_refusal(pod, ["pro_6000"]) is None
    assert nras.gpu_model_refusal(pod, ["b200", "pro_6000"]) is None
    assert "GB20X" in nras.gpu_model_refusal(pod, ["b200"])
    assert nras.gpu_model_refusal(hopper, ["h200"]) is None
    assert nras.gpu_model_refusal(hopper, ["no-such-type"]) is not None
    # B200 and B300 evidence as served (GPU 0 of an 8-GPU instance of each).
    models = json.loads((vec.ASSETS / "gpu-models.json").read_text())
    b200, b300 = models["b200"]["gpu_evidence"], models["b300"]["gpu_evidence"]
    assert nras.gpu_model_refusal(b200, ["b200"]) is None
    assert nras.gpu_model_refusal(b300, ["b300"]) is None
    for gpus, others in ((b200, ["b300", "pro_6000"]), (b300, ["b200", "pro_6000"]), (pod, ["b200", "b300"])):
        assert "not a GPU of the row's types" in nras.gpu_model_refusal(gpus, others)


@pytest.mark.parametrize("name", ["h200-1.5.0", "h200-1.6.0"])
def test_a_hopper_row_of_another_count_than_a_whole_board_is_refused(monkeypatch, name):
    """The measurement list has H200 rows of 7 GPUs: 7 Hopper GPUs of a board, each signing
    Protected-PCIe, against such a row are refused before NVIDIA's answer is read."""
    from chutes_attest.inference_evidence import nras

    rows = [r for r in json.loads((vec.ASSETS / "tdx-measurements.json").read_text())]
    assert any(r["expected_gpus"] == ["h200"] and r["gpu_count"] == 7 for r in rows)
    case = vec.load(name)
    vec.patch_key_binding(monkeypatch, case)
    gpus = case.entry()["gpu_evidence"]
    seven = gpus[:7]
    answer = vec.gpu_answer(case, request=nras.gpu_request(seven, case.n.hex()))
    verdict = nras.appraise(seven, case.n.hex(), answer, expected_gpu_count=7)
    assert verdict.result == "fail" and "Protected-PCIe board of 8" in verdict.detail
    for count in (7, 9):
        verdict = nras.appraise(gpus, case.n.hex(), vec.gpu_answer(case), expected_gpu_count=count)
        assert verdict.result == "fail" and "Protected-PCIe board of 8" in verdict.detail
    assert nras.appraise(gpus, case.n.hex(), vec.gpu_answer(case), expected_gpu_count=8).result == "pass"


@pytest.mark.parametrize("name", ["h200-1.5.0", "h200-1.6.0"])
def test_a_hopper_row_of_seven_is_refused_before_nvidia_is_asked(monkeypatch, name):
    """I7 refuses 7 Hopper GPUs against a row of 7 from the evidence alone, so a caller never asks
    NVIDIA about them."""
    import dataclasses

    from chutes_attest.inference_evidence import nras

    case = vec.load(name)
    vec.patch_key_binding(monkeypatch, case)
    body = json.dumps(
        {"evidence": [case.entry()], "failed_instance_ids": [], "excluded_instance_ids": []}
    ).encode()
    evidence = chute_evidence.parse_chute_evidence(body, case.chute_id).entry(case.instance_id)
    seven = dataclasses.replace(evidence, gpu_evidence=tuple(evidence.gpu_evidence[:7]))
    row = vec.measurement_list().match(evidence.quote)
    for gpus, count in ((seven, 7), (evidence, 9)):
        check, verdict = checks.check_gpu(
            gpus, dataclasses.replace(row, gpu_count=count), case.n, None
        )
        assert check.result == checks.FAIL and verdict is None
        assert f"board of {nras.HOPPER_FABRIC_GPUS}" in check.detail
    check, _ = checks.check_gpu(evidence, row, case.n, None)
    assert check.result == checks.UNPROVEN


def test_hopper_gpus_must_sign_links_to_the_same_four_switches(monkeypatch, bound):
    from chutes_attest.inference_evidence import nras
    from chutes_attest.inference_evidence.nvattest import spdm

    original = spdm.parse_gpu_report
    calls = {"n": 0}

    def other_fabric(report):
        parsed = original(report)
        calls["n"] += 1
        if calls["n"] == 1:
            # GPU 0 signs a link to a fifth switch in place of one of the four.
            return parsed.__class__(**{**parsed.__dict__, "switch_pdis": parsed.switch_pdis[:-1] + (b"\x01" * 8,)})
        return parsed

    monkeypatch.setattr(spdm, "parse_gpu_report", other_fabric)
    verdict = nras.appraise(
        bound.entry()["gpu_evidence"], bound.n.hex(), vec.gpu_answer(bound), expected_gpu_count=8
    )
    assert verdict.result == "fail" and "same 4 NVSwitches" in verdict.detail


def test_a_pass_says_what_it_attests(case):
    verdict = vec.verify(case)
    expected = {
        "h200-1.5.0": {"attested": 8, "of": 8, "mode": "ppcie-per-gpu", "one_gpu": False},
        "h200-1.6.0": {"attested": 8, "of": 8, "mode": "ppcie-per-gpu", "one_gpu": False},
        "pro6000-1.5.0-one-gpu": {"attested": 1, "of": 8, "mode": "nvle", "one_gpu": True},
    }[case.name]
    assert verdict.gpu_attested == expected
    assert verdict.record()["gpu_attested"] == expected
    assert vec.verify(case, gpu=None).record()["gpu_attested"] is None
    assert vec.verify(case, check_gpus=False).gpu_attested is None


# ------------------------------------------------------------- NVIDIA's answer, read locally


def _report_nonce_flipped(entry: dict) -> dict:
    raw = entry.get("gpu_evidence_raw")
    gpus = json.loads(raw) if isinstance(raw, str) else entry["gpu_evidence"]
    report = bytearray(base64.b64decode(gpus[0]["evidence"]))
    report[10] ^= 0x01  # inside the SPDM request's nonce (bytes 4-35)
    gpus[0]["evidence"] = base64.b64encode(bytes(report)).decode()
    entry["gpu_evidence"] = gpus
    if isinstance(raw, str):
        entry["gpu_evidence_raw"] = json.dumps(gpus)
    return entry


def test_a_gpu_report_for_another_nonce_is_refused_before_nvidia_is_asked(case):
    verdict = vec.verify(case, entry=_report_nonce_flipped(case.entry()), gpu=None)
    assert verdict.checks["I7"].result == checks.FAIL
    assert "SPDM request nonce" in verdict.checks["I7"].detail
    assert not checks.nvidia_may_be_asked(verdict)


def test_the_report_nonce_is_checked_inside_the_appraisal_too(case):
    from chutes_attest.inference_evidence import nras

    gpus = case.entry()["gpu_evidence"]
    other = "00" * 32
    assert nras.report_nonce_refusal(gpus, case.n.hex()) is None
    assert "SPDM request nonce" in nras.report_nonce_refusal(gpus, other)
    verdict = nras.appraise(gpus, other, vec.gpu_answer(case), expected_gpu_count=8)
    assert verdict.result == "fail" and "SPDM request nonce" in verdict.detail


def test_nvidias_tokens_are_judged_at_the_time_of_the_answer(case):
    """A token issued after the recorded time of its answer (beyond the clock skew) gives no
    verdict (the local clock is behind NVIDIA's); a signing certificate no longer valid at that
    time is refused, one not yet valid gives no verdict."""
    from cryptography import x509

    from chutes_attest.inference_evidence import nras

    recorded = vec.gpu_answer(case).answered_at
    early = vec.verify(case, gpu=vec.gpu_answer(case, answered_at=recorded - nras.CLOCK_SKEW_SECONDS - 60))
    assert early.checks["I7"].result == checks.UNPROVEN and early.verdict == "unavailable"
    assert "the local clock is behind NVIDIA's" in early.checks["I7"].detail
    # The code says the clock is the reason, so a client can ask for it to be set.
    assert early.checks["I7"].code == "clock" and early.code == "clock"
    assert early.gpu.clock_behind is True
    # Another reason for no verdict keeps the general code.
    assert vec.verify(case, gpu=None).code == "unavailable"
    within = vec.verify(case, gpu=vec.gpu_answer(case, answered_at=recorded - nras.CLOCK_SKEW_SECONDS))
    assert within.checks["I7"].result == checks.PASS
    answer = json.loads(case.nras_answer)
    tokens = [answer[0][1], *answer[1].values()]
    keys = json.loads(case.jwks)
    kid = keys["keys"][0]["kid"]
    signer = x509.load_der_x509_certificate(base64.b64decode(keys["keys"][0]["x5c"][0]))
    after = int(signer.not_valid_after_utc.timestamp()) + nras.CLOCK_SKEW_SECONDS + 1
    before = int(signer.not_valid_before_utc.timestamp()) - nras.CLOCK_SKEW_SECONDS - 1
    assert nras.time_refusal(tokens, keys, [kid], recorded) is None
    result, why = nras.time_refusal(tokens, keys, [kid], after)
    assert result == "fail" and "no longer valid at the time of the answer" in why
    result, why = nras.time_refusal([], keys, [kid], before)
    assert result == "unavailable" and "not yet valid" in why


def test_the_device_binding_and_the_fabric_rule_read_signed_values(bound):
    from chutes_attest.inference_evidence import nras
    from chutes_attest.inference_evidence.nvattest import chain, spdm

    gpus = bound.entry()["gpu_evidence"]
    identities = [chain.chain_identity(base64.b64decode(g["certificate"])) for g in gpus]
    claims = [
        {"ueid": i.leaf_certificate_serial, "hwmodel": i.identity_certificate_cn.split()[0]}
        for i in identities
    ]
    assert nras.device_binding_refusal(claims, identities) is None
    for change, reason in (
        ({"ueid": None}, "(ueid)"),
        ({"ueid": "1"}, "(ueid)"),
        ({"hwmodel": "GB100"}, "names model 'GB100'"),
        ({"hwmodel": None}, "names model None"),
    ):
        changed = [dict(claims[0], **change), *claims[1:]]
        assert reason in nras.device_binding_refusal(changed, identities)
    reports = [spdm.parse_gpu_report(base64.b64decode(g["evidence"])) for g in gpus]
    assert nras.hopper_fabric_refusal(reports) is None
    other = reports[0].__class__(**{**reports[0].__dict__, "switch_pdis": reports[0].switch_pdis[:-1] + (b"\x01" * 8,)})
    assert "same 4 NVSwitches" in nras.hopper_fabric_refusal([other, *reports[1:]])
    one = reports[0].switch_pdis[0]
    fewer = reports[0].__class__(
        **{**reports[0].__dict__, "switch_pdis": tuple(p for p in reports[0].switch_pdis if p != one)}
    )
    assert len(fewer.switch_pdi_set()) == 3
    assert "same 4 NVSwitches" in nras.hopper_fabric_refusal([fewer] * len(reports))


def test_each_gpu_token_names_its_own_leaf_and_model(monkeypatch, bound):
    from chutes_attest.inference_evidence import nras
    from chutes_attest.inference_evidence.nvattest import chain

    original = chain.chain_identity
    for change, reason in (
        ({"leaf_certificate_serial": "1"}, "does not name its leaf certificate (ueid)"),
        ({"identity_certificate_cn": "GB100 A01 GSP BROM"}, "names model 'GH100'"),
    ):
        monkeypatch.setattr(
            chain,
            "chain_identity",
            lambda pem, change=change: original(pem).__class__(**{**original(pem).__dict__, **change}),
        )
        verdict = nras.appraise(
            bound.entry()["gpu_evidence"], bound.n.hex(), vec.gpu_answer(bound), expected_gpu_count=8
        )
        assert verdict.result == "fail" and reason in verdict.detail
    monkeypatch.setattr(chain, "chain_identity", original)


def test_the_nras_request_is_bounded(monkeypatch, bound):
    from chutes_attest.inference_evidence import nras

    gpus = bound.entry()["gpu_evidence"]
    size = len(nras.gpu_request(gpus, bound.n.hex()))
    monkeypatch.setattr(nras, "MAX_REQUEST_BYTES", size - 1)
    with pytest.raises(nras.GpuVerdictError, match="would exceed"):
        nras.gpu_request(gpus, bound.n.hex())


# ----------------------------------------------------------------- when NVIDIA may be asked


def test_nvidia_is_asked_only_after_the_tds_own_checks_pass(case):
    """Computed without an answer: NVIDIA may be asked for the recorded evidence; for evidence a
    check of I1-I6 refuses or cannot decide, it may not (the TD did not sign it under the key, or
    its quote or image is not verified)."""
    assert checks.nvidia_may_be_asked(vec.verify(case, gpu=None))
    refused = [
        vec.verify(case, gpu=None, entry=change(case.entry()))
        for name, (change, _failing) in MUTATIONS.items()
        if name != "workload" or case.name == "h200-1.6.0"
    ]
    refused += [
        vec.verify(case, gpu=None, collateral=None),
        vec.verify(case, gpu=None, measurements=None),
        vec.verify(case, gpu=None, e2e_pubkey=vec.OTHER_KEY),
        vec.verify(case, gpu=None, nonce="ab" * 32),
        vec.verify(case, gpu=None, check_gpus=False),
    ]
    for verdict in refused:
        assert not checks.nvidia_may_be_asked(verdict), verdict.detail
    # With an answer the question no longer arises.
    assert not checks.nvidia_may_be_asked(vec.verify(case))


def _fake_token(claims: dict) -> str:
    """A token text whose claims ``nras.time_refusal`` reads (it reads verified tokens again, so
    no signature is checked there)."""
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"e30.{payload}.sig"


def test_a_decided_failure_is_never_reported_as_the_clock(monkeypatch, bound):
    """A clock behind NVIDIA's gives ``clock`` only when nothing else is decided: a malformed time
    after a future one is ``fail``; a later GPU rule that fails is ``fail``; another undecided
    check keeps the verdict's code ``unavailable``."""
    from chutes_attest.inference_evidence import nras
    from chutes_attest.inference_evidence.nvattest import spdm

    keys = json.loads(bound.jwks)
    future, malformed = _fake_token({"iat": 4_000_000_000}), _fake_token({"iat": "soon"})
    assert nras.time_refusal([future], keys, [], 0)[0] == "unavailable"
    assert nras.time_refusal([future, malformed], keys, [], 0)[0] == "fail"
    early = vec.gpu_answer(bound, answered_at=vec.gpu_answer(bound).answered_at - 180)
    gpus = bound.entry()["gpu_evidence"]
    assert nras.appraise(gpus, bound.n.hex(), early, expected_gpu_count=8).clock_behind
    original = spdm.parse_gpu_report

    def other_fabric(report):
        parsed = original(report)
        return parsed.__class__(**{**parsed.__dict__, "switch_pdis": ()})

    monkeypatch.setattr(spdm, "parse_gpu_report", other_fabric)
    verdict = nras.appraise(gpus, bound.n.hex(), early, expected_gpu_count=8)
    assert verdict.result == "fail" and not verdict.clock_behind
    assert "same 4 NVSwitches" in verdict.detail
    monkeypatch.setattr(spdm, "parse_gpu_report", original)
    mixed = vec.verify(bound, gpu=early, config_id=None)
    assert mixed.checks["I7"].code == "clock" and mixed.checks["P8"].result == checks.UNPROVEN
    assert mixed.verdict == "unavailable" and mixed.code == "unavailable"


def test_a_pass_of_a_bound_quote_names_the_workload_the_td_attested(case):
    verdict = vec.verify(case)
    if case.name == "h200-1.6.0":
        signed = case.entry()["workload"]
        expected = {key: signed[key] for key in ("chute_id", "config_id", "image_digest")}
        assert verdict.attested_workload == expected
        assert expected["config_id"] == case.meta["config_id"]
    else:
        # An unbound layout binds no workload.
        assert verdict.layout == "unbound" and verdict.attested_workload is None
    assert verdict.record()["attested_workload"] == verdict.attested_workload
    # Only a pass names it: an undecided or refused verdict does not.
    assert vec.verify(case, gpu=None).attested_workload is None
    assert vec.verify(case, e2e_pubkey=vec.OTHER_KEY).attested_workload is None


def test_a_workload_the_quote_does_not_bind_is_never_named(bound):
    """A changed workload beside the recorded quote: I4 and I5 refuse it, and the verdict names
    no workload, though its record keeps the evidence's for inspection."""
    entry = bound.entry()
    entry["workload"] = dict(entry["workload"], config_id="00000000-0000-0000-0000-000000000000")
    verdict = vec.verify(bound, entry=entry, config_id="00000000-0000-0000-0000-000000000000")
    assert verdict.verdict == "fail" and verdict.attested_workload is None
