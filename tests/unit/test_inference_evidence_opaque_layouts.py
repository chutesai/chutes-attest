"""I7 for reports whose opaque data has a header (``inference_evidence.gpu_report``): NVIDIA is asked for
claims version 4.0 and its answer appraised under that version's policy, and reports without a header
keep 3.0. The evidence and NVIDIA's answers are signed by test keys
(``tests/fixtures/nvidia_synthetic.py``)."""

from __future__ import annotations

import asyncio
import dataclasses
import json

import httpx
import pytest
from chutes_attest import e2e_verifier
from chutes_attest.inference_evidence import chute_evidence, checks, gpu_report, nras
from chutes_attest.inference_evidence.nvattest import policy as rules

from tests.fixtures import nvidia_synthetic as nv
from tests.unit import inference_vectors as vec

VERSIONS = ("3.0", "4.0")
POLICIES = {version: nv.trusting_test_signer(nras.load_policy(version)) for version in VERSIONS}
UNKNOWN = b"NVDAOD" + bytes([0, 0, 3, 0, 0, 0])


def recorded(board, *, request=None, version=None, change=None) -> tuple[list, nras.GpuAnswer]:
    """The board's GPU entries and NVIDIA's answer in ``version``, by default the one asked for."""
    service = nv.Nras(board)
    service.change = change or {}
    gpus, _switches = board.evidence()
    request = nras.gpu_request(gpus, nv.NONCE) if request is None else request(gpus)
    asked = version or json.loads(request)["claims_version"]
    return gpus, nras.GpuAnswer(
        request=request,
        status=200,
        body=json.dumps(service.answer(rules.GPU_LEG, board.gpus, asked)).encode(),
        answered_at=nv.NOW,
        keys=nras.parse_gpu_keys(json.dumps(service.keys()).encode()),
    )


def appraise(board, count, *, policy="4.0", **options):
    gpus, answer = recorded(board, **options)
    return nras.appraise(
        gpus, nv.NONCE, answer, expected_gpu_count=count, policy=POLICIES[policy]
    )


def asking(version):
    """``nras.gpu_request`` with another claims version."""

    def request(gpus):
        body = json.loads(nras.gpu_request(gpus, nv.NONCE))
        return json.dumps({**body, "claims_version": version}).encode()

    return request


@pytest.mark.parametrize(
    ("board", "count", "mode"),
    [
        ({}, 1, "none"),
        ({"gpus": 8, "switches": 4}, 8, "ppcie-per-gpu"),
        ({"gpus": 8, "flag": nv.MPT, "chip": "GB100", "arch": "BLACKWELL"}, 8, "nvle"),
        ({"chip": "GB20X", "arch": "BLACKWELL"}, 8, "nvle"),
    ],
    ids=["one Hopper GPU", "a Hopper board", "eight Blackwell GPUs", "one of eight"],
)
def test_every_mode_passes_in_both_layouts(board, count, mode):
    old = appraise(nv.Board(**board), count, policy="3.0")
    new = appraise(nv.Board(**board, header=nv.HEADER), count)
    for verdict, version in ((old, "3.0"), (new, "4.0")):
        assert (verdict.result, verdict.mode) == ("pass", mode), verdict.detail
        record = verdict.record()
        assert record["claims_version"] == version
        assert record["policy_sha256"] == nras.load_policy(version).sha256
        assert f"(claims {version}, overall true" in verdict.detail
    assert old.attested() == new.attested()


def test_a_policy_of_4_0_other_than_the_pinned_one_is_not_loaded(monkeypatch):
    monkeypatch.setattr(nras, "POLICY_4_SHA256", "0" * 64)
    with pytest.raises(RuntimeError, match="claims version 4.0 is .*, not the pinned"):
        nras.load_policy.__wrapped__("4.0")


def test_the_request_differs_in_the_claims_version_only():
    entry = {"certificate": "QQ==", "arch": "HOPPER"}
    for header, version in ((None, "3.0"), (nv.HEADER, "4.0")):
        report = nv.Board(1, header=header).gpus[0].item()["evidence"]
        assert nras.gpu_request([{**entry, "evidence": report}], nv.NONCE) == (
            b'{"nonce": "%s", "evidence_list": [{"evidence": "%s", "certificate": "QQ=="}], '
            b'"arch": "HOPPER", "claims_version": "%s"}'
            % (nv.NONCE.encode(), report.encode(), version.encode())
        )


@pytest.mark.parametrize("header", [None, nv.HEADER], ids=["fields alone", "with a header"])
def test_a_question_in_the_version_of_the_other_layout_fails(header):
    right, wrong = VERSIONS if header is None else reversed(VERSIONS)
    for version in VERSIONS:
        verdict = appraise(
            nv.Board(1, header=header), 1, policy=right, request=asking(wrong), version=version
        )
        assert verdict.result == "fail"
        assert f"request form, claims version {right})" in verdict.detail


@pytest.mark.parametrize("header", [None, nv.HEADER], ids=["fields alone", "with a header"])
def test_an_answer_in_the_version_of_the_other_layout_fails(header):
    right, wrong = VERSIONS if header is None else reversed(VERSIONS)
    verdict = appraise(nv.Board(1, header=header), 1, policy=right, version=wrong)
    assert verdict.result == "fail"
    assert f"x-nvidia-ver is '{wrong}', not {right}" in verdict.detail
    for version in VERSIONS:
        verdict = appraise(nv.Board(1, header=header), 1, policy=wrong, version=version)
        assert verdict.result == "unavailable" and verdict.record() is None


@pytest.mark.parametrize("policy", [None, "4.0"])
def test_the_packaged_policy_of_the_version_is_applied(policy):
    gpus, answer = recorded(nv.Board(1, header=nv.HEADER))
    given = None if policy is None else nras.load_policy(policy)
    verdict = nras.appraise(gpus, nv.NONCE, answer, expected_gpu_count=1, policy=given)
    assert verdict.result == "fail" and "reaches no pinned anchor" in verdict.detail
    assert verdict.policy_sha256 == nras.POLICY_4_SHA256
    assert verdict.record()["claims_version"] == "4.0"


@pytest.mark.parametrize(
    "change",
    [
        lambda claims: claims.update({"x-nvidia-gpu-claims-version": "3.0"}),
        lambda claims: claims.pop("x-nvidia-gpu-claims-version"),
        lambda claims: claims.update(measres="fail"),
        lambda claims: claims.update(dbgstat="enabled"),
    ],
)
def test_the_claims_of_4_0_count(change):
    verdict = appraise(nv.Board(8, 4, header=nv.HEADER), 8, change={"GPU-6": change})
    assert verdict.result == "fail" and "GPU-6: " in verdict.detail


CHAIN = "x-nvidia-gpu-vbios-rim-cert-chain"


def no_revocation_answer(claims):
    claims[CHAIN]["x-nvidia-cert-ocsp-nonce-matches"] = False
    del claims[CHAIN]["x-nvidia-cert-ocsp-response-valid"]


@pytest.mark.parametrize("overall", [True, False])
def test_no_usable_revocation_answer_is_no_verdict(overall):
    change = {
        "GPU-6": no_revocation_answer,
        "GPU-overall": lambda claims: claims.update({"x-nvidia-overall-att-result": overall}),
    }
    verdict = appraise(nv.Board(8, 4, header=nv.HEADER), 8, change=change)
    assert (verdict.result, verdict.detail) == ("unavailable", nras.NO_REVOCATION_ANSWER)
    assert not verdict.clock_behind and verdict.attested() is None


@pytest.mark.parametrize(
    ("change", "match"),
    [
        ({"GPU-1": lambda c: c.update(dbgstat="enabled")}, "x-nvidia-overall-att-result"),
        ({"GPU-6": lambda c: (no_revocation_answer(c), c.update(measres="fail"))}, "x-nvidia-overall"),
        ({"GPU-6": lambda c: (no_revocation_answer(c), c.pop(CHAIN))}, "x-nvidia-overall-att-result"),
        (
            {"GPU-6": lambda c: c[CHAIN].update({"x-nvidia-cert-ocsp-status": None})},
            "x-nvidia-overall-att-result",
        ),
        ({"GPU-1": lambda c: c[CHAIN].update({"x-nvidia-cert-status": "revoked"})}, "x-nvidia-overall"),
        ({"GPU-1": lambda c: c.update(ueid="1")}, "GPU 1's token does not name its leaf"),
        ({"GPU-overall": lambda c: c["submods"].update({"GPU-1": ["DIGEST", []]})}, "digest of GPU-1"),
        ({"GPU-overall": lambda c: c.update(iss="https://other.example")}, "x-nvidia-overall-att-result"),
    ],
)
def test_a_failure_comes_before_a_missing_revocation_answer(change, match):
    def overall(claims):
        claims.update({"x-nvidia-overall-att-result": False})
        change.get("GPU-overall", lambda _claims: None)(claims)

    changes = {"GPU-6": no_revocation_answer, **change, "GPU-overall": overall}
    verdict = appraise(nv.Board(8, 4, header=nv.HEADER), 8, change=changes)
    assert verdict.result == "fail" and match in verdict.detail, verdict.detail


def test_a_gpu_in_another_mode_fails_whatever_the_revocation_answer_is():
    board = nv.Board(1, flag=nv.PPCIE, header=nv.HEADER)
    verdict = appraise(board, 1, change={"GPU-0": no_revocation_answer})
    assert verdict.result == "fail" and "FEATURE_FLAG PPCIE" in verdict.detail


def test_in_3_0_the_revocation_status_decides_alone():
    def change(claims):
        claims[CHAIN].update(dict.fromkeys(nras.REVOCATION_ANSWER, False))

    verdict = appraise(nv.Board(1), 1, policy="3.0", change={"GPU-0": change})
    assert verdict.result == "pass", verdict.detail


def test_gpus_of_both_layouts_fail():
    board = nv.Board(8, 4)
    board.gpus[3].header = nv.HEADER
    gpus, _switches = board.evidence()
    with pytest.raises(nras.GpuVerdictError, match="opaque data in different layouts"):
        nras.gpu_request(gpus, nv.NONCE)
    answer = nras.GpuAnswer(b"", None, b"", 0, None)
    verdict = nras.appraise(gpus, nv.NONCE, answer, expected_gpu_count=8)
    assert verdict.result == "fail" and "different layouts" in verdict.detail


# --------------------------------------------------------- a header of an unknown version


def unknown(nonce=nv.NONCE):
    board = nv.Board(1, header=UNKNOWN)
    board.gpus[0].nonce = nonce
    return [unit.item() for unit in board.gpus]


def test_a_header_of_an_unknown_version_is_no_verdict():
    gpus = unknown()
    with pytest.raises(gpu_report.UnknownLayout, match="GPU 0's report .* version 3.0.0"):
        nras.gpu_request(gpus, nv.NONCE)
    answer = nras.GpuAnswer(b"", None, b"", 0, None)
    verdict = nras.appraise(gpus, nv.NONCE, answer, expected_gpu_count=1)
    assert verdict.result == "unavailable" and not verdict.appraised
    assert verdict.detail.startswith("GPU 0's report has opaque data of version 3.0.0")


def test_what_is_decided_without_the_layout_still_fails():
    answer = nras.GpuAnswer(b"", None, b"", 0, None)
    verdict = nras.appraise(unknown("b8" * 32), nv.NONCE, answer, expected_gpu_count=1)
    assert verdict.result == "fail" and "SPDM request nonce" in verdict.detail


@pytest.fixture
def i7():
    """I7 for the GPU entries given, on a row of one H200."""
    case = vec.load("h200-1.6.0")
    body = json.dumps(
        {"evidence": [case.entry()], "failed_instance_ids": [], "excluded_instance_ids": []}
    ).encode()
    entry = chute_evidence.parse_chute_evidence(body, case.chute_id).entry(case.instance_id)
    row = dataclasses.replace(
        vec.measurement_list().match(entry.quote), gpu_count=1, nvswitch_count=0
    )

    def check(gpus, answer=None):
        evidence = dataclasses.replace(
            entry, gpu_evidence=tuple(gpus), nvswitch_evidence_raw="[]"
        )
        nonce = bytes.fromhex(nv.NONCE)
        return checks.check_gpu(evidence, row, nonce, answer, policy=POLICIES["4.0"])[0]

    return check


def test_i7_passes_a_report_with_a_header(i7):
    gpus, answer = recorded(nv.Board(1, header=nv.HEADER))
    assert i7(gpus).result == checks.UNPROVEN
    assert i7(gpus, answer).result == checks.PASS


def test_i7_is_unproven_for_an_unknown_version_and_fails_for_another_nonce(i7):
    check = i7(unknown())
    assert check.result == checks.UNPROVEN and "opaque data of version 3.0.0" in check.detail
    assert i7(unknown("b8" * 32)).result == checks.FAIL


def test_the_sidecar_does_not_ask_nvidia_about_an_unknown_version(monkeypatch):
    async def refuse(*args, **options):
        raise AssertionError("NVIDIA was asked")

    monkeypatch.setattr(e2e_verifier, "_get", refuse)
    source = object.__new__(e2e_verifier.InferenceSource)
    source._nvidia = httpx.AsyncClient()
    answer = asyncio.run(source.gpu_answer(unknown(), nv.NONCE))
    assert (answer.status, answer.request) == (None, b"")
