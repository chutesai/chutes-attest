"""I7 for one Hopper GPU on a measurement row of one (``inference_evidence.nras``, mode ``none``):
exactly one GPU in single-GPU passthrough, no NVSwitches, and the count of the row. The evidence and
NVIDIA's answers are signed by test keys (``tests/fixtures/nvidia_synthetic.py``)."""

from __future__ import annotations

import dataclasses
import json

import pytest
from chutes_attest.inference_evidence import checks, chute_evidence, nras
from chutes_attest.inference_evidence.nvattest import policy as rules

from tests.fixtures import nvidia_synthetic as nv
from tests.unit import inference_vectors as vec

POLICY = nv.trusting_test_signer(nras.load_policy())


def answer(service) -> tuple[list, nras.GpuAnswer]:
    gpus, _switches = service.board.evidence()
    request = nras.gpu_request(gpus, nv.NONCE)
    asked = json.loads(request)["claims_version"]
    return gpus, nras.GpuAnswer(
        request=request,
        status=200,
        body=json.dumps(service.answer(rules.GPU_LEG, service.board.gpus, asked)).encode(),
        answered_at=nv.NOW,
        keys=nras.parse_gpu_keys(json.dumps(service.keys()).encode()),
    )


def appraise(board, count, change=None):
    service = nv.Nras(board)
    service.change = change or {}
    gpus, recorded = answer(service)
    return nras.appraise(gpus, nv.NONCE, recorded, expected_gpu_count=count, policy=POLICY)


def test_one_hopper_gpu_passes_on_a_row_of_one():
    verdict = appraise(nv.Board(1), 1)
    assert verdict.result == "pass", verdict.detail
    assert verdict.attested() == {"attested": 1, "of": 1, "mode": "none", "one_gpu": True}
    assert verdict.record()["mode"] == "none" and verdict.record()["expected_gpu_count"] == 1
    assert verdict.scope_text == nras.SCOPE_TEXTS["none"] and verdict.shared_vm is None
    assert "1 HOPPER GPU signing single-GPU passthrough mode SPT" in verdict.detail


@pytest.mark.parametrize("count", [0, 2, 7, 8, 9])
def test_one_hopper_gpu_fails_on_a_row_of_another_count(count):
    assert appraise(nv.Board(1), count).result == "fail"


@pytest.mark.parametrize(
    "board",
    [nv.Board(8, 4), nv.Board(8), nv.Board(2), nv.Board(1, flag=nv.PPCIE), nv.Board(1, flag=nv.MPT)],
    ids=["whole board", "eight on their own", "two", "protected PCIe", "MPT"],
)
def test_other_evidence_fails_on_a_row_of_one(board):
    verdict = appraise(board, 1)
    assert verdict.result == "fail"
    assert verdict.scope_text is None and verdict.attested() is None


@pytest.mark.parametrize("field", [nv.FEATURE_FLAG, nv.OPAQUE_VERSION])
def test_the_gpu_must_sign_its_mode(field):
    board = nv.Board(1)
    board.gpus[0].fields.pop(field)
    assert appraise(board, 1).result == "fail"


def test_a_hopper_gpu_that_signs_protected_pcie_status_fails():
    board = nv.Board(1)
    board.gpus[0].fields[nv.STATUS] = b"\xaa"
    assert appraise(board, 1).result == "fail"


@pytest.mark.parametrize("claim", ["dbgstat", "measres", "secboot"])
def test_nvidias_required_claims_count_as_for_a_board(claim):
    verdict = appraise(nv.Board(1), 1, {"GPU-0": lambda claims: claims.update({claim: "other"})})
    assert verdict.result == "fail" and claim in verdict.detail


def test_a_blackwell_gpu_on_a_row_of_one_keeps_its_rule():
    verdict = appraise(nv.Board(1, chip="GB20X", arch="BLACKWELL"), 1)
    assert verdict.result == "pass" and verdict.mode == "nvle" and verdict.one_gpu


# ------------------------------------------------------------------------------ the check I7


@pytest.fixture
def one():
    """An instance's evidence with one Hopper GPU, a row of one, and NVIDIA's answer."""
    case = vec.load("h200-1.6.0")
    body = json.dumps(
        {"evidence": [case.entry()], "failed_instance_ids": [], "excluded_instance_ids": []}
    ).encode()
    recorded = chute_evidence.parse_chute_evidence(body, case.chute_id).entry(case.instance_id)
    gpus, nvidia = answer(nv.Nras(nv.Board(1)))
    row = vec.measurement_list().match(recorded.quote)
    return (
        dataclasses.replace(recorded, gpu_evidence=tuple(gpus), nvswitch_evidence_raw="[]"),
        dataclasses.replace(row, gpu_count=1, nvswitch_count=0),
        nvidia,
    )


def check(evidence, row, nvidia):
    return checks.check_gpu(evidence, row, bytes.fromhex(nv.NONCE), nvidia, policy=POLICY)[0]


def test_i7_passes_one_hopper_gpu_and_asks_nvidia_first(one):
    evidence, row, nvidia = one
    assert check(evidence, row, None).result == checks.UNPROVEN
    assert check(evidence, row, nvidia).result == checks.PASS
    without = dataclasses.replace(evidence, nvswitch_evidence_raw=None)
    unlisted = dataclasses.replace(row, nvswitch_count=None)
    assert check(without, unlisted, nvidia).result == checks.PASS


@pytest.mark.parametrize("raw", ['[{"certificate": "", "evidence": ""}]', "{}", "null", "x"])
def test_i7_refuses_nvswitch_evidence_beside_one_gpu(one, raw):
    evidence, row, nvidia = one
    refused = check(dataclasses.replace(evidence, nvswitch_evidence_raw=raw), row, nvidia)
    assert refused.result == checks.FAIL and "without NVSwitches" in refused.detail


def test_i7_refuses_one_gpu_on_a_row_with_nvswitches(one):
    evidence, row, nvidia = one
    refused = check(evidence, dataclasses.replace(row, nvswitch_count=4), nvidia)
    assert refused.result == checks.FAIL and "without NVSwitches" in refused.detail


@pytest.mark.parametrize("count", [2, 4, 7, 9])
def test_i7_refuses_a_hopper_row_that_is_neither_one_gpu_nor_a_board(one, count):
    evidence, row, nvidia = one
    refused = check(evidence, dataclasses.replace(row, gpu_count=count), nvidia)
    assert refused.result == checks.FAIL and "or as one GPU on a row of one" in refused.detail


def test_i7_refuses_one_gpu_on_a_row_of_eight(one):
    evidence, row, nvidia = one
    assert check(evidence, dataclasses.replace(row, gpu_count=8), nvidia).result == checks.FAIL
