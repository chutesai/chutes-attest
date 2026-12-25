"""Receipt mode (``runtime_verifier.verify_runtime_bundle``) on a GPU instance: the number of GPUs is the
receipt's launch profile's, one Hopper GPU passes in mode ``none``, and eight pass in ``protected-pcie``
with their NVSwitches, also when the instance's event log records a model. The statement, the
evidence and NVIDIA's answers are signed by test keys; the receipt's signatures and the CPU's quote
are stubbed as passing."""

from __future__ import annotations

import asyncio
import hashlib

import pytest
from chutes_attest import gpu_verify
from chutes_attest import runtime_events as rt
from chutes_attest import runtime_verifier as runtime
from chutes_attest.statement import canonical, nvidia_statement_nonce

from tests.fixtures import nvidia_synthetic as nv
from tests.unit import runtime_bundle_kit as kit
from tests.unit import test_runtime_events as events

MODEL = {
    "repo_id": "chutes-test/tiny",
    "revision": "0123456789abcdef0123456789abcdef01234567",
    "manifest_sha256": "22" * 32,
}


def event_log(statement, model):
    """The log of ``statement``'s placement with ``model``, over the receipt's boot value, and the
    register value it leads to."""
    work = statement["workload"]
    isolation = {
        "isolated_netuid": None,
        "container_root": False,
        "endpoint_callers_sha256": None,
        "ssh_enabled": False,
    }
    same = ("owner", "job_id", "chute_id", "container_repository", "container_manifest_digest")
    placement = events.placement(
        config_id=work["config_id"],
        code_sha256=work["code_sha256"],
        placement_generation=statement["generation"]["placement_generation"],
        isolation=isolation,
        volumes=[],
        **{name: work[name] for name in same},
    )
    recorded = (rt.MODEL, {"config_id": work["config_id"], **model})
    ready = events.ready(statement["keys"]["agent_spki_sha256"])
    return events.log([ready, placement, recorded], baseline="a" * 96)


def run(monkeypatch, board, *, count, switches=True, change=None, machine=(), model=None, quoted=None):
    """The result for ``board``'s GPUs under a receipt whose launch profile has ``count`` H200s, and
    the number of GPUs each question to NVIDIA was asked for. ``machine``: more hardware checks.
    ``model``: the image records runtime events, and the placement loaded this model; ``quoted``: the
    register's value when it is not the log's."""
    kit.stub_verdicts(monkeypatch)
    passing = runtime.hardware_checks
    register = []

    async def hardware(bundle, manifest, **kwargs):
        checks, roots, parsed = await passing(bundle, manifest, **kwargs)
        logged, *_ = runtime.runtime_events_rows(
            bundle.statement, manifest, quoted or (register and register[0])
        )
        return [*checks, *logged, *machine], roots, parsed

    monkeypatch.setattr(runtime, "hardware_checks", hardware)
    service = nv.Nras(board)
    nv.install(monkeypatch, service)
    service.change = change or {}
    value, key = kit.signed_bundle()
    statement = value["statement"]
    if model is not None:
        statement["runtime_events"], final = event_log(statement, model)
        register.append(final)
    named = nvidia_statement_nonce(statement)
    service.nonce = gpu_verify.gpu_nonce(named, statement["keys"]["agent_spki_sha256"])
    for unit in (*board.gpus, *board.switches):
        unit.nonce = service.nonce
    gpus, fabric = board.evidence()
    fabric = fabric if switches else []
    value["nvidia_evidence"], value["nvswitch_evidence"] = gpus, fabric
    statement["gpu"] = {
        "gpu_uuids": [f"GPU-00000000-0000-4000-8000-{index:012d}" for index in range(len(gpus))],
        "assigned_device_certificate_sha256s": [
            item["attestation_certificate_sha256"] for item in gpu_verify.evidence_identities(gpus)
        ],
        "nvidia_nonce": named,
        "nvidia_evidence_sha256": hashlib.sha256(canonical(gpus)).hexdigest(),
        "nvswitch_evidence_sha256": hashlib.sha256(canonical(fabric)).hexdigest(),
    }
    kit.resign(value, key)
    receipt = kit.release_receipt(value)
    if model is not None:
        receipt.document["expected_measurements"][0]["runtime_events"] = rt.PROTOCOL
    receipt.document["compute_type"] = "gpu"
    receipt.document["launch_profiles"][0].update(gpu_count=count, expected_gpus=["h200"])
    asked = []
    original = gpu_verify.nvidia_verdict

    async def verdict(*args, **kwargs):
        asked.append(kwargs["gpu_count"])
        return await original(*args, **kwargs)

    monkeypatch.setattr(gpu_verify, "nvidia_verdict", verdict)
    result = asyncio.run(
        runtime.verify_runtime_bundle(
            value,
            nonce="c" * 64,
            intent=kit.intent(receipt),
            receipts=[receipt],
            receipt_pubkey="receipt.pub",
            provenance_pubkey="provenance.pub",
            release_status="active",
        )
    )
    return result, asked


def rows(result):
    return {check.name: check for check in result.checks}


@pytest.mark.parametrize(
    ("gpus", "switches", "mode"), [(1, 0, "none"), (8, 4, "protected-pcie")], ids=["one", "eight"]
)
def test_a_gpu_instance_passes_with_the_count_of_its_receipt(monkeypatch, gpus, switches, mode):
    result, asked = run(monkeypatch, nv.Board(gpus, switches), count=gpus)
    assert result.passed, [check for check in result.checks if not check.passed]
    assert result.trust_root_status["nvidia"] == "verified"
    assert rows(result)["nvidia_devices"].detail.endswith(f"mode: {mode}")
    assert result.gpu_placement_binding["config_id"] == kit.CONFIG
    assert asked == [gpus]


@pytest.mark.parametrize(("gpus", "switches"), [(1, 0), (8, 4)])
@pytest.mark.parametrize("header", [None, nv.HEADER], ids=["fields alone", "with a header"])
def test_a_gpu_instance_that_records_a_model_passes_and_names_it(
    monkeypatch, header, gpus, switches
):
    board = nv.Board(gpus, switches, header=header)
    result, asked = run(monkeypatch, board, count=gpus, model=MODEL)
    assert result.passed, [check for check in result.checks if not check.passed]
    assert asked == [gpus] and result.trust_root_status["nvidia"] == "verified"
    assert MODEL["manifest_sha256"] in rows(result)["runtime_events"].detail
    assert runtime.recorded_models(result) == [MODEL]
    assert result.model_weight_identity == "attested"
    assert runtime.expected_models_check(result, [MODEL]).passed
    other = {**MODEL, "manifest_sha256": "33" * 32}
    assert not runtime.expected_models_check(result, [other]).passed


def test_a_model_the_register_does_not_hold_ends_before_nvidia_is_asked(monkeypatch):
    result, asked = run(monkeypatch, nv.Board(1), count=1, model=MODEL, quoted="b" * 96)
    assert result.passed is False and asked == []
    assert "event_log_mismatch" in rows(result)["runtime_events"].detail
    assert runtime.recorded_models(result) is None
    assert result.model_weight_identity == "not-attested"
    assert not runtime.expected_models_check(result, [MODEL]).passed


def test_a_gpu_instance_without_a_model_attests_none(monkeypatch):
    result, _ = run(monkeypatch, nv.Board(1), count=1)
    assert result.passed and result.model_weight_identity == "not-attested"
    assert runtime.recorded_models(result) is None


@pytest.mark.parametrize(("gpus", "switches", "count"), [(1, 0, 8), (8, 4, 1), (1, 0, 2)])
def test_another_count_than_the_receipts_is_refused_before_nvidia_is_asked(
    monkeypatch, gpus, switches, count
):
    result, asked = run(monkeypatch, nv.Board(gpus, switches), count=count)
    assert result.passed is False and asked == []
    assert rows(result)["gpu_evidence_required"].passed is False


@pytest.mark.parametrize(("gpus", "switches"), [(1, 0), (8, 4)])
def test_nvidia_is_not_asked_about_a_machine_that_failed(monkeypatch, gpus, switches):
    failed = runtime.Check("measurements", False, "another image")
    result, asked = run(monkeypatch, nv.Board(gpus, switches), count=gpus, machine=[failed])
    assert result.passed is False and asked == []
    assert rows(result)["nvidia_devices"].passed is False
    assert "NVIDIA was not asked" in rows(result)["nvidia_devices"].detail
    assert "runtime_evidence" not in rows(result)
    assert result.gpu_placement_binding is None and "nvidia" not in result.trust_root_status


def test_eight_gpus_without_the_evidence_of_their_switches_are_refused(monkeypatch):
    result, _ = run(monkeypatch, nv.Board(8, 4), count=8, switches=False)
    assert result.passed is False and "nvidia_devices" not in rows(result)
    assert "evidence of their NVSwitches is missing" in rows(result)["runtime_evidence"].detail


def test_a_gpu_nvidia_does_not_confirm_is_refused(monkeypatch):
    change = {"GPU-0": lambda claims: claims.update(dbgstat="enabled")}
    result, _ = run(monkeypatch, nv.Board(1), count=1, change=change)
    assert result.passed is False
    assert "GPU-0: dbgstat" in rows(result)["runtime_evidence"].detail
