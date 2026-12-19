"""chutes-runtime-events/v1: the log rules, the statement field, the manifest block and the replay in
the relayed-bundle (``runtime_verifier.hardware_checks``) and direct (``verifier``) paths."""

import asyncio
import base64
import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from chutes_attest import runtime_events as rt
from chutes_attest import runtime_verifier, verifier
from chutes_attest.manifest import MeasurementManifest
from chutes_attest.statement import RuntimeStatementV1, canonical

REPO = Path(__file__).resolve().parents[2]
sys.path.append(str(REPO / "tests" / "fixtures"))
from tdx_synthetic import EXPECTED, build_synthetic_tdx_v4_quote  # noqa: E402

SPKI = "ab" * 32
BOOT_RTMR3 = "11" * 48
DIGEST = "sha256:" + "cd" * 32
CODE = "ef" * 32


def ready(spki=SPKI):
    return (rt.AGENT_READY, {"boot_id": "b-1", "server_id": "srv-1", "agent_spki_sha256": spki})


def placement(config_id="cfg-1", **changes):
    body = {
        "config_id": config_id,
        "server_id": "srv-1",
        "owner": "user-1",
        "job_id": "job-1",
        "chute_id": "chute-1",
        "container_repository": "org/image",
        "container_manifest_digest": DIGEST,
        "code_sha256": CODE,
        "launch_token_sha256": "01" * 32,
        "enrollment_generation": 1,
        "placement_generation": 3,
        "storage_mode": "member_volume",
        "isolation": {
            "isolated_netuid": None,
            "container_root": False,
            "endpoint_callers_sha256": None,
            "ssh_enabled": True,
        },
        "image_key": None,
        "volumes": [{"kind": "member", "id": "vol-1", "custody": "owner"}],
    }
    body.update(changes)
    return (rt.PLACEMENT, body)


def key_release(config_id="cfg-1", kind="volume-key", volume_id="vol-1", path="owner-post"):
    return (
        rt.KEY_RELEASE,
        {"config_id": config_id, "kind": kind, "volume_id": volume_id, "path": path},
    )


def teardown(config_id="cfg-1", reason="stop"):
    return (
        rt.TEARDOWN,
        {"config_id": config_id, "placement_generation": 3, "reason": reason},
    )


def guest_ops():
    return (
        rt.GUEST_OPS,
        {
            "boot_id": "b-1",
            "server_id": "srv-1",
            "enrollment_generation": 1,
            "jti_sha256": "02" * 32,
            "ssh_key_sha256": "03" * 32,
            "secrets": False,
        },
    )


def log(events, register="rtmr3", baseline=BOOT_RTMR3):
    algorithm = rt.REGISTERS[register][0]
    entries = []
    for label, body in events:
        raw = rt.canonical(body)
        entries.append((label, raw, rt.event_digest(label, raw, algorithm)))
    document = rt.build_document(register, baseline if register != "report-data" else None, entries)
    value = (
        None
        if register == "report-data"
        else rt.replay(bytes.fromhex(baseline), (d for _l, _r, d in entries), algorithm).hex()
    )
    return document, value


def verify(events, **kwargs):
    document, value = log(events)
    return rt.verify_log(
        document, register="rtmr3", baseline=BOOT_RTMR3, quoted=value, **kwargs
    )


# --- the protocol ------------------------------------------------------------------------------------


def test_labels_are_domain_separated_from_stage_0():
    assert all(label.startswith("chutes-runtime-events/v1/") for label in rt.LABELS)
    raw = rt.canonical({"a": 1})
    stage0 = hashlib.sha384(b"chutes-owner-vm/v1/ownership-event\0" + raw).digest()
    assert rt.event_digest(rt.PLACEMENT, raw, "sha384") != stage0


def test_a_placement_log_verifies_and_reports_the_open_placement():
    state = verify([ready(), placement(), key_release()], agent_spki_sha256=SPKI)
    assert state.current["config_id"] == "cfg-1"
    assert state.key_releases == [key_release()[1]]
    assert state.earlier_placements == 0


def test_replay_mismatch_refuses():
    document, value = log([ready(), placement()])
    other = bytes.fromhex(value)
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.verify_log(
            document,
            register="rtmr3",
            baseline=BOOT_RTMR3,
            quoted=bytes([other[0] ^ 1]).hex() + other[1:].hex(),
        )
    assert refused.value.code == "event_log_mismatch"


@pytest.mark.parametrize(
    "events",
    [
        [ready(), guest_ops()],
        [ready(), guest_ops(), placement()],
        [ready(), placement(), guest_ops()],
        [ready(), placement(), key_release(), teardown(), guest_ops(), ready()],
    ],
    ids=["idle", "before-placement", "after-placement", "after-teardown"],
)
def test_a_guest_ops_event_anywhere_in_the_boot_refuses(events):
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        verify(events)
    assert refused.value.code == "guest_ops_seen"


def test_a_truncated_log_does_not_replay():
    events = [ready(), guest_ops(), placement()]
    document, value = log(events)
    document["events"] = document["events"][:1] + document["events"][2:]
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.verify_log(document, register="rtmr3", baseline=BOOT_RTMR3, quoted=value)
    assert refused.value.code == "event_log_mismatch"
    document["events"] = document["events"][:1]
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.verify_log(document, register="rtmr3", baseline=BOOT_RTMR3, quoted=value)
    assert refused.value.code == "event_log_mismatch"


def test_a_reordered_log_does_not_replay():
    document, value = log([ready(), placement(), key_release()])
    document["events"][1], document["events"][2] = document["events"][2], document["events"][1]
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.verify_log(document, register="rtmr3", baseline=BOOT_RTMR3, quoted=value)
    assert refused.value.code == "event_log_mismatch"


def test_a_rewritten_body_does_not_match_its_digest():
    document, value = log([ready(), guest_ops()])
    forged = dict(ready()[1], boot_id="b-2")
    document["events"][1]["body_b64"] = base64.b64encode(rt.canonical(forged)).decode()
    document["events"][1]["label"] = rt.AGENT_READY
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.verify_log(document, register="rtmr3", baseline=BOOT_RTMR3, quoted=value)
    assert refused.value.code == "event_log_invalid"


def test_the_baseline_is_the_verifiers_never_the_logs():
    document, value = log([ready()], baseline="22" * 48)
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.verify_log(document, register="rtmr3", baseline=BOOT_RTMR3, quoted=value)
    assert refused.value.code == "event_log_baseline"


@pytest.mark.parametrize(
    "events,code",
    [
        ([], "agent_ready_missing"),
        ([placement(), ready()], "agent_ready_missing"),
        ([guest_ops(), ready()], "guest_ops_seen"),
        ([ready(), placement(), placement("cfg-2")], "placement_not_closed"),
        ([ready(), placement(), ready(), placement("cfg-2")], "placement_not_closed"),
        ([ready(), key_release()], "key_release_foreign"),
        ([ready(), placement(), key_release("cfg-2")], "key_release_foreign"),
        ([ready(), placement(), key_release(volume_id="vol-9")], "key_release_foreign"),
        (
            [ready(), placement(), key_release(kind="image-key", volume_id=None)],
            "key_release_foreign",
        ),
        ([ready(), placement(), ready(), key_release()], "key_release_foreign"),
        ([ready(), teardown()], "teardown_unmatched"),
        (
            [ready(), placement(), (rt.TEARDOWN, dict(teardown()[1], placement_generation=4))],
            "teardown_unmatched",
        ),
    ],
)
def test_the_log_rules(events, code):
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        verify(events)
    assert refused.value.code == code


def test_a_restart_interrupts_the_open_placement():
    state = verify([ready(), placement(), ready()])
    assert state.current is None and state.interrupted["config_id"] == "cfg-1"
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.check_placement(state, {"config_id": "cfg-1"})
    assert refused.value.code == "placement_missing"


def test_recording_guest_ops_keeps_the_other_rules_and_matches_no_placement():
    state = verify([ready(), placement(), guest_ops()], allow_guest_ops=True)
    assert state.guest_ops == [guest_ops()[1]] and state.current["config_id"] == "cfg-1"
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.check_placement(state, {"config_id": "cfg-1"})
    assert refused.value.code == "guest_ops_seen"
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        verify([guest_ops()], allow_guest_ops=True)
    assert refused.value.code == "agent_ready_missing"


def test_a_prefix_read_after_the_quote_verifies_only_the_quoted_events():
    document, _ = log([ready(), placement(), guest_ops()])
    _, quoted = log([ready(), placement()])
    events, state = rt.verified_prefix(
        document, register="rtmr3", baseline=BOOT_RTMR3, quoted=quoted
    )
    assert len(events) == 2 and state.current["config_id"] == "cfg-1"
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.verified_prefix(document, register="rtmr3", baseline=BOOT_RTMR3, quoted="00" * 48)
    assert refused.value.code == "event_log_mismatch"
    _, all_quoted = log([ready(), placement(), guest_ops()])
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.verified_prefix(document, register="rtmr3", baseline=BOOT_RTMR3, quoted=all_quoted)
    assert refused.value.code == "guest_ops_seen"


def test_non_json_constants_and_deep_nesting_are_invalid_not_errors():
    document, value = log([ready()])
    document["events"][0]["body_b64"] = base64.b64encode(b'{"a":NaN}').decode()
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.verify_log(document, register="rtmr3", baseline=BOOT_RTMR3, quoted=value)
    assert refused.value.code == "event_log_invalid"
    deep = {"schema": rt.LOG_SCHEMA, "register": "rtmr3", "algorithm": "sha384",
            "baseline": BOOT_RTMR3, "events": float("nan")}
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.parse_log(deep, register="rtmr3", baseline=BOOT_RTMR3)
    assert refused.value.code == "event_log_invalid"


def test_a_restart_that_retires_the_placement_allows_the_next():
    state = verify(
        [ready(), placement(), ready(), teardown(reason="restart"), placement("cfg-2")]
    )
    assert state.current["config_id"] == "cfg-2" and state.earlier_placements == 1


def test_the_last_agent_ready_names_the_evidence_key():
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        verify([ready(), placement()], agent_spki_sha256="cd" * 32)
    assert refused.value.code == "agent_key_mismatch"


@pytest.mark.parametrize(
    "expected,volume",
    [
        ({"owner": "user-2"}, None),
        ({"container_manifest_digest": "sha256:" + "00" * 32}, None),
        ({"code_sha256": "00" * 32}, None),
        ({"job_id": None}, None),
        ({"config_id": "cfg-9"}, None),
        ({}, "vol-9"),
    ],
)
def test_a_placement_that_differs_from_the_expectation_refuses(expected, volume):
    state = verify([ready(), placement()])
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.check_placement(state, expected, volume_id=volume)
    assert refused.value.code == "placement_mismatch"


def test_a_matching_placement_passes_and_an_idle_log_has_none():
    state = verify([ready(), placement()])
    rt.check_placement(
        state,
        {
            "owner": "user-1",
            "job_id": "job-1",
            "container_manifest_digest": DIGEST,
            "code_sha256": CODE,
        },
        volume_id="vol-1",
    )
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.check_placement(verify([ready()]), {"owner": "user-1"})
    assert refused.value.code == "placement_missing"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(schema="chutes-owner-vm/v1/event-log"),
        lambda d: d.update(register="pcr15"),
        lambda d: d.update(extra=1),
        lambda d: d["events"][0].update(label="chutes-owner-vm/v1/ownership-event"),
        lambda d: d["events"][0].update(digest=d["events"][0]["digest"].upper()),
        lambda d: d["events"][0].update(body_b64=base64.b64encode(b'{"b": 1, "a": 2}').decode()),
        lambda d: d["events"].extend([d["events"][0]] * rt.MAX_EVENTS),
    ],
    ids=["schema", "register", "key", "foreign-label", "digest-case", "non-canonical", "too-long"],
)
def test_a_malformed_log_is_invalid(mutate):
    document, value = log([ready()])
    mutate(document)
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.verify_log(document, register="rtmr3", baseline=BOOT_RTMR3, quoted=value)
    assert refused.value.code in ("event_log_invalid", "event_log_mismatch")


def test_a_body_outside_its_shape_is_invalid():
    body = dict(placement()[1])
    body["volumes"] = list(reversed(body["volumes"] + [{"kind": "z", "id": "x", "custody": None}]))
    with pytest.raises(rt.RuntimeEventsRefused):
        verify([ready(), (rt.PLACEMENT, body)])
    with pytest.raises(rt.RuntimeEventsRefused):
        verify([ready(), placement(), key_release(kind="image-key", volume_id="vol-1")])


def test_pcr15_and_report_data_logs():
    document, value = log([ready(), placement()], register="pcr15", baseline="0" * 64)
    rt.verify_log(document, register="pcr15", baseline="0" * 64, quoted=value)
    with pytest.raises(rt.RuntimeEventsRefused):
        rt.verify_log(document, register="pcr15", baseline="0" * 64, quoted=None)
    document, _ = log([ready(), guest_ops()], register="report-data")
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.verify_log(document, register="report-data", baseline=None, quoted=None)
    assert refused.value.code == "guest_ops_seen"


def test_matching_prefix_finds_the_quoted_state_of_a_later_log():
    document, _ = log([ready(), placement(), key_release()])
    events = rt.parse_log(document, register="rtmr3", baseline=BOOT_RTMR3)
    quoted = rt.register_value(events[:2], "rtmr3", BOOT_RTMR3)
    assert rt.matching_prefix(events, "rtmr3", BOOT_RTMR3, quoted.upper()) == 2
    assert rt.matching_prefix(events, "rtmr3", BOOT_RTMR3, BOOT_RTMR3) == 0
    assert rt.matching_prefix(events, "rtmr3", BOOT_RTMR3, "00" * 48) is None


def test_the_platform_registers():
    assert rt.platform_register("tdx", "gcp") == "rtmr3"
    assert rt.platform_register("tdx", "bare-metal") == "rtmr3"
    assert rt.platform_register("sev-snp", "gcp") == "pcr15"
    assert rt.platform_register("sev-snp", "bare-metal") == "report-data"


# --- the statement field and the manifest block -----------------------------------------------------


def statement_document(events=None, register="rtmr3", **workload):
    document = {
        "schema": "chutes.runtime-statement.v1",
        "version": 1,
        "issued_at": "2026-12-08T00:00:00+00:00",
        "expires_at": "2026-12-08T00:02:00+00:00",
        "caller_nonce": "aa" * 32,
        "platform": {
            "tee_type": "tdx" if register == "rtmr3" else "sev-snp",
            "provider": "bare-metal" if register != "pcr15" else "gcp",
            "deployment_model": "model-a",
            "release_id": "rel-1",
            "release_target_sha256": None,
            "measurement_name": "m-1",
            "image_sha256": "44" * 32,
            "image_version": "1.0.0",
            "profile_id": "m-1",
        },
        "workload": {
            "kind": "job",
            "config_id": "cfg-1",
            "instance_id": "inst-1",
            "chute_id": "chute-1",
            "job_id": "job-1",
            "owner": "user-1",
            "container_manifest_digest": DIGEST,
            "descriptor_closure_sha256": None,
            "code_sha256": CODE,
            "validator_ss58": "5V",
            "container_repository": "org/image",
            **workload,
        },
        "generation": {
            "workload_process_incarnation": "p-1",
            "boot_generation": 1,
            "enrollment_generation": 1,
            "placement_generation": 3,
            "process_incarnation": None,
            "attestation_id": None,
            "lease_id": None,
            "lease_generation": None,
            "launch_reservation_id": None,
        },
        "keys": {
            "agent_spki_sha256": SPKI,
            "serving_spki_sha256": "cd" * 32,
            "serving_certificate_sha256": "ce" * 32,
            "e2e_pubkey": None,
        },
        "gpu": None,
        "posture": {
            "debug_attribute": None,
            "dev_flags": [],
            "serving_key_is_agent_key": False,
            "statement_key_exported_to_workload": False,
        },
        "binding": {"report_data_nonce": "bb" * 32, "report_data_protocol": "runtime-statement"},
    }
    value = None
    if events is not None:
        baseline = BOOT_RTMR3 if register == "rtmr3" else "0" * 64
        document["runtime_events"], value = log(events, register=register, baseline=baseline)
    return document, value


def test_a_statement_without_runtime_events_keeps_its_canonical_bytes():
    document, _ = statement_document()
    model = RuntimeStatementV1.model_validate(document)
    assert canonical(model) == canonical(document)
    with pytest.raises(ValueError):
        RuntimeStatementV1.model_validate({**document, "runtime_events": None})


def test_a_statement_with_runtime_events_keeps_its_canonical_bytes():
    document, _ = statement_document([ready(), placement()])
    model = RuntimeStatementV1.model_validate(document)
    assert canonical(model) == canonical(document)


def manifest(register="rtmr3", runtime_events=True):
    if register == "rtmr3":
        document = {
            "image": "img",
            "image_version": "1.0.0",
            "provider": "bare-metal",
            "tee_type": "tdx",
            "measurements": {
                "mrtd": EXPECTED["mrtd"],
                "rtmr0": EXPECTED["rtmr0"],
                "rtmr1": EXPECTED["rtmr1"],
                "rtmr2": EXPECTED["rtmr2"],
                "rtmr3": BOOT_RTMR3,
            },
        }
    else:
        document = {
            "image": "img",
            "image_version": "1.0.0",
            "provider": "gcp" if register == "pcr15" else "bare-metal",
            "tee_type": "sev-snp",
            "snp": {
                "measurement": "AA" * 48,
                "policy": 0x30000,
                "processor_model": "Milan",
                "min_tcb": {"bootloader": 0, "tee": 0, "snp": 0, "microcode": 0},
                "expected_vmpl": 0,
                **(
                    {
                        "vtpm_pcrs": {k: "00" * 32 for k in ("4", "7", "8", "9")},
                        "vtpm_security_flags": {k: False for k in ("2", "3", "4", "5")},
                    }
                    if register == "pcr15"
                    else {}
                ),
            },
        }
    if runtime_events:
        document["runtime_events"] = {"protocol": rt.PROTOCOL}
    return MeasurementManifest.model_validate(document)


def test_the_manifest_block_names_only_v1():
    assert manifest().runtime_events.protocol == rt.PROTOCOL
    with pytest.raises(ValueError):
        MeasurementManifest.model_validate(
            {**manifest(runtime_events=False).model_dump(), "runtime_events": {"protocol": "v2"}}
        )


def test_a_receipt_pin_carries_runtime_events_into_the_manifest():
    pin = {
        "mrtd": EXPECTED["mrtd"],
        "rtmr0": EXPECTED["rtmr0"],
        "rtmr1": EXPECTED["rtmr1"],
        "rtmr2": EXPECTED["rtmr2"],
        "runtime_rtmr3": BOOT_RTMR3,
        "runtime_events": rt.PROTOCOL,
    }
    platform = SimpleNamespace(
        image_sha256="44" * 32, image_version="1.0.0", provider="bare-metal", tee_type="tdx"
    )
    built = runtime_verifier.measurement_manifest(pin, platform)
    assert built.runtime_events.protocol == rt.PROTOCOL
    del pin["runtime_events"]
    assert runtime_verifier.measurement_manifest(pin, platform).runtime_events is None


# --- the relayed bundle (runtime_verifier) ---------------------------------------------------------


def rows(events, quoted_override=None, register="rtmr3", **workload):
    document, value = statement_document(events, register=register, **workload)
    statement = RuntimeStatementV1.model_validate(document)
    quoted = value if quoted_override is None else quoted_override
    return runtime_verifier.runtime_events_rows(statement, manifest(register), quoted)


def test_bundle_rows_pass_for_the_statements_placement():
    checks, state, replayed = rows([ready(), placement(), key_release()])
    assert [c.name for c in checks] == ["runtime_events", "runtime_events_placement"]
    assert all(c.passed for c in checks) and state.current["config_id"] == "cfg-1"
    assert replayed is not None


def test_bundle_rows_refuse_guest_ops_and_a_foreign_placement():
    checks, _, _ = rows([ready(), guest_ops(), placement()])
    assert not checks[0].passed and "guest_ops_seen" in checks[0].detail
    checks, _, _ = rows([ready(), placement(owner="user-2")])
    assert checks[0].passed and not checks[1].passed
    assert "placement_mismatch" in checks[1].detail
    checks, _, _ = rows([ready(), placement(code_sha256="00" * 32)])
    assert not checks[1].passed


def test_bundle_rows_refuse_a_replay_mismatch_and_a_missing_log():
    checks, _, _ = rows([ready(), placement()], quoted_override=BOOT_RTMR3)
    assert not checks[0].passed and "event_log_mismatch" in checks[0].detail
    document, _ = statement_document()
    checks, _, _ = runtime_verifier.runtime_events_rows(
        RuntimeStatementV1.model_validate(document), manifest(), BOOT_RTMR3
    )
    assert [c.passed for c in checks] == [False]


def test_an_applied_image_key_needs_its_recorded_release():
    encryption = {
        "scheme": "ocicrypt-jwe/v1",
        "config_digest": DIGEST,
        "recipient_spki_sha256": "05" * 32,
        "key_state": "applied",
    }
    image_key = {"config_digest": DIGEST, "recipient_spki_sha256": "05" * 32}
    checks, _, _ = rows(
        [ready(), placement(image_key=image_key)], image_encryption=encryption
    )
    assert not checks[1].passed
    checks, _, _ = rows(
        [ready(), placement(image_key=image_key), key_release(kind="image-key", volume_id=None)],
        image_encryption=encryption,
    )
    assert checks[1].passed


def test_without_the_manifest_block_no_rows():
    document, _ = statement_document()
    statement = RuntimeStatementV1.model_validate(document)
    assert runtime_verifier.runtime_events_rows(
        statement, manifest(runtime_events=False), BOOT_RTMR3
    ) == ([], None, None)


def test_a_log_under_a_pin_naming_no_protocol_is_refused():
    """The measured agent attaches a log exactly on an image that records runtime events: under a
    pin that names no protocol, a statement with a log is refused (on TDX and on bare-metal
    SEV-SNP, which has no runtime register), so the log is always checked."""
    for register in ("rtmr3", "report-data"):
        document, value = statement_document([ready()], register=register)
        statement = RuntimeStatementV1.model_validate(document)
        checks, state, replayed = runtime_verifier.runtime_events_rows(
            statement, manifest(register, runtime_events=False), value
        )
        assert [c.passed for c in checks] == [False] and state is None and replayed is None
        assert "names no runtime-event protocol" in checks[0].detail


def test_pcr15_and_report_data_bundle_rows():
    checks, _, _ = rows([ready(), placement()], register="pcr15")
    assert all(c.passed for c in checks)
    checks, _, _ = rows([ready(), placement()], register="pcr15", quoted_override="0" * 64)
    assert not checks[0].passed
    checks, _, _ = rows([ready(), placement()], register="report-data")
    assert all(c.passed for c in checks) and "REPORT_DATA" in checks[0].detail


def tdx_bundle(events, *, extra=()):
    document, value = statement_document(events)
    quote = bytearray(build_synthetic_tdx_v4_quote())
    quote[48 + 472 : 48 + 520] = bytes.fromhex(value)
    quote[48 + 520 : 48 + 584] = bytes.fromhex("bb" * 32 + SPKI)
    statement = RuntimeStatementV1.model_validate(document)
    return SimpleNamespace(
        statement=statement,
        quote=base64.b64encode(bytes(quote)).decode(),
        tee_type="tdx",
        provider="gcp",
        event_log=None,
        vtpm_quote=None,
    )


@pytest.fixture
def tdx_stubs(monkeypatch):
    from chutes_attest import tdx_verify

    async def verified(raw, **_kwargs):
        return SimpleNamespace(status="UpToDate", checks=[], td10={"report_data": raw[568:632].hex()})

    monkeypatch.setattr(tdx_verify, "verify_tdx_quote_bytes", verified)
    monkeypatch.setattr(verifier, "dcap_measurements_match", lambda *_: True)
    monkeypatch.setattr(verifier, "dcap_identity_match", lambda *_: True)


def run(coroutine):
    return asyncio.run(coroutine)


def test_the_tdx_measurements_row_takes_the_replayed_rtmr3(tdx_stubs):
    bundle = tdx_bundle([ready(), placement()])
    checks, _roots, _parsed = run(runtime_verifier.hardware_checks(bundle, manifest()))
    by_name = {c.name: c for c in checks}
    assert by_name["measurements"].passed
    assert by_name["runtime_events"].passed and by_name["runtime_events_placement"].passed
    # The same quote under a pin without runtime events: the extended RTMR3 is not the pin.
    checks, _roots, _parsed = run(
        runtime_verifier.hardware_checks(bundle, manifest(runtime_events=False))
    )
    assert not {c.name: c for c in checks}["measurements"].passed


def test_a_tdx_statement_whose_log_hides_guest_ops_fails(tdx_stubs):
    bundle = tdx_bundle([ready(), guest_ops(), placement()])
    # Drop the guest-ops event from the statement's log: RTMR3 no longer replays.
    document = bundle.statement.model_dump(mode="json", by_alias=True)
    del document["runtime_events"]["events"][1]
    bundle.statement = RuntimeStatementV1.model_validate(document)
    checks, _roots, _parsed = run(runtime_verifier.hardware_checks(bundle, manifest()))
    by_name = {c.name: c for c in checks}
    assert not by_name["measurements"].passed
    assert not by_name["runtime_events"].passed


# --- the direct path (verifier) ----------------------------------------------------------------------


def direct(events, quoted_events, *, later=()):
    document, _ = log(list(events) + list(later))
    _, quoted = log(quoted_events)
    calls = []

    async def fetch(*_args):
        calls.append(1)
        return json.loads(json.dumps(document))

    row, replayed, summary = run(
        verifier._direct_runtime_events(
            "h", 1, "pem", 1.0, manifest(), quoted.upper(), SPKI, fetch=fetch
        )
    )
    return row, replayed, summary, calls


def test_the_direct_path_replays_the_prefix_the_quote_holds():
    events = [ready(), placement()]
    row, replayed, summary, _ = direct(events, events, later=[key_release()])
    assert row.passed and summary["placement"]["config_id"] == "cfg-1"
    assert replayed == log(events)[1]
    assert summary["key_releases"] == []


def test_the_direct_path_refuses_guest_ops_in_the_quoted_prefix():
    events = [ready(), guest_ops()]
    row, _, summary, _ = direct(events, events)
    assert not row.passed and "guest_ops_seen" in row.detail and summary is None


def test_the_direct_path_retries_then_refuses_a_log_that_never_replays(monkeypatch):
    monkeypatch.setattr(verifier, "RUNTIME_EVENTS_RETRY_SECONDS", 0)
    row, replayed, _, calls = direct([ready()], [ready(), placement()])
    assert not row.passed and "event_log_mismatch" in row.detail and replayed is None
    assert len(calls) == verifier.RUNTIME_EVENTS_ATTEMPTS
