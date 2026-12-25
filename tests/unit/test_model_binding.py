"""Model binding: chutes-model-manifest/v1 (the digest a verifier recomputes from a published
manifest), the ``model`` runtime event's rules, ``check_models``, and what manifest mode, receipt mode
and the command line say of the models an instance loaded."""

import hashlib
import json
from pathlib import Path

import pytest
from chutes_attest import cli, runtime_verifier, verifier
from chutes_attest import model_manifest as mm
from chutes_attest import runtime_events as rt
from chutes_attest.statement import RuntimeStatementV1
from typer.testing import CliRunner

from tests.unit.test_runtime_events import (
    BOOT_RTMR3,
    SPKI,
    direct,
    guest_ops,
    key_release,
    log,
    manifest,
    placement,
    ready,
    rows,
    run,
    tdx_bundle,
    tdx_stubs,  # noqa: F401
    teardown,
    verify,
)

REPO_ID = "chutes-test/tiny"
REVISION = "0123456789abcdef0123456789abcdef01234567"
# The golden vector every copy of the module must reproduce (sha256sum of the canonical bytes).
GOLDEN_DIGEST = "7e82cbf906c8d5a89293d48b8104c68c4d4e1b6cafe89647daa6f56d37528e3f"
GOLDEN = {
    "schema": "chutes-model-manifest/v1",
    "repo_id": REPO_ID,
    "revision": REVISION,
    "files": [
        {
            "path": "config.json",
            "size": 8,
            "sha256": "e346432021b04179518d9614f3560ccd71354a4ee101ddcb893d6959a9d6301c",
        },
        {
            "path": "model.safetensors",
            "size": 16,
            "sha256": "374708fff7719dd5979ec875d56cd2286f6d3cf7ec317a3b25632aab28ec37bb",
        },
    ],
}


def declared(digest=GOLDEN_DIGEST, repo_id=REPO_ID):
    return {"repo_id": repo_id, "revision": REVISION, "manifest_sha256": digest}


def model(config_id="cfg-1", **changes):
    return (rt.MODEL, {"config_id": config_id, **declared(), **changes})


def test_the_golden_vector():
    assert mm.manifest_digest(GOLDEN) == GOLDEN_DIGEST
    assert GOLDEN_DIGEST == hashlib.sha256(
        b"chutes-model-manifest/v1\0" + mm.canonical(GOLDEN)
    ).hexdigest()


def test_a_published_manifest_reproduces_from_the_files(tmp_path):
    (tmp_path / "config.json").write_bytes(b'{"a":1}\n')
    (tmp_path / "model.safetensors").write_bytes(b"\x00" * 16)
    assert mm.compute_manifest(tmp_path, REPO_ID, REVISION) == GOLDEN
    (tmp_path / "model.safetensors").write_bytes(b"\x00" * 15 + b"\x01")
    with pytest.raises(mm.ModelManifestError) as refused:
        mm.verify_snapshot(
            tmp_path, REPO_ID, REVISION, expected_sha256=GOLDEN_DIGEST, expected_document=GOLDEN
        )
    assert refused.value.differences == {"changed": ["model.safetensors"]}


@pytest.mark.parametrize(
    "files",
    [
        [],
        [GOLDEN["files"][1], GOLDEN["files"][0]],
        [GOLDEN["files"][0], GOLDEN["files"][0]],
        [{**GOLDEN["files"][0], "path": "../x"}],
        [{**GOLDEN["files"][0], "sha256": "z" * 64}],
    ],
)
def test_a_malformed_manifest_has_no_digest(files):
    with pytest.raises(mm.ModelManifestError) as refused:
        mm.manifest_digest({**GOLDEN, "files": files})
    assert refused.value.code == "manifest_invalid"


def test_the_manifest_module_uses_the_standard_library_only():
    text = (Path(mm.__file__)).read_text(encoding="utf-8")
    assert "import chutes" not in text and "from chutes" not in text


def test_a_checked_model_verifies_and_matches():
    state = verify([ready(), placement(), key_release(), model()], agent_spki_sha256=SPKI)
    assert state.models == [model()[1]]
    assert state.summary()["models"] == [model()[1]]
    assert rt.check_models(state, [declared()]) == [model()[1]]


def test_the_model_event_is_in_the_replay():
    document, value = log([ready(), placement(), model()])
    without, without_value = log([ready(), placement()])
    assert value != without_value
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.verify_log(document, register="rtmr3", baseline=BOOT_RTMR3, quoted=without_value)
    assert refused.value.code == "event_log_mismatch"


@pytest.mark.parametrize(
    "events, code",
    [
        ([ready(), model()], "model_foreign"),
        ([ready(), placement(), model(config_id="cfg-2")], "model_foreign"),
        ([ready(), placement(), teardown(), model()], "model_foreign"),
        ([ready(), placement(), model(), model(manifest_sha256="11" * 32)], "model_duplicate"),
    ],
)
def test_the_model_rules(events, code):
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        verify(events)
    assert refused.value.code == code


@pytest.mark.parametrize(
    "events, expected, code",
    [
        ([ready(), placement()], [declared()], "model_missing"),
        ([ready(), placement(), model()], [declared(digest="00" * 32)], "model_mismatch"),
        (
            [ready(), placement(), model()],
            [declared(), declared(repo_id="chutes-test/draft")],
            "model_mismatch",
        ),
        ([ready(), placement(), model(), teardown()], [declared()], "placement_missing"),
        ([ready(), placement(), model(), ready()], [declared()], "placement_missing"),
    ],
)
def test_check_models_requires_the_expected_set_on_the_open_placement(events, expected, code):
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        rt.check_models(verify(events), expected)
    assert refused.value.code == code


def test_two_models_of_one_placement_match_in_any_order():
    draft = model(repo_id="chutes-test/draft")
    state = verify([ready(), placement(), model(), draft])
    expected = [declared(repo_id="chutes-test/draft"), declared()]
    assert rt.check_models(state, expected) == [model()[1], draft[1]]


@pytest.mark.parametrize(
    "changes",
    [{"revision": "main"}, {"repo_id": "a/b/c"}, {"manifest_sha256": "AB" * 32}, {"x": 1}],
)
def test_a_malformed_model_body_is_refused(changes):
    with pytest.raises(rt.RuntimeEventsRefused) as refused:
        verify([ready(), placement(), model(**changes)])
    assert refused.value.code == "event_log_invalid"


# --------------------------------------------------------------- what an instance's result says

DRAFT = declared(repo_id="chutes-test/draft", digest="22" * 32)
NAMED = f"{REPO_ID} at {REVISION} (manifest sha256 {GOLDEN_DIGEST})"
SAID = "models the agent checked before the workload started"
WITH_MODEL = [ready(), placement(), key_release(), model()]


@pytest.mark.parametrize("register", ["rtmr3", "pcr15", "report-data"])
def test_receipt_mode_names_the_model(register):
    checks, state, _ = rows(WITH_MODEL, register=register)
    assert [check.passed for check in checks] == [True, True]
    assert checks[0].detail.endswith(f"; {SAID}: {NAMED}") and state.models == [model()[1]]


def test_manifest_mode_names_every_model():
    draft = (rt.MODEL, {"config_id": "cfg-1", **DRAFT})
    row, _, summary, _ = direct([*WITH_MODEL, draft], [*WITH_MODEL, draft])
    assert row.passed and row.detail.endswith(
        f"{NAMED}, chutes-test/draft at {REVISION} (manifest sha256 {'22' * 32})"
    )
    assert summary["models"] == [model()[1], draft[1]]


@pytest.mark.parametrize("events", [[ready(), placement()], [ready()], [*WITH_MODEL, teardown()]])
def test_without_a_model_of_the_open_placement_the_row_names_none(events):
    row, _, summary, _ = direct(events, events)
    assert row.passed and SAID not in row.detail and summary["models"] == []


def test_a_model_after_the_quote_is_not_named():
    row, _, summary, _ = direct(WITH_MODEL[:-1], WITH_MODEL[:-1], later=[model()])
    assert row.passed and SAID not in row.detail and summary["models"] == []


def _rewrite(document, **changes):
    """The log with its model event changed and the event's own digest made to fit."""
    raw = rt.canonical({**model()[1], **changes})
    entry = document["runtime_events"]["events"][-1]
    assert entry["label"] == rt.MODEL
    built = rt.build_document(
        "rtmr3", BOOT_RTMR3, [(rt.MODEL, raw, rt.event_digest(rt.MODEL, raw, "sha384"))]
    )
    entry.update(built["events"][0])


@pytest.mark.parametrize(
    "change",
    [
        lambda document: _rewrite(document, manifest_sha256="00" * 32),
        lambda document: _rewrite(document, repo_id="chutes-test/other"),
        lambda document: _rewrite(document, revision="f" * 40),
        lambda document: document["runtime_events"]["events"].pop(),
    ],
    ids=["another digest", "another repository", "another commit", "left out"],
)
def test_a_model_the_quote_does_not_hold_is_refused(tdx_stubs, change):  # noqa: F811
    bundle = tdx_bundle(WITH_MODEL)
    checks, *_ = run(runtime_verifier.hardware_checks(bundle, manifest()))
    named = {check.name: check for check in checks}
    assert named["measurements"].passed and NAMED in named["runtime_events"].detail
    document = bundle.statement.model_dump(mode="json", by_alias=True)
    change(document)
    bundle.statement = RuntimeStatementV1.model_validate(document)
    checks, *_ = run(runtime_verifier.hardware_checks(bundle, manifest()))
    named = {check.name: check for check in checks}
    assert not named["measurements"].passed and not named["runtime_events"].passed
    assert SAID not in named["runtime_events"].detail


def test_a_model_of_another_placement_is_refused():
    checks, *_ = rows([ready(), placement(), model(config_id="cfg-2")])
    assert [check.passed for check in checks] == [False] and "model_foreign" in checks[0].detail
    row, _, summary, _ = direct([ready(), model()], [ready(), model()])
    assert not row.passed and "model_foreign" in row.detail and summary is None


def result_of(events):
    """A manifest-mode result with the ``runtime_events`` row of ``events``."""
    row, _, summary, _ = direct(events, events)
    return verifier.VerificationResult(passed=row.passed, checks=[row], runtime_events=summary)


def test_the_recorded_models_are_the_ones_of_a_verified_log():
    result = result_of(WITH_MODEL)
    assert runtime_verifier.recorded_models(result) == [declared()]
    result.checks[0].skipped = True
    assert runtime_verifier.recorded_models(result) is None
    result.checks[0].skipped, result.checks[0].passed = False, False
    assert runtime_verifier.recorded_models(result) is None
    result.checks.clear()
    assert runtime_verifier.recorded_models(result) is None


def test_a_good_log_beside_a_failed_check_attests_no_model():
    result = result_of(WITH_MODEL)
    result.checks.insert(0, verifier.Check("intel_signature", False, "not Intel's"))
    result.passed = False
    assert result.checks[1].passed and result.runtime_events["models"]
    assert runtime_verifier.recorded_models(result) is None
    for expected in ([declared()], [DRAFT]):
        row = runtime_verifier.expected_models_check(result, expected)
        assert not row.passed and row.detail == "the instance failed another check, see its rows"


@pytest.mark.parametrize(
    ("events", "expected", "said"),
    [
        (WITH_MODEL, [declared()], None),
        (WITH_MODEL, [declared(digest="00" * 32)], "model_mismatch"),
        (WITH_MODEL, [{**declared(), "revision": "f" * 40}], "model_mismatch"),
        (WITH_MODEL, [declared(), DRAFT], "model_mismatch"),
        ([*WITH_MODEL, (rt.MODEL, {"config_id": "cfg-1", **DRAFT})], [declared()], "model_mismatch"),
        ([ready(), placement()], [declared()], "model_missing"),
        ([*WITH_MODEL, teardown()], [declared()], "placement_missing"),
        ([ready(), guest_ops(), placement(), model()], [declared()], "no verified runtime event log"),
    ],
)
def test_the_expected_models_are_compared(events, expected, said):
    row = runtime_verifier.expected_models_check(result_of(events), expected)
    assert row.name == "expected_models" and row.passed is (said is None)
    assert said is None or said in row.detail


def test_a_malformed_expectation_is_an_error():
    with pytest.raises(ValueError, match="repo_id, revision and manifest_sha256"):
        runtime_verifier.expected_models_check(result_of(WITH_MODEL), [{**declared(), "x": 1}])


# ----------------------------------------------------------------------------- the command line


def command(monkeypatch, tmp_path, events, expected, *, failed=False):
    """``verify`` in manifest mode on an instance with ``events``, expecting ``expected``; with
    ``failed``, one whose quote is not genuine."""
    asked, result = [], result_of(events)
    if failed:
        result.checks.append(verifier.Check("intel_signature", False, "not Intel's"))
        result.passed = False

    async def verify_instance(**_options):
        asked.append(1)
        return result

    monkeypatch.setattr(cli, "verify_instance", verify_instance)
    options = []
    if expected is not None:
        file = tmp_path / "models.json"
        file.write_text(expected if isinstance(expected, str) else json.dumps(expected))
        options = ["--expected-models", str(file)]
    done = CliRunner().invoke(
        cli.app, ["verify", "--host", "td.example", *options], env={"COLUMNS": "400"}
    )
    return done.exit_code, done.output, asked


@pytest.mark.parametrize("expected", [None, [declared()]])
def test_the_command_names_the_models_and_passes(monkeypatch, tmp_path, expected):
    code, output, _ = command(monkeypatch, tmp_path, WITH_MODEL, expected)
    assert code == 0, output
    assert f"{SAID}: {json.dumps([declared()], sort_keys=True)}" in " ".join(output.split())
    assert ("expected_models" in output) is (expected is not None)
    named = {
        "owner": "user-1",
        "chute_id": "chute-1",
        "job_id": "job-1",
        "container_repository": "org/image",
        "container_manifest_digest": placement()[1]["container_manifest_digest"],
        "code_sha256": placement()[1]["code_sha256"],
    }
    said = f"the placement that recorded them: {json.dumps(named, sort_keys=True)}"
    assert said in " ".join(output.split())


@pytest.mark.parametrize("expected", [None, [declared()]])
def test_the_command_names_no_model_of_an_instance_that_failed(monkeypatch, tmp_path, expected):
    code, output, _ = command(monkeypatch, tmp_path, WITH_MODEL, expected, failed=True)
    assert code == 1 and "NOT VERIFIED" in output
    assert f"{SAID}: [" not in output and "the placement that recorded them" not in output
    assert ("the instance failed another check" in output) is (expected is not None)


def test_without_a_model_the_command_adds_no_line(monkeypatch, tmp_path):
    code, output, _ = command(monkeypatch, tmp_path, [ready(), placement()], None)
    assert code == 0 and "the placement that recorded them" not in output and SAID not in output


@pytest.mark.parametrize(
    ("events", "said"), [(WITH_MODEL, "model_mismatch"), ([ready(), placement()], "model_missing")]
)
def test_the_command_refuses_other_models(monkeypatch, tmp_path, events, said):
    code, output, _ = command(monkeypatch, tmp_path, events, [DRAFT])
    assert code == 1 and "NOT VERIFIED" in output and said in output


@pytest.mark.parametrize(
    "file",
    [
        "x",
        "[]",
        json.dumps(declared()),
        json.dumps([{**declared(), "x": 1}]),
        json.dumps([{**declared(), "revision": "main"}]),
        json.dumps([declared(), declared(digest="00" * 32)]),
        "[" * 30000,
        "[" * 30000 + "]" * 30000,
        json.dumps([declared()]).replace("{", '{"repo_id": "chutes-test/other", '),
        json.dumps([declared()]) + " " * 65536,
        '[NaN]',
    ],
    ids=lambda text: f"{len(text)} characters",
)
def test_the_command_reads_the_expectation_before_it_connects(monkeypatch, tmp_path, file):
    code, output, asked = command(monkeypatch, tmp_path, WITH_MODEL, file)
    assert code == 2 and "invalid --expected-models file" in output and asked == []
