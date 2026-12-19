"""``chutes-attest e2e-keys`` emits, and its sidecar answers for, only E2E keys it attested
through a validator's evidence-v2 relay.

A ``httpx.MockTransport`` plays the validator: ``/e2e/instances/{chute}`` lists instances (with
whatever key the listing chooses) and ``/instances/{id}/evidence?schema=2`` relays the signed
bundle of ``runtime_bundle_kit`` for the requested nonce, whose statement names the real key. The
receipt signature check and the hardware verdict are stubbed (the bundle's quote is a
placeholder); the statement, its signature, the delegation leaf and the comparison with the
listing run for real. The cache-bound and chute-bound sidecar tests replace
``verify_listed_instance`` itself, and the ``--chute-id`` command test the sidecar's start.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import logging
import os
import socket
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest
from typer.testing import CliRunner

from chutes_attest import cli, e2e_keys
from chutes_attest import receipt as receipts
from chutes_attest import runtime_verifier as runtime
from chutes_attest.intent import VerificationIntent
from tests.unit import runtime_bundle_kit as kit

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "e2e_verified_keys_v1.json"
API = "https://api.example"
API_KEY_ENV = "CHUTES_ATTEST_TEST_E2E_KEY"
CHUTE = kit.CHUTE
REAL_KEY = kit.REAL_KEY
OTHER_KEY = kit.OTHER_KEY


@pytest.fixture
def bundle(monkeypatch):
    value, key = kit.signed_bundle()
    kit.stub_verdicts(monkeypatch)
    return value, key


class Validator:
    """The mocked API origin: the listing and the evidence relay; records every request."""

    def __init__(
        self, value, key, listing, *, v2_enabled=True, release_status="active", successor=None
    ):
        self.value, self.key, self.listing = value, key, listing
        self.v2_enabled = v2_enabled
        self.release_status, self.successor = release_status, successor
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        if request.url.path == f"/e2e/instances/{CHUTE}":
            return httpx.Response(200, json={"instances": self.listing})
        if request.url.path.endswith("/evidence"):
            if not self.v2_enabled:
                return httpx.Response(404, json={"detail": "EVIDENCE_V2_DISABLED"})
            value = copy.deepcopy(self.value)
            value["statement"]["caller_nonce"] = request.url.params["nonce"]
            kit.resign(value, self.key)
            # The relay stamps the release fields; a test sets another status.
            value["relay"] = "validator"
            value["release_status"] = self.release_status
            value["superseded_by_release_id"] = self.successor
            return httpx.Response(200, json=value)
        return httpx.Response(404, json={"detail": "not found"})


class AnyChuteValidator(Validator):
    """Lists the same instances under every chute: a listing for chute Y that names an instance
    of the intent's chute X."""

    def __call__(self, request):
        if request.url.path.startswith("/e2e/instances/"):
            self.requests.append(request)
            return httpx.Response(200, json={"instances": self.listing})
        return super().__call__(request)


def _trust(value, **overrides):
    receipt = kit.release_receipt(value)
    fields = dict(
        intent=kit.intent(receipt),
        receipts=[receipt],
        receipt_pubkey="receipt.pub",
        provenance_pubkey="provenance.pub",
        l0_publisher_registry="publisher-keys.json",
        max_age=900,
    )
    fields.update(overrides)
    return e2e_keys.TrustInputs(**fields)


def _client(handler):
    return e2e_keys.api_client(API, "test-api-key", transport=httpx.MockTransport(handler))


async def _collect(handler, trust, **kwargs):
    async with _client(handler) as client:
        return await e2e_keys.collect(client, CHUTE, trust, **kwargs)


def _listing(instance_id="instance", key=REAL_KEY, **extra):
    return {"instance_id": instance_id, "e2e_pubkey": key, "nonces": ["n"], **extra}


# --------------------------------------------------------------- what is emitted, and why


def test_a_listed_key_other_than_the_statements_is_refused(bundle):
    value, key = bundle
    validator = Validator(value, key, [_listing(key=OTHER_KEY)])
    document, refused = asyncio.run(_collect(validator, _trust(value), rounds=1))
    assert document["instances"] == {}
    assert refused == {"instance": "the listed E2E key differs from the attested statement key"}


def test_a_statement_for_another_instance_is_refused(bundle):
    value, key = bundle
    validator = Validator(value, key, [_listing(instance_id="other-instance")])
    document, refused = asyncio.run(_collect(validator, _trust(value), rounds=1))
    assert document["instances"] == {}
    assert refused == {"other-instance": "the attested statement names another instance"}


def test_a_statement_for_another_chute_is_refused_in_both_modes(bundle):
    """The keys are chute-scoped: an instance verified for chute X, listed under chute Y, is
    refused for Y in file mode and by the sidecar, and still verified for X."""
    value, key = bundle
    validator = AnyChuteValidator(value, key, [_listing()])

    async def run():
        async with _client(validator) as client:
            document, refused = await e2e_keys.collect(
                client, "other-chute", _trust(value), rounds=1
            )
            cache = e2e_keys.VerifiedKeyCache(client, _trust(value))
            other = await cache.verify("other-chute", "instance", REAL_KEY)
            own = await cache.verify(CHUTE, "instance", REAL_KEY)
        return document, refused, other, own

    document, refused, other, own = asyncio.run(run())
    assert document["chute_id"] == "other-chute" and document["instances"] == {}
    assert refused == {"instance": "the attested statement names another chute"}
    assert other == {"verified": False, "reason": "the attested statement names another chute"}
    assert own == {"verified": True, "reason": "verified"}


def test_the_document_holds_only_verified_statement_bound_keys(bundle, monkeypatch):
    value, key = bundle
    serving = value["statement"]["keys"]["serving_spki_sha256"]
    validator = Validator(
        value,
        key,
        [
            _listing(serving_spki_sha256=serving),
            _listing(instance_id="other", key=OTHER_KEY),
            _listing(instance_id="short-key", key=base64.b64encode(b"k").decode()),
        ],
    )
    document, refused = asyncio.run(_collect(validator, _trust(value), rounds=2))
    assert set(document["instances"]) == {"instance"}
    assert document["instances"]["instance"]["e2e_pubkey"] == REAL_KEY
    assert set(refused) == {"other", "short-key"}
    # Each instance is verified once although two listings named it; the short key is refused
    # before any fetch.
    evidence = [r for r in validator.requests if r.url.path.endswith("/evidence")]
    assert len(evidence) == 2
    # A listed serving key other than the attested one is refused too.
    validator = Validator(value, key, [_listing(serving_spki_sha256="f" * 64)])
    document, refused = asyncio.run(_collect(validator, _trust(value), rounds=1))
    assert document["instances"] == {}
    assert "serving key differs" in refused["instance"]
    # A failing verification (a receipt that does not verify) is refused with its reason.

    def failing(*args, **kwargs):
        raise receipts.ReceiptVerificationError("receipt_digest: body digest mismatch")

    monkeypatch.setattr(receipts, "verify_receipt", failing)
    validator = Validator(value, key, [_listing()])
    document, refused = asyncio.run(_collect(validator, _trust(value), rounds=1))
    assert document["instances"] == {}
    assert "receipt_digest" in refused["instance"]


def test_entries_carry_valid_until(bundle):
    value, key = bundle
    now = datetime.fromisoformat(value["statement"]["issued_at"]) + timedelta(seconds=5)
    validator = Validator(value, key, [_listing()])
    document, _ = asyncio.run(_collect(validator, _trust(value, max_age=600), rounds=1, now=now))
    assert document["schema"] == "chutes.e2e-verified-keys.v1"
    assert document["chute_id"] == CHUTE
    assert document["verified_at"] == e2e_keys.iso_z(now)
    entry = document["instances"]["instance"]
    assert set(entry) == {
        "e2e_pubkey",
        "serving_spki_sha256",
        "receipt_id",
        "statement_expires_at",
        "valid_until",
    }
    assert entry["valid_until"] == e2e_keys.iso_z(now + timedelta(seconds=600))
    assert entry["serving_spki_sha256"] == value["statement"]["keys"]["serving_spki_sha256"]
    assert entry["receipt_id"] == kit.RECEIPT_ID
    # The reference reader refuses the entry once valid_until has passed, and for another chute.
    assert set(e2e_keys.verified_entries(document, CHUTE, now=now)) == {"instance"}
    later = now + timedelta(seconds=601)
    assert e2e_keys.verified_entries(document, CHUTE, now=later) == {}
    assert e2e_keys.verified_entries(document, "other-chute", now=now) == {}
    with pytest.raises(ValueError, match="schema"):
        e2e_keys.verified_entries({**document, "schema": "chutes.e2e-verified-keys.v2"}, CHUTE)


def test_a_superseded_release_stays_verified_and_a_retired_one_is_dropped(bundle, caplog):
    """Under the default intent an instance of a superseded, not retired release is emitted and
    each verification logs one warning naming the successor; ``require_active_release: true``
    refuses it; a retired release's instance is not emitted, and the sidecar drops its key at
    the next verification."""
    value, key = bundle
    successor = "release-0002"
    superseded = Validator(
        value, key, [_listing()], release_status="superseded", successor=successor
    )
    caplog.set_level(logging.WARNING, logger="chutes_attest.e2e_keys")
    document, refused = asyncio.run(_collect(superseded, _trust(value), rounds=2))
    assert set(document["instances"]) == {"instance"} and refused == {}
    warnings = [r for r in caplog.records if r.name == "chutes_attest.e2e_keys"]
    assert len(warnings) == 1 and successor in warnings[0].getMessage()
    strict = _trust(value)
    strict.intent.require_active_release = True
    document, refused = asyncio.run(_collect(superseded, strict, rounds=1))
    assert document["instances"] == {}
    assert refused["instance"].startswith("not verified: release_active:")
    retired = Validator(value, key, [_listing()], release_status="retired", successor=successor)
    document, refused = asyncio.run(_collect(retired, _trust(value), rounds=1))
    assert document["instances"] == {}
    assert "retired" in refused["instance"]
    clock = {"now": datetime.now(timezone.utc)}
    caplog.clear()

    async def run():
        async with _client(superseded) as client:
            cache = e2e_keys.VerifiedKeyCache(
                client, _trust(value, max_age=60), clock=lambda: clock["now"]
            )
            first = await cache.verify(CHUTE, "instance", REAL_KEY)
            cached = await cache.verify(CHUTE, "instance", REAL_KEY)
            superseded.release_status = "retired"
            clock["now"] += timedelta(seconds=61)
            after = await cache.verify(CHUTE, "instance", REAL_KEY)
        return first, cached, after

    first, cached, after = asyncio.run(run())
    assert first["verified"] is True and cached["reason"] == "cached"
    assert after["verified"] is False and "retired" in after["reason"]
    sidecar = [r.getMessage() for r in caplog.records if r.name == "chutes_attest.e2e_keys"]
    assert len(sidecar) == 1 and successor in sidecar[0]


def test_the_sample_document_reads_as_verified():
    document = json.loads(FIXTURE.read_text(encoding="ascii"))
    at = datetime(2026, 9, 26, 12, 5, tzinfo=timezone.utc)
    chute = "8a1f0c2e-5b7d-4c3a-9e21-0d6f4b8a7c11"
    instance = "3f6c1d2a-9b84-4e57-a0c3-7d15e2b9f604"
    assert document["chute_id"] == chute
    entries = e2e_keys.verified_entries(document, chute, now=at)
    assert list(entries) == [instance]
    assert e2e_keys.valid_e2e_pubkey(entries[instance]["e2e_pubkey"])
    assert e2e_keys.verified_entries(document, chute, now=at + timedelta(minutes=11)) == {}
    assert e2e_keys.verified_entries(document, "another-chute", now=at) == {}


def test_relay_verification_never_dials_the_instance(bundle, monkeypatch):
    value, key = bundle

    def no_dial(*args, **kwargs):
        raise AssertionError("e2e-keys dialled an instance")

    monkeypatch.setattr(runtime, "_fetch_leaf_cert_der", no_dial)
    monkeypatch.setattr(socket, "create_connection", no_dial)
    validator = Validator(value, key, [_listing()])
    document, refused = asyncio.run(_collect(validator, _trust(value), rounds=1))
    assert set(document["instances"]) == {"instance"} and refused == {}
    assert {request.url.host for request in validator.requests} == {"api.example"}
    for request in validator.requests:
        assert request.headers["authorization"] == "Bearer test-api-key"


def test_transparency_inputs_reach_the_receipt_check(monkeypatch):
    value, key = kit.signed_bundle()
    seen = []
    kit.stub_verdicts(monkeypatch, seen)
    checkpoint = {"log_index": 1, "entry_sha256": "a" * 64}
    entries = [{"log_index": 2}]
    validator = Validator(value, key, [_listing()])
    trust = _trust(value, transparency_checkpoint=checkpoint, transparency_entries=entries)
    asyncio.run(_collect(validator, trust, rounds=1))
    assert seen[0]["transparency_checkpoint"] == checkpoint
    assert seen[0]["transparency_entries"] == entries
    assert seen[0]["l0_publisher_registry"] == "publisher-keys.json"


def test_evidence_v2_disabled_is_reported_not_verified(bundle):
    value, key = bundle
    validator = Validator(value, key, [_listing()], v2_enabled=False)
    with pytest.raises(e2e_keys.EvidenceV2Disabled):
        asyncio.run(_collect(validator, _trust(value), rounds=1))

    async def ask():
        async with _client(validator) as client:
            return await e2e_keys.VerifiedKeyCache(client, _trust(value)).verify(
                CHUTE, "instance", REAL_KEY
            )

    answer = asyncio.run(ask())
    assert answer["verified"] is False and "evidence v2 disabled" in answer["reason"]


# ------------------------------------------------------------------------------ the sidecar


def test_the_sidecar_answers_from_its_cache_and_reverifies_after_valid_until(bundle):
    """Over a real Unix socket: a miss verifies through the relay, a hit is answered from the
    cache, another key is verified afresh, and a key past valid_until is verified again."""
    value, key = bundle
    issued = datetime.fromisoformat(value["statement"]["issued_at"])
    clock = {"now": issued + timedelta(seconds=5)}
    validator = Validator(value, key, [])
    directory = tempfile.mkdtemp(prefix="e2ek-", dir="/tmp")
    path = Path(directory) / "s.sock"

    def evidence_requests():
        return [r for r in validator.requests if r.url.path.endswith("/evidence")]

    async def ask(instance_id, e2e_pubkey, chute_id=CHUTE):
        reader, writer = await asyncio.open_unix_connection(str(path))
        target = (
            f"/verify?chute_id={quote(chute_id, safe='')}"
            f"&instance_id={quote(instance_id, safe='')}"
            f"&e2e_pubkey={quote(e2e_pubkey, safe='')}"
        )
        writer.write(f"GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
        await writer.drain()
        raw = await reader.read()
        writer.close()
        head, body = raw.split(b"\r\n\r\n", 1)
        assert head.startswith(b"HTTP/1.1 200")
        return json.loads(body)

    async def run():
        async with _client(validator) as client:
            cache = e2e_keys.VerifiedKeyCache(
                client, _trust(value, max_age=30), refresh_seconds=10, clock=lambda: clock["now"]
            )
            server = await e2e_keys.serve(cache, path)
            async with server:
                assert await ask("instance", REAL_KEY) == {"verified": True, "reason": "verified"}
                assert len(evidence_requests()) == 1
                assert await ask("instance", REAL_KEY) == {"verified": True, "reason": "cached"}
                assert len(evidence_requests()) == 1
                other = await ask("instance", OTHER_KEY)
                assert other["verified"] is False
                assert "differs from the attested statement key" in other["reason"]
                assert len(evidence_requests()) == 2
                clock["now"] = clock["now"] + timedelta(seconds=31)
                assert await ask("instance", REAL_KEY) == {"verified": True, "reason": "verified"}
                assert len(evidence_requests()) == 3
                assert (await ask("instance", "not-a-key"))["verified"] is False
                other_chute = await ask("instance", REAL_KEY, chute_id="other-chute")
                assert other_chute == {
                    "verified": False,
                    "reason": "the attested statement names another chute",
                }
                missing = await ask("instance", REAL_KEY, chute_id="")
                assert missing["verified"] is False and "malformed" in missing["reason"]

    try:
        asyncio.run(run())
    finally:
        if path.exists():
            path.unlink()
        os.rmdir(directory)


def test_the_sidecar_cache_is_bounded(monkeypatch):
    """At most ``max_entries`` verdicts (least recently used out), a refusal evicted after
    ``refresh_seconds``, a verified key after ``valid_until``, and a slot's lock only while a
    request holds or awaits it; concurrent requests for one slot share one verification."""
    start = datetime(2026, 9, 27, tzinfo=timezone.utc)
    clock = {"now": start}
    calls = []

    async def run():
        gate = asyncio.Event()
        gate.set()

        async def verify_listed_instance(client, entry, trust, *, chute_id, now=None):
            calls.append(entry["instance_id"])
            await gate.wait()
            if entry["instance_id"].startswith("good"):
                return {"valid_until": e2e_keys.iso_z(now + timedelta(seconds=30))}, "verified"
            return None, "refused"

        monkeypatch.setattr(e2e_keys, "verify_listed_instance", verify_listed_instance)
        cache = e2e_keys.VerifiedKeyCache(
            None, None, refresh_seconds=10, clock=lambda: clock["now"], max_entries=3
        )
        for index in range(10):
            answer = await cache.verify(CHUTE, f"bad-{index}", REAL_KEY)
            assert answer == {"verified": False, "reason": "refused"}
        assert list(cache._entries) == [(CHUTE, f"bad-{index}") for index in (7, 8, 9)]
        assert cache._locks == {}
        await cache.verify(CHUTE, "good-1", REAL_KEY)
        clock["now"] = start + timedelta(seconds=11)
        await cache.verify(CHUTE, "good-2", REAL_KEY)
        assert set(cache._entries) == {(CHUTE, "good-1"), (CHUTE, "good-2")}
        assert (await cache.verify(CHUTE, "good-1", REAL_KEY))["reason"] == "cached"
        clock["now"] = start + timedelta(seconds=31)
        await cache.verify(CHUTE, "bad-x", REAL_KEY)
        assert set(cache._entries) == {(CHUTE, "good-2"), (CHUTE, "bad-x")}
        gate.clear()
        calls.clear()
        tasks = [asyncio.create_task(cache.verify(CHUTE, "good-3", REAL_KEY)) for _ in range(3)]
        for _ in range(5):
            await asyncio.sleep(0)
        assert cache._locks[(CHUTE, "good-3")][1] == 3
        gate.set()
        answers = await asyncio.gather(*tasks)
        assert [answer["reason"] for answer in answers] == ["verified", "cached", "cached"]
        assert calls == ["good-3"] and cache._locks == {}

    asyncio.run(run())
    with pytest.raises(ValueError):
        e2e_keys.VerifiedKeyCache(None, None, max_entries=0)


def test_a_sidecar_started_for_one_chute_answers_only_for_it(monkeypatch):
    calls = []

    async def verify_listed_instance(client, entry, trust, *, chute_id, now=None):
        calls.append(chute_id)
        return {"valid_until": e2e_keys.iso_z(now + timedelta(seconds=30))}, "verified"

    monkeypatch.setattr(e2e_keys, "verify_listed_instance", verify_listed_instance)

    async def run():
        bound = e2e_keys.VerifiedKeyCache(None, None, only_chute=CHUTE)
        refused = await bound.verify("other-chute", "instance", REAL_KEY)
        assert calls == []
        own = await bound.verify(CHUTE, "instance", REAL_KEY)
        unbound = e2e_keys.VerifiedKeyCache(None, None)
        other = await unbound.verify("other-chute", "instance", REAL_KEY)
        return refused, own, other

    refused, own, other = asyncio.run(run())
    assert refused == {
        "verified": False,
        "reason": "this sidecar answers only for its --chute-id",
    }
    assert own["verified"] is True and other["verified"] is True
    assert calls == [CHUTE, "other-chute"]


# ------------------------------------------------------------------------- the API key


MALFORMED_API_KEYS = {
    "crlf_inside": "test-key\r\nX-Extra: 1",
    "space_inside": "test key",
    "control": "test-key\x01",
}


def test_credentialed_request_errors_never_echo_the_key(bundle):
    """A listing or relay request that fails in transport is named by its class only: the
    refusal reason, the sidecar answer and the raised error never carry the key."""
    value, _ = bundle

    def failing(path_suffix):
        def handler(request):
            if request.url.path.endswith(path_suffix):
                raise httpx.LocalProtocolError(
                    f"Illegal header value {request.headers['authorization']!r}"
                )
            return httpx.Response(200, json={"instances": [_listing()]})

        return handler

    document, refused = asyncio.run(_collect(failing("/evidence"), _trust(value), rounds=1))
    assert document["instances"] == {}
    assert refused == {
        "instance": "could not verify: evidence relay request failed (LocalProtocolError)"
    }

    async def ask():
        async with _client(failing("/evidence")) as client:
            return await e2e_keys.VerifiedKeyCache(client, _trust(value)).verify(
                CHUTE, "instance", REAL_KEY
            )

    answer = asyncio.run(ask())
    assert answer["verified"] is False and "test-api-key" not in answer["reason"]
    with pytest.raises(RuntimeError) as error:
        asyncio.run(_collect(failing(f"/e2e/instances/{CHUTE}"), _trust(value), rounds=1))
    assert str(error.value) == "E2E instance listing failed (LocalProtocolError)"
    assert error.value.__cause__ is None and error.value.__suppress_context__


# ------------------------------------------------------------------------- command line


def _cli_args(tmp_path, *extra, registry=True):
    args = [
        "e2e-keys",
        "--api-base",
        API,
        "--chute-id",
        CHUTE,
        "--intent",
        str(tmp_path / "intent.json"),
        "--receipt",
        str(tmp_path / "receipt.json"),
        "--receipt-key",
        "receipt.pub",
        "--provenance-key",
        "provenance.pub",
        "--api-key-env",
        API_KEY_ENV,
    ]
    if registry:
        args += ["--l0-publisher-keys", str(tmp_path / "l0-publisher-keys.json")]
    return args + list(extra)


def _cli_harness(monkeypatch, value, key, listing, **validator_kwargs):
    from chutes_attest import intent as intent_module

    validator = Validator(value, key, listing, **validator_kwargs)
    real_client = e2e_keys.api_client
    monkeypatch.setattr(
        e2e_keys,
        "api_client",
        lambda base, api_key, timeout=120, transport=None: real_client(
            base, api_key, timeout=timeout, transport=httpx.MockTransport(validator)
        ),
    )
    receipt = kit.release_receipt(value)
    monkeypatch.setattr(receipts, "load_receipt", lambda path: receipt)
    monkeypatch.setattr(intent_module, "load_intent", lambda path: kit.intent(receipt))
    monkeypatch.setenv(API_KEY_ENV, "test-api-key")
    return validator


def _output(result) -> str:
    return " ".join(result.output.split())


def test_the_l0_publisher_keys_are_required(bundle, monkeypatch, tmp_path):
    value, key = bundle
    validator = _cli_harness(monkeypatch, value, key, [_listing()])
    out = tmp_path / "keys.json"
    result = CliRunner().invoke(cli.app, _cli_args(tmp_path, "--out", str(out), registry=False))
    assert result.exit_code == 2, result.output
    assert "--l0-publisher-keys is required" in _output(result)
    assert validator.requests == [] and not out.exists()


def test_the_command_writes_the_document_and_needs_the_api_key(bundle, monkeypatch, tmp_path):
    value, key = bundle
    validator = _cli_harness(
        monkeypatch, value, key, [_listing(), _listing(instance_id="other", key=OTHER_KEY)]
    )
    out = tmp_path / "keys.json"
    result = CliRunner().invoke(cli.app, _cli_args(tmp_path, "--out", str(out), "--rounds", "1"))
    assert result.exit_code == 0, result.output
    document = json.loads(out.read_text())
    assert set(document["instances"]) == {"instance"}
    assert "refused" in result.output and "other" in result.output
    assert "test-api-key" not in result.output
    monkeypatch.delenv(API_KEY_ENV)
    validator.requests.clear()
    missing = CliRunner().invoke(cli.app, _cli_args(tmp_path, "--out", str(out)))
    assert missing.exit_code == 2 and validator.requests == []


def test_evidence_v2_disabled_writes_an_empty_document(bundle, monkeypatch, tmp_path):
    value, key = bundle
    _cli_harness(monkeypatch, value, key, [_listing()], v2_enabled=False)
    out = tmp_path / "keys.json"
    result = CliRunner().invoke(cli.app, _cli_args(tmp_path, "--out", str(out)))
    assert result.exit_code == 1, result.output
    assert "evidence v2 disabled: nothing verified" in _output(result)
    assert json.loads(out.read_text())["instances"] == {}


def test_the_intent_is_the_receipt_mode_intent():
    assert "require_transparency" in VerificationIntent.model_fields


@pytest.mark.parametrize("case", sorted(MALFORMED_API_KEYS))
def test_the_api_key_grammar_is_checked_before_any_request(bundle, monkeypatch, tmp_path, case):
    """The API key is one token of visible ASCII, refused before any request and never
    echoed."""
    value, key = bundle
    validator = _cli_harness(monkeypatch, value, key, [_listing()])
    monkeypatch.setenv(API_KEY_ENV, MALFORMED_API_KEYS[case])
    out = tmp_path / "keys.json"
    result = CliRunner().invoke(cli.app, _cli_args(tmp_path, "--out", str(out)))
    assert result.exit_code == 2, result.output
    assert "not one token of visible ASCII" in _output(result)
    assert "test" not in result.output
    assert validator.requests == [] and not out.exists()
    with pytest.raises(ValueError, match="visible ASCII") as error:
        e2e_keys.api_client(API, MALFORMED_API_KEYS[case])
    assert "test" not in str(error.value)


def _without_chute_id(args):
    index = args.index("--chute-id")
    return args[:index] + args[index + 2 :]


def test_the_chute_id_is_required_in_file_mode_and_binds_the_sidecar(bundle, monkeypatch, tmp_path):
    value, key = bundle
    validator = _cli_harness(monkeypatch, value, key, [_listing()])
    out = tmp_path / "keys.json"
    missing = CliRunner().invoke(cli.app, _without_chute_id(_cli_args(tmp_path, "--out", str(out))))
    assert missing.exit_code == 2, missing.output
    assert "--chute-id is required in file mode" in _output(missing)
    assert validator.requests == [] and not out.exists()
    served = []

    async def fake_serve(module, api_base, api_key, trust, socket_path, *rest):
        served.append(rest[-1])

    monkeypatch.setattr(cli, "_serve_e2e_keys", fake_serve)
    sidecar = ["--serve", "--socket", str(tmp_path / "s.sock")]
    bound = CliRunner().invoke(cli.app, _cli_args(tmp_path, *sidecar))
    unbound = CliRunner().invoke(cli.app, _without_chute_id(_cli_args(tmp_path, *sidecar)))
    assert bound.exit_code == 0 and unbound.exit_code == 0, (bound.output, unbound.output)
    assert served == [CHUTE, None]
    # An empty --chute-id (an unset "$CHUTE_ID") is refused in both modes before any request.
    for mode in (sidecar, ["--out", str(out)]):
        args = _cli_args(tmp_path, *mode)
        args[args.index("--chute-id") + 1] = ""
        empty = CliRunner().invoke(cli.app, args)
        assert empty.exit_code == 2, empty.output
        assert "--chute-id must not be empty" in _output(empty)
    assert served == [CHUTE, None]
    assert validator.requests == [] and not out.exists()


@pytest.mark.parametrize(
    "raw,status",
    [
        (b"POST /verify HTTP/1.1\r\n\r\n", 405),
        (b"GET /other HTTP/1.1\r\n\r\n", 404),
        (b"GET /verify?" + b"a" * 9000 + b" HTTP/1.1\r\n\r\n", 400),
    ],
)
def test_the_sidecar_refuses_other_requests(raw, status):
    directory = tempfile.mkdtemp(prefix="e2ek-", dir="/tmp")
    path = Path(directory) / "s.sock"

    async def run():
        cache = e2e_keys.VerifiedKeyCache(None, None)
        server = await e2e_keys.serve(cache, path)
        async with server:
            reader, writer = await asyncio.open_unix_connection(str(path))
            writer.write(raw)
            await writer.drain()
            data = await reader.read()
            writer.close()
        head, _, body = data.partition(b"\r\n\r\n")
        return int(head.split(b" ")[1]), json.loads(body)

    try:
        got, body = asyncio.run(run())
    finally:
        if path.exists():
            path.unlink()
        os.rmdir(directory)
    assert got == status and body["verified"] is False


def test_an_entrys_lifetime_runs_from_the_request_for_its_evidence(bundle, monkeypatch):
    """File mode (no ``now``): the entry lasts ``max_age`` from the request for its evidence,
    never from after the answer arrived; the statement is checked at the time it arrived."""
    value, key = bundle
    validator = Validator(value, key, [_listing()])
    seen = {}
    original = runtime.verify_runtime_bundle

    async def verify(bundle_value, **kwargs):
        seen["now"] = kwargs["now"]
        return await original(bundle_value, **kwargs)

    requested = datetime.now(timezone.utc)
    clocks = iter([1000.0, 1030.0])  # the evidence request took 30 s
    monkeypatch.setattr(runtime, "verify_runtime_bundle", verify)
    monkeypatch.setattr(e2e_keys, "_monotonic", lambda: next(clocks))

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return requested

    monkeypatch.setattr(e2e_keys, "datetime", Frozen)
    document, refused = asyncio.run(_collect(validator, _trust(value, max_age=600), rounds=1))
    assert refused == {}
    entry = document["instances"]["instance"]
    assert entry["valid_until"] == e2e_keys.iso_z(requested + timedelta(seconds=600))
    assert seen["now"] == requested + timedelta(seconds=30)


def test_the_sidecar_socket_is_its_owners_only(monkeypatch, tmp_path):
    import stat as stat_module

    directory = Path(tempfile.mkdtemp(prefix="e2ek-", dir="/tmp"))
    path = directory / "s.sock"
    cache = e2e_keys.VerifiedKeyCache(object(), None)
    previous = os.umask(0)
    try:

        async def run():
            server = await e2e_keys.serve(cache, path)
            async with server:
                return stat_module.S_IMODE(os.stat(path).st_mode)

        assert asyncio.run(run()) == 0o600
        assert os.umask(0) == 0
        regular = directory / "file"
        regular.write_text("not a socket")
        with pytest.raises(ValueError, match="not a socket"):
            asyncio.run(e2e_keys.serve(cache, regular))
        assert regular.read_text() == "not a socket"
    finally:
        os.umask(previous)
        for item in directory.iterdir():
            item.unlink()
        directory.rmdir()
