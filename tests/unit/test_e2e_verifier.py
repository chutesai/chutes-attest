"""``chutes-attest e2e-verifier``: the versioned socket API, the inference-v1 profile over recorded
production evidence (``tests/assets/inference``), the evidence-v2 profile's answers, and the
sidecar's caches, timeouts and limits.

A ``httpx.MockTransport`` plays the evidence origin and NVIDIA's attestation service and serves
the recorded bytes; Intel's collateral is the recorded collateral; the sidecar's clock is the
evidence instant. Nothing leaves the process.
"""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import json
import logging
import os
import socket
import stat
import tempfile
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest
from typer.testing import CliRunner

from chutes_attest import cli
from chutes_attest import e2e_verifier as ev
from chutes_attest.inference_evidence import checks, nras
from chutes_attest.inference_evidence.common import key_binding
from tests.unit import inference_vectors as vec

API_KEY = "cpk_test-key-for-the-mock-api-only"


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    def deny(*args, **kwargs):
        raise AssertionError("the sidecar test touched the network")

    monkeypatch.setattr(socket.socket, "connect_ex", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)


class Api:
    """The evidence origin and NVIDIA's service, serving one recorded case; records requests."""

    def __init__(
        self,
        case: vec.Case,
        *,
        chute_status=200,
        entry=None,
        instance_status=200,
        listed="entry",
        retry_after=None,
        delay=0.0,
    ):
        self.case = case
        self.chute_status = chute_status
        self.instance_status = instance_status
        self.entry = entry if entry is not None else case.entry()
        self.listed = listed  # how the chute answer names the instance
        self.retry_after = retry_after
        self.delay = delay
        self.requests: list = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path == "/servers/tdx/measurements":
            return httpx.Response(200, content=(vec.ASSETS / "tdx-measurements.json").read_bytes())
        if path == "/chutes/image_digests":
            return httpx.Response(200, content=(vec.ASSETS / "image-digests.json").read_bytes())
        if path == f"/chutes/{self.case.chute_id}/evidence":
            assert "authorization" not in request.headers, "the chute route is anonymous"
            if self.delay:
                await asyncio.sleep(self.delay)
            if self.chute_status != 200:
                headers = {"Retry-After": str(self.retry_after)} if self.retry_after else {}
                return httpx.Response(self.chute_status, json={"detail": "no"}, headers=headers)
            assert request.url.params["nonce"] == self.case.nonce
            body = {"evidence": [], "failed_instance_ids": [], "excluded_instance_ids": []}
            if self.listed == "entry":
                body["evidence"] = [self.entry]
            elif self.listed in ("failed", "excluded"):
                body[f"{self.listed}_instance_ids"] = [self.case.instance_id]
            return httpx.Response(200, content=json.dumps(body).encode())
        if path == f"/instances/{self.case.instance_id}/evidence":
            if request.headers.get("authorization") != f"Bearer {API_KEY}":
                return httpx.Response(401, json={"detail": "key"})
            if self.instance_status != 200:
                return httpx.Response(self.instance_status, json={"detail": "no"})
            entry = dict(self.entry)
            entry.pop("instance_id", None)
            return httpx.Response(200, content=json.dumps(entry).encode())
        if path == "/v4/attest/gpu":
            expected = nras.gpu_request(self.case.entry()["gpu_evidence"], self.case.n.hex())
            if request.content != expected:
                return httpx.Response(400, json={"detail": "not the recorded request"})
            return httpx.Response(200, content=self.case.nras_answer)
        if path == "/.well-known/jwks.json":
            return httpx.Response(200, content=self.case.jwks)
        return httpx.Response(404)

    def count(self, path: str) -> int:
        return sum(1 for r in self.requests if r.url.path == path)


class Clock:
    def __init__(self, start: dt.datetime):
        self.now = start
        self.mono = 1000.0

    def __call__(self) -> dt.datetime:
        return self.now

    def monotonic(self) -> float:
        return self.mono

    def advance(self, seconds: float) -> None:
        self.now += dt.timedelta(seconds=seconds)
        self.mono += seconds


def _setup(monkeypatch, case: vec.Case, api: Api, **settings):
    vec.patch_key_binding(monkeypatch, case)
    if not case.meta["listing"]:
        monkeypatch.setattr(ev, "key_binding", checks.key_binding)
    monkeypatch.setattr(ev, "random_nonce", lambda: case.nonce)
    # The sidecar's clock reads at least the recorded time of NVIDIA's answer: an answer whose
    # tokens were issued after the time the sidecar records for it is refused.
    clock = Clock(max(case.at + dt.timedelta(seconds=2), vec.iso(case.meta["nras_answered_at"])))
    transport = httpx.MockTransport(api)
    api_client = httpx.AsyncClient(base_url="https://api.example", transport=transport)
    nvidia = httpx.AsyncClient(base_url=nras.NRAS_ORIGIN, transport=transport)

    async def collateral(raw: bytes) -> str:
        return case.collateral

    measurements_file = settings.pop("measurements_file", None)
    own_key = settings.pop("own_key", None)
    source = ev.InferenceSource(
        api=api_client,
        nvidia=nvidia,
        collateral=collateral,
        measurements_file=measurements_file,
        own_key=own_key,
        monotonic=clock.monotonic,
        clock=clock,
    )
    verifier_settings = {
        k: settings.pop(k)
        for k in ("timeout", "refusal_seconds", "max_entries", "max_concurrency", "max_pending",
                  "only_chute")
        if k in settings
    }  # fmt: skip
    profile = ev.InferenceProfile(source, ev.InferenceSettings(**settings))
    verifier = ev.Verifier(profile, clock=clock, **verifier_settings)
    return verifier, clock


def _request(case: vec.Case, **changes) -> ev.VerifyRequest:
    fields = dict(
        chute_id=case.chute_id,
        instance_id=case.instance_id,
        e2e_pubkey=case.key,
        config_id=case.meta.get("config_id"),
        version=case.meta.get("version"),
    )
    fields.update(changes)
    return ev.VerifyRequest(**fields)


# --------------------------------------------------------------------- the socket surface


@pytest.fixture
def socket_dir():
    # A short path: Unix socket paths are limited to about 108 bytes.
    path = tempfile.mkdtemp(prefix="e2ev-", dir="/tmp")
    yield Path(path)
    for item in Path(path).iterdir():
        item.unlink()
    os.rmdir(path)


async def _http(path: Path, raw: bytes) -> tuple:
    reader, writer = await asyncio.open_unix_connection(str(path))
    writer.write(raw)
    await writer.drain()
    data = await reader.read()
    writer.close()
    head, _, body = data.partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1])
    return status, json.loads(body), head.decode()


def _get(target: str, headers: str = "") -> bytes:
    return f"GET {target} HTTP/1.1\r\nHost: localhost\r\n{headers}\r\n".encode()


def _verify_target(case: vec.Case, *, key: str = None, plus_raw: bool = False, **extra) -> str:
    key = key if key is not None else case.key
    encoded = key if plus_raw else quote(key, safe="")
    target = (
        f"/v1/verify?chute_id={case.chute_id}&instance_id={case.instance_id}&e2e_pubkey={encoded}"
    )
    for name, value in extra.items():
        target += f"&{name}={quote(value, safe='')}"
    return target


def _serve(monkeypatch, socket_dir, case, api, **settings):
    verifier, clock = _setup(monkeypatch, case, api, **settings)
    path = socket_dir / "v.sock"
    health = ev.health_document(verifier, {"measurements": "live", "gpu": "nras"})
    return verifier, clock, path, health


def test_health_and_verify_over_the_socket(monkeypatch, socket_dir):
    case = vec.load("h200-1.5.0")
    api = Api(case)

    async def run():
        verifier, clock, path, health = _serve(monkeypatch, socket_dir, case, api)
        server = await ev.serve(verifier, health, str(path))
        async with server:
            assert stat.S_IMODE(os.stat(path).st_mode) == 0o660
            status, body, _ = await _http(path, _get("/v1/health"))
            assert status == 200
            assert body["api"] == ev.API_VERSION == "chutes.e2e-verifier.v1"
            assert body["profile"] == "inference-v1"
            assert body["timeout_seconds"] == ev.DEFAULT_TIMEOUT
            assert "ok" in body["codes"] and "timeout" in body["codes"]
            status, body, head = await _http(path, _get(_verify_target(case)))
            assert "Connection: close" in head
            assert status == 200, body
            assert body["verified"] is True and body["code"] == "ok", body["reason"]
            assert body["layout"] == "unbound" and body["gpu_mode"] == "ppcie-per-gpu"
            assert body["measurement"]["version"] == "1.5.0"
            assert body["valid_until"] and body["cached"] is False
            status, again, _ = await _http(path, _get(_verify_target(case, plus_raw=True)))
            assert again["verified"] is True and again["cached"] is True

    asyncio.run(run())
    assert api.count(f"/chutes/{case.chute_id}/evidence") == 1


@pytest.mark.parametrize(
    "raw,status,code",
    [
        (b"POST /v1/verify HTTP/1.1\r\n\r\n", 405, "method_not_allowed"),
        (b"GET /verify HTTP/1.1\r\n\r\n", 404, "not_found"),
        (b"GET /v1/verify HTTP/1.1\r\n\r\n", 400, "bad_request"),
        (b"GET /v1/verify?chute_id=a HTTP/1.1\r\n\r\n", 400, "bad_request"),
        (b"GARBAGE\r\n\r\n", 400, "bad_request"),
        (b"GET /v1/health HTTP/1.1\r\nContent-Length: 5\r\n\r\n", 400, "bad_request"),
        (b"GET /v1/health HTTP/1.1\r\nX: 1\r\nx: 2\r\n\r\n", 400, "bad_request"),
        (
            b"GET /v1/health HTTP/1.1\r\n" + b"X-Long: " + b"a" * 9000 + b"\r\n\r\n",
            400,
            "bad_request",
        ),
        (b"GET /v1/health HTTP/1.1\r\n", 400, "bad_request"),
    ],
)
def test_malformed_requests_are_refused(monkeypatch, socket_dir, raw, status, code):
    case = vec.load("h200-1.5.0")

    async def run():
        verifier, clock, path, health = _serve(monkeypatch, socket_dir, case, Api(case))
        server = await ev.serve(verifier, health, str(path))
        async with server:
            reader, writer = await asyncio.open_unix_connection(str(path))
            writer.write(raw)
            await writer.drain()
            if not raw.endswith(b"\r\n\r\n"):
                writer.write_eof()
            data = await reader.read()
            writer.close()
            head, _, body = data.partition(b"\r\n\r\n")
            assert int(head.split(b" ")[1]) == status
            body = json.loads(body)
            assert body["verified"] is False and body["code"] == code

    asyncio.run(run())


@pytest.mark.parametrize(
    "query",
    [
        {"chute_id": "c", "instance_id": "i", "e2e_pubkey": "x"},
        {"chute_id": "-c", "instance_id": "i", "e2e_pubkey": vec.PLACEHOLDER_KEY},
        {"chute_id": "c", "instance_id": "i i", "e2e_pubkey": vec.PLACEHOLDER_KEY},
        {"chute_id": "c", "instance_id": "i", "e2e_pubkey": vec.PLACEHOLDER_KEY, "other": "1"},
        {
            "chute_id": "c",
            "instance_id": "i",
            "e2e_pubkey": vec.PLACEHOLDER_KEY,
            "config_id": "a b",
        },
        {"chute_id": "c", "instance_id": "i", "e2e_pubkey": vec.PLACEHOLDER_KEY, "version": "v v"},
    ],
)
def test_a_malformed_verify_query_is_refused(query):
    with pytest.raises(ev.BadRequest):
        ev.verify_request(query, None)


def test_the_query_parser():
    assert ev.parse_query("a=1%2B&b=x+y") == {"a": "1+", "b": "x+y"}
    for bad in ("a=1&a=2", "a", "a=%ff", "a=" + "x" * (ev.MAX_QUERY_VALUE + 1)):
        with pytest.raises(ev.BadRequest):
            ev.parse_query(bad)


@pytest.mark.parametrize("header", ["Basic abc", "Bearer", "Bearer a b", "Bearer \x7f"])
def test_a_malformed_authorization_header_is_refused(header):
    query = {"chute_id": "c", "instance_id": "i", "e2e_pubkey": vec.PLACEHOLDER_KEY}
    with pytest.raises(ev.BadRequest):
        ev.verify_request(query, header)


def test_the_socket_path(socket_dir):
    path = socket_dir / "v.sock"
    path.write_text("not a socket")

    class Profile:
        name = "inference-v1"

    async def run():
        verifier = ev.Verifier(Profile())
        with pytest.raises(ValueError):
            await ev.serve(verifier, lambda: {}, str(path))
        path.unlink()
        stale = socket.socket(socket.AF_UNIX)
        stale.bind(str(path))
        stale.close()
        server = await ev.serve(verifier, lambda: {}, str(path), mode=0o600)
        async with server:
            assert stat.S_IMODE(os.stat(path).st_mode) == 0o600

    asyncio.run(run())


# --------------------------------------------------------------- inference-v1 on real bytes


def test_a_bound_instance_needs_its_listed_config_id(monkeypatch):
    case = vec.load("h200-1.6.0")
    verifier, _ = _setup(monkeypatch, case, Api(case))
    answer, _ = asyncio.run(verifier.verify(_request(case)))
    assert answer.verified and answer.layout == "bound", answer.reason
    verifier, _ = _setup(monkeypatch, case, Api(case))
    answer, _ = asyncio.run(verifier.verify(_request(case, config_id=None)))
    assert not answer.verified and answer.code == "unavailable"


def test_the_image_digest_pin(monkeypatch):
    case = vec.load("h200-1.6.0")
    api = Api(case)
    verifier, _ = _setup(monkeypatch, case, api, pin_image_digests=True)
    answer, _ = asyncio.run(verifier.verify(_request(case)))
    assert answer.verified, answer.reason
    assert api.count("/chutes/image_digests") == 1


def test_another_listed_key_is_refused_and_does_not_reuse_a_pass(monkeypatch):
    case = vec.load("h200-1.5.0")
    verifier, clock = _setup(monkeypatch, case, Api(case))

    async def run():
        good, _ = await verifier.verify(_request(case))
        bad, cached = await verifier.verify(_request(case, e2e_pubkey=vec.OTHER_KEY))
        return good, bad, cached

    good, bad, cached = asyncio.run(run())
    assert good.verified
    assert not bad.verified and bad.code == "key_binding" and not cached


def test_an_instance_missing_from_the_chute_answer_uses_its_own_route(monkeypatch, caplog):
    case = vec.load("h200-1.5.0")
    api = Api(case, chute_status=429)
    verifier, _ = _setup(monkeypatch, case, api)
    caplog.set_level(logging.DEBUG)
    answer, _ = asyncio.run(verifier.verify(_request(case)))
    assert not answer.verified and answer.code == "unavailable"
    assert "API key" in answer.reason
    verifier, _ = _setup(monkeypatch, case, api)
    answer, _ = asyncio.run(verifier.verify(_request(case, api_key=API_KEY)))
    assert answer.verified, answer.reason
    keyed = [r for r in api.requests if r.url.path.startswith("/instances/")]
    assert keyed and keyed[-1].headers["authorization"] == f"Bearer {API_KEY}"
    chute = [r for r in api.requests if r.url.path.startswith("/chutes/")]
    assert chute and all("authorization" not in r.headers for r in chute)
    assert API_KEY not in caplog.text


def test_the_sidecars_own_key_serves_a_request_without_one(monkeypatch):
    case = vec.load("h200-1.5.0")
    verifier, _ = _setup(monkeypatch, case, Api(case, chute_status=403), own_key=API_KEY)
    answer, _ = asyncio.run(verifier.verify(_request(case)))
    assert answer.verified, answer.reason


def test_a_failed_instance_route_is_unavailable(monkeypatch):
    case = vec.load("h200-1.5.0")
    api = Api(case, chute_status=500, instance_status=502)
    verifier, _ = _setup(monkeypatch, case, api)
    answer, _ = asyncio.run(verifier.verify(_request(case, api_key=API_KEY)))
    assert answer.code == "unavailable" and "502" in answer.reason


def test_a_forged_entry_is_refused(monkeypatch):
    case = vec.load("h200-1.5.0")
    entry = vec.flip_quote(case.entry(), vec.REPORT_DATA)
    verifier, _ = _setup(monkeypatch, case, Api(case, entry=entry))
    answer, _ = asyncio.run(verifier.verify(_request(case)))
    assert not answer.verified and answer.code in ("quote_invalid", "key_binding")


def test_the_chute_answer_is_fetched_once_per_interval(monkeypatch):
    case = vec.load("h200-1.5.0")
    api = Api(case)
    verifier, clock = _setup(monkeypatch, case, api, refusal_seconds=1)

    async def run():
        await verifier.verify(_request(case, e2e_pubkey=vec.OTHER_KEY))
        clock.advance(2)
        await verifier.verify(_request(case))
        clock.advance(ev.CHUTE_EVIDENCE_INTERVAL)
        await verifier.verify(_request(case, e2e_pubkey=vec.OTHER_KEY))

    asyncio.run(run())
    assert api.count(f"/chutes/{case.chute_id}/evidence") == 2
    assert api.count("/.well-known/jwks.json") == 1
    assert api.count("/servers/tdx/measurements") == 1


def test_gpu_off_skips_nvidia_and_says_so(monkeypatch):
    case = vec.load("h200-1.5.0")
    api = Api(case)
    verifier, _ = _setup(monkeypatch, case, api, gpu="off")
    answer, _ = asyncio.run(verifier.verify(_request(case)))
    assert answer.verified and answer.gpu_mode == "off", answer.reason
    assert "I7 not applicable" in answer.reason
    assert api.count("/v4/attest/gpu") == 0


def test_without_a_measurement_list_nothing_verifies(monkeypatch):
    case = vec.load("h200-1.5.0")

    class NoList(Api):
        def __call__(self, request):
            if request.url.path == "/servers/tdx/measurements":
                return httpx.Response(503)
            return super().__call__(request)

    verifier, _ = _setup(monkeypatch, case, NoList(case))
    answer, _ = asyncio.run(verifier.verify(_request(case)))
    assert answer.code == "unavailable" and "measurement" in answer.reason


def test_a_pinned_measurement_list(monkeypatch):
    case = vec.load("h200-1.5.0")
    api = Api(case)
    pinned = vec.measurement_list(source="file:pinned.json")
    verifier, _ = _setup(monkeypatch, case, api, measurements_file=pinned)
    answer, _ = asyncio.run(verifier.verify(_request(case)))
    assert answer.verified
    assert api.count("/servers/tdx/measurements") == 0


# ------------------------------------------------------------------- caching and limits


class Stub:
    """A profile that answers after ``delay`` seconds and counts its calls."""

    name = "inference-v1"

    def __init__(self, clock, *, delay=0.0, verified=True):
        self.clock, self.delay, self.verified = clock, delay, verified
        self.calls = 0
        self.running = 0
        self.most = 0

    async def verify(self, request):
        self.calls += 1
        self.running += 1
        self.most = max(self.most, self.running)
        try:
            await asyncio.sleep(self.delay)
        finally:
            self.running -= 1
        if self.verified:
            return ev.Answer(True, "ok", "stub", self.name,
                             valid_until=self.clock() + dt.timedelta(seconds=900))  # fmt: skip
        return ev.refusal("measurement", "stub", self.name)


def _stub_request(instance="i1", key=vec.PLACEHOLDER_KEY):
    return ev.VerifyRequest("chute", instance, key)


def test_one_verification_per_instance_at_a_time():
    clock = Clock(dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc))
    stub = Stub(clock, delay=0.05)
    verifier = ev.Verifier(stub, clock=clock)

    async def run():
        return await asyncio.gather(*[verifier.verify(_stub_request()) for _ in range(5)])

    answers = asyncio.run(run())
    assert stub.calls == 1
    assert sum(1 for _, cached in answers if cached) == 4


def test_the_global_concurrency_cap_and_the_pending_bound():
    clock = Clock(dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc))
    stub = Stub(clock, delay=0.05)
    verifier = ev.Verifier(stub, clock=clock, max_concurrency=2, max_pending=3)

    async def run():
        return await asyncio.gather(*[verifier.verify(_stub_request(f"i{n}")) for n in range(5)])

    answers = asyncio.run(run())
    assert stub.most == 2
    busy = [a for a, _ in answers if a.code == "unavailable" and "busy" in a.reason]
    assert len(busy) == 2


def test_a_verification_past_its_timeout():
    clock = Clock(dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc))
    verifier = ev.Verifier(Stub(clock, delay=1.0), clock=clock, timeout=0.05)
    answer, _ = asyncio.run(verifier.verify(_stub_request()))
    assert not answer.verified and answer.code == "timeout"


def test_refusals_expire_and_passes_last_until_valid_until():
    clock = Clock(dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc))
    stub = Stub(clock, verified=False)
    verifier = ev.Verifier(stub, clock=clock, refusal_seconds=60)

    async def run():
        await verifier.verify(_stub_request())
        await verifier.verify(_stub_request())
        clock.advance(61)
        stub.verified = True
        await verifier.verify(_stub_request())
        clock.advance(899)
        cached = (await verifier.verify(_stub_request()))[1]
        clock.advance(2)
        after = (await verifier.verify(_stub_request()))[1]
        return cached, after

    cached, after = asyncio.run(run())
    assert stub.calls == 3 and cached and not after


def test_the_cache_is_bounded():
    clock = Clock(dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc))
    stub = Stub(clock)
    verifier = ev.Verifier(stub, clock=clock, max_entries=2)

    async def run():
        for n in range(3):
            await verifier.verify(_stub_request(f"i{n}"))
        return (await verifier.verify(_stub_request("i0")))[1]

    assert asyncio.run(run()) is False
    assert len(verifier._entries) == 2 and not verifier._locks


def test_a_sidecar_for_one_chute_refuses_others():
    clock = Clock(dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc))
    stub = Stub(clock)
    verifier = ev.Verifier(stub, clock=clock, only_chute="other")
    answer, _ = asyncio.run(verifier.verify(_stub_request()))
    assert answer.code == "not_served" and stub.calls == 0


def test_a_profile_that_raises_answers_unavailable():
    clock = Clock(dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc))

    class Broken:
        name = "inference-v1"

        async def verify(self, request):
            raise RuntimeError("boom")

    answer, _ = asyncio.run(ev.Verifier(Broken(), clock=clock).verify(_stub_request()))
    assert answer.code == "unavailable"


# ------------------------------------------------------------------------------ evidence-v2


@pytest.mark.parametrize(
    "result,code",
    [
        (({"valid_until": "2026-12-18T00:15:00Z"}, "verified"), "ok"),
        ((None, "the listed E2E key differs from the attested statement key"), "key_binding"),
        ((None, "the attested statement names another chute"), "workload"),
        ((None, "the attested statement names another instance"), "not_listed"),
        ((None, "not verified: receipt_signature: bad"), "refused"),
    ],
)
def test_evidence_v2_answers(monkeypatch, result, code):
    from chutes_attest import e2e_keys

    async def verify_listed_instance(client, entry, trust, *, chute_id, now=None):
        assert client.headers["authorization"] == f"Bearer {API_KEY}"
        return result

    monkeypatch.setattr(e2e_keys, "verify_listed_instance", verify_listed_instance)
    profile = ev.EvidenceV2Profile("https://relay.example", object(), own_key=API_KEY, timeout=5)
    answer = asyncio.run(profile.verify(_stub_request()))
    assert answer.code == code and answer.verified is (code == "ok")


def test_evidence_v2_disabled_and_keyless(monkeypatch):
    from chutes_attest import e2e_keys

    async def disabled(*args, **kwargs):
        raise e2e_keys.EvidenceV2Disabled("off")

    monkeypatch.setattr(e2e_keys, "verify_listed_instance", disabled)
    profile = ev.EvidenceV2Profile("https://relay.example", object(), own_key=API_KEY, timeout=5)
    assert asyncio.run(profile.verify(_stub_request())).code == "unavailable"
    keyless = ev.EvidenceV2Profile("https://relay.example", object(), own_key=None, timeout=5)
    assert asyncio.run(keyless.verify(_stub_request())).code == "unavailable"


# -------------------------------------------------------------------------- command line


@pytest.mark.parametrize(
    "args",
    [
        ["--profile", "other"],
        ["--gpu", "maybe"],
        ["--evidence-base", "http://api.example"],
        ["--measurements", "/nonexistent/list.json"],
        ["--profile", "evidence-v2"],
        ["--chute-id", ""],
        ["--socket-mode", "999"],
        ["--api-key-env", "E2E_VERIFIER_TEST_UNSET_VARIABLE"],
    ],
)
def test_the_command_refuses_bad_settings_before_listening(args, tmp_path):
    result = CliRunner().invoke(cli.app, ["e2e-verifier", "--socket", str(tmp_path / "s"), *args])
    assert result.exit_code == 2, result.output
    assert "could not start" in result.output
    assert not (tmp_path / "s").exists()


def test_the_gpu_challenge_is_the_key_binding():
    case = vec.load("h200-1.5.0")
    request = nras.gpu_request(
        case.entry()["gpu_evidence"], key_binding(case.nonce, case.key).hex()
    )
    assert (
        json.loads(request)["nonce"]
        == base64.b64decode(case.entry()["quote"])[vec.REPORT_DATA : vec.REPORT_DATA + 32].hex()
    )


# ---------------------------------------------------------------- the chute route and caches


def test_a_chute_answer_without_the_instance_uses_its_own_route(monkeypatch):
    case = vec.load("h200-1.5.0")
    api = Api(case, listed="missing")
    verifier, _ = _setup(monkeypatch, case, api)
    answer, _ = asyncio.run(verifier.verify(_request(case, api_key=API_KEY)))
    assert answer.verified, answer.reason
    assert api.count(f"/instances/{case.instance_id}/evidence") == 1


@pytest.mark.parametrize("listed", ["failed", "excluded"])
def test_an_instance_the_chute_answer_names_as_failed_is_unavailable(monkeypatch, listed):
    case = vec.load("h200-1.5.0")
    api = Api(case, listed=listed)
    verifier, _ = _setup(monkeypatch, case, api)
    answer, _ = asyncio.run(verifier.verify(_request(case, api_key=API_KEY)))
    assert answer.code == "unavailable" and listed in answer.reason
    assert api.count(f"/instances/{case.instance_id}/evidence") == 0


def test_a_bad_key_does_not_spoil_the_chute_answer_for_others(monkeypatch):
    case = vec.load("h200-1.5.0")
    api = Api(case)
    verifier, _ = _setup(monkeypatch, case, api)

    async def run():
        first, _ = await verifier.verify(_request(case, api_key="cpk_wrong"))
        second, _ = await verifier.verify(_request(case, version="another-version"))
        return first, second

    first, second = asyncio.run(run())
    assert first.verified and second.verified, (first.reason, second.reason)
    assert api.count(f"/chutes/{case.chute_id}/evidence") == 1


def test_retry_after_holds_back_the_chute_route(monkeypatch):
    case = vec.load("h200-1.5.0")
    api = Api(case, chute_status=429, retry_after=120)
    verifier, clock = _setup(monkeypatch, case, api, refusal_seconds=1)

    async def run():
        await verifier.verify(_request(case))
        clock.advance(90)
        await verifier.verify(_request(case))
        clock.advance(40)
        await verifier.verify(_request(case))

    asyncio.run(run())
    assert api.count(f"/chutes/{case.chute_id}/evidence") == 2


def test_a_slow_chute_route_outlives_the_requests_that_wait_for_it(monkeypatch):
    case = vec.load("h200-1.5.0")
    api = Api(case, delay=0.3)
    verifier, _ = _setup(monkeypatch, case, api, timeout=0.1)

    async def run():
        first, _ = await verifier.verify(_request(case))
        second, _ = await verifier.verify(_request(case))
        await asyncio.sleep(0.4)
        verifier.timeout = 30
        third, _ = await verifier.verify(_request(case))
        return first, second, third

    first, second, third = asyncio.run(run())
    assert first.code == second.code == "timeout"
    assert third.verified, third.reason
    assert api.count(f"/chutes/{case.chute_id}/evidence") == 1


def test_platforms_that_share_an_fmspc_do_not_share_collateral():
    import dcap_qvl

    a, b = vec.load("h200-1.5.0"), vec.load("pro6000-1.5.0-one-gpu")
    raw_a = base64.b64decode(a.entry()["quote"])
    raw_b = base64.b64decode(b.entry()["quote"])
    assert dcap_qvl.Quote.parse(raw_a).fmspc() == dcap_qvl.Quote.parse(raw_b).fmspc()
    assert ev._collateral_key(raw_a) != ev._collateral_key(raw_b)
    fetched = []

    async def fetch(raw):
        fetched.append(raw)
        return a.collateral if raw == raw_a else b.collateral

    clock = Clock(a.at)
    transport = httpx.MockTransport(Api(a))
    source = ev.InferenceSource(
        api=httpx.AsyncClient(base_url="https://api.example", transport=transport),
        nvidia=httpx.AsyncClient(base_url=nras.NRAS_ORIGIN, transport=transport),
        collateral=fetch,
        monotonic=clock.monotonic,
        clock=clock,
    )

    async def run():
        return [await source.collateral(raw) for raw in (raw_a, raw_b, raw_a)]

    assert asyncio.run(run()) == [a.collateral, b.collateral, a.collateral]
    assert fetched == [raw_a, raw_b]


def test_the_pcs_fetcher_maps_failures_to_unavailable(monkeypatch):
    from chutes_attest import tdx_verify

    class Collateral:
        def to_json(self):
            return json.dumps({"tcb_info": "{}"})

    async def good(raw, source):
        return Collateral()

    async def bad(raw, source):
        raise ValueError("Failed to get collateral: error sending request for url (x)")

    monkeypatch.setattr(tdx_verify, "_fetch_collateral", good)
    text = asyncio.run(ev.pcs_collateral_fetcher("intel-pcs")(b"quote"))
    assert json.loads(text) == {"tcb_info": "{}"}
    monkeypatch.setattr(tdx_verify, "_fetch_collateral", bad)
    with pytest.raises(ev.Unavailable):
        asyncio.run(ev.pcs_collateral_fetcher("intel-pcs")(b"quote"))


def test_a_timeout_is_not_kept_and_releases_everything():
    clock = Clock(dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc))
    stub = Stub(clock, delay=0.2)
    verifier = ev.Verifier(stub, clock=clock, timeout=0.05, max_concurrency=1)

    async def run():
        first, _ = await verifier.verify(_stub_request())
        state = (verifier._pending, dict(verifier._locks), verifier._running._value)
        stub.delay = 0.0
        second, cached = await verifier.verify(_stub_request())
        return first, state, second, cached

    first, state, second, cached = asyncio.run(run())
    assert first.code == "timeout"
    assert state == (0, {}, 1)
    assert second.verified and not cached and stub.calls == 2


def test_a_pass_is_kept_per_key_and_per_config():
    clock = Clock(dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc))

    class ByKey(Stub):
        async def verify(self, request):
            self.calls += 1
            if request.e2e_pubkey == vec.PLACEHOLDER_KEY:
                valid_until = self.clock() + dt.timedelta(seconds=900)
                return ev.Answer(True, "ok", "stub", self.name, valid_until=valid_until)
            return ev.refusal("key_binding", "stub", self.name)

    stub = ByKey(clock)
    verifier = ev.Verifier(stub, clock=clock)
    a = ev.VerifyRequest("chute", "i1", vec.PLACEHOLDER_KEY, "config-a")
    b = ev.VerifyRequest("chute", "i1", vec.OTHER_KEY, "config-a")
    c = ev.VerifyRequest("chute", "i1", vec.PLACEHOLDER_KEY, "config-b")

    async def run():
        await verifier.verify(a)
        refused, _ = await verifier.verify(b)
        kept, cached = await verifier.verify(a)
        _, other_cached = await verifier.verify(c)
        return refused, kept, cached, other_cached

    refused, kept, cached, other_cached = asyncio.run(run())
    assert not refused.verified and kept.verified and cached
    assert not other_cached and stub.calls == 3


def test_evidence_v2_validity_stops_at_the_statement(monkeypatch):
    from chutes_attest import e2e_keys

    async def verify_listed_instance(client, entry, trust, *, chute_id, now=None):
        return {
            "valid_until": "2026-12-18T00:15:00Z",
            "statement_expires_at": "2026-12-18T00:02:00Z",
        }, "verified"

    monkeypatch.setattr(e2e_keys, "verify_listed_instance", verify_listed_instance)
    profile = ev.EvidenceV2Profile("https://relay.example", object(), own_key=API_KEY, timeout=5)
    answer = asyncio.run(profile.verify(_stub_request()))
    assert answer.valid_until == dt.datetime(2026, 12, 18, 0, 2, tzinfo=dt.timezone.utc)


def test_a_silent_client_and_an_unparsable_target_get_400(monkeypatch, socket_dir):
    monkeypatch.setattr(ev, "HEAD_TIMEOUT", 0.1)

    class Profile:
        name = "inference-v1"

    async def run():
        path = socket_dir / "v.sock"
        server = await ev.serve(ev.Verifier(Profile()), lambda: {}, str(path))
        async with server:
            reader, writer = await asyncio.open_unix_connection(str(path))
            data = await asyncio.wait_for(reader.read(), 2)
            writer.close()
            assert data.split(b"\r\n")[0].split(b" ")[1] == b"400"
            status, body, _ = await _http(path, b"GET http://[/v1/verify HTTP/1.1\r\n\r\n")
            assert status == 400 and body["code"] == "bad_request"

    asyncio.run(run())


def test_nvidia_is_not_asked_for_a_key_the_quote_does_not_bind(monkeypatch):
    case = vec.load("h200-1.5.0")
    api = Api(case)
    verifier, _ = _setup(monkeypatch, case, api)
    answer, _ = asyncio.run(verifier.verify(_request(case, e2e_pubkey=vec.OTHER_KEY)))
    assert answer.code == "key_binding"
    assert api.count("/v4/attest/gpu") == 0


@pytest.mark.parametrize("value", ["nan", "inf", "-5", "soon"])
def test_an_odd_retry_after_keeps_the_interval(value):
    seconds = ev._retry_after(httpx.Headers({"Retry-After": value}), ev.CHUTE_EVIDENCE_INTERVAL)
    assert seconds == ev.CHUTE_EVIDENCE_INTERVAL
    big = ev._retry_after(httpx.Headers({"Retry-After": "99999"}), ev.CHUTE_EVIDENCE_INTERVAL)
    assert big == ev.MAX_RETRY_AFTER


def test_waiting_on_a_slow_chute_holds_no_permit(monkeypatch):
    """With one permit, a request waiting on a slow chute's evidence does not hold up a request
    for another chute."""
    case = vec.load("h200-1.5.0")
    clock = Clock(case.at)
    order = []

    class Profile:
        name = "inference-v1"

        async def prepare(self, request):
            if request.chute_id == "slow":
                await asyncio.sleep(0.3)

        async def verify(self, request):
            order.append(request.chute_id)
            valid_until = clock() + dt.timedelta(seconds=900)
            return ev.Answer(True, "ok", "stub", self.name, valid_until=valid_until)

    verifier = ev.Verifier(Profile(), clock=clock, max_concurrency=1)

    async def run():
        slow = asyncio.create_task(
            verifier.verify(ev.VerifyRequest("slow", "i", vec.PLACEHOLDER_KEY))
        )
        await asyncio.sleep(0.05)
        fast, _ = await asyncio.wait_for(
            verifier.verify(ev.VerifyRequest("fast", "i", vec.PLACEHOLDER_KEY)), 0.2
        )
        return fast, await slow

    fast, (slow, _) = asyncio.run(run())
    assert fast.verified and slow.verified and order == ["fast", "slow"]


def _signature_flipped(entry: dict) -> dict:
    signature = bytearray(base64.b64decode(entry["signature"]))
    signature[10] ^= 0x01
    entry["signature"] = base64.b64encode(bytes(signature)).decode()
    return entry


@pytest.mark.parametrize(
    "change",
    [
        # I3: a quote Intel's signature does not cover.
        lambda case: {"entry": vec.flip_quote(case.entry(), 48 + 584 + 4 + 10)},
        # I5: an attested body the certificate's key did not sign.
        lambda case: {"entry": _signature_flipped(case.entry())},
        # I6: a quote of no listed VM image.
        lambda case: {
            "rows": lambda rows: rows.__setitem__(
                slice(None), [r for r in rows if r["name"] != case.meta["measurement"]["name"]]
            )
        },
    ],
)
def test_nvidia_is_asked_only_after_the_tds_own_checks_pass(monkeypatch, change):
    case = vec.load("h200-1.5.0")
    changed = change(case)
    api = Api(case, entry=changed.get("entry"))
    measurements = (
        vec.measurement_list(changed["rows"]) if "rows" in changed else None
    )
    verifier, _ = _setup(monkeypatch, case, api, measurements_file=measurements)
    answer, _ = asyncio.run(verifier.verify(_request(case)))
    assert not answer.verified and answer.code != "gpu"
    assert api.count("/v4/attest/gpu") == 0
    # Control: the recorded evidence asks NVIDIA once and passes.
    control = Api(case)
    verifier, _ = _setup(monkeypatch, case, control)
    answer, _ = asyncio.run(verifier.verify(_request(case)))
    assert answer.verified, answer.reason
    assert control.count("/v4/attest/gpu") == 1


@pytest.mark.parametrize("name", vec.CASES)
def test_a_pass_says_what_nvidia_attested(monkeypatch, name):
    case = vec.load(name)
    verifier, _ = _setup(monkeypatch, case, Api(case))
    answer, _ = asyncio.run(verifier.verify(_request(case)))
    assert answer.verified, answer.reason
    one_gpu = name.startswith("pro6000")
    assert answer.body()["gpu"] == {
        "attested": 1 if one_gpu else 8,
        "of": 8,
        "mode": "nvle" if one_gpu else "ppcie-per-gpu",
        "one_gpu": one_gpu,
    }
    off, _ = _setup(monkeypatch, case, Api(case), gpu="off")
    answer, _ = asyncio.run(off.verify(_request(case)))
    assert answer.body()["gpu"] is None


def test_an_answer_is_kept_per_caller():
    """An answer reached with one caller's API key never answers another caller (nor a caller
    without a key); the key is kept only as its SHA-256."""
    clock = Clock(dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc))
    stub = Stub(clock)
    verifier = ev.Verifier(stub, clock=clock)
    with_a = ev.VerifyRequest("chute", "i1", vec.PLACEHOLDER_KEY, api_key="cpk_caller-a")
    with_b = ev.VerifyRequest("chute", "i1", vec.PLACEHOLDER_KEY, api_key="cpk_caller-b")
    without = ev.VerifyRequest("chute", "i1", vec.PLACEHOLDER_KEY)

    async def run():
        out = []
        for request in (with_a, with_a, with_b, without, without):
            out.append((await verifier.verify(request))[1])
        return out

    assert asyncio.run(run()) == [False, True, False, False, True]
    assert stub.calls == 3
    assert all("cpk_caller" not in repr(slot) for slot in verifier._entries)


def test_a_clock_behind_nvidias_answers_clock(monkeypatch):
    """The sidecar's clock reads more than the allowed skew before NVIDIA's answer was issued:
    no verdict, code ``clock``."""
    case = vec.load("h200-1.6.0")
    verifier, clock = _setup(monkeypatch, case, Api(case))
    clock.now = vec.iso(case.meta["nras_answered_at"]) - dt.timedelta(seconds=nras.CLOCK_SKEW_SECONDS + 60)
    answer, _ = asyncio.run(verifier.verify(_request(case)))
    assert not answer.verified and answer.code == "clock"
    assert "the local clock is behind NVIDIA's" in answer.reason
    assert "clock" in ev.CODES


@pytest.mark.parametrize("name", vec.CASES)
def test_a_pass_names_the_attested_workload(monkeypatch, name):
    case = vec.load(name)
    verifier, _ = _setup(monkeypatch, case, Api(case))
    answer, _ = asyncio.run(verifier.verify(_request(case)))
    assert answer.verified, answer.reason
    if name == "h200-1.6.0":
        signed = case.entry()["workload"]
        assert answer.body()["workload"] == {
            key: signed[key] for key in ("chute_id", "config_id", "image_digest")
        }
    else:
        assert answer.body()["workload"] is None
    refused, _ = _setup(monkeypatch, case, Api(case))
    answer, _ = asyncio.run(refused.verify(_request(case, e2e_pubkey=vec.OTHER_KEY)))
    assert not answer.verified and answer.body()["workload"] is None
