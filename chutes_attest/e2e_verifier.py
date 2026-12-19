"""``chutes-attest e2e-verifier``: a local sidecar that tells an end-to-end (E2E) client whether an
instance's listed E2E key is attested, before the client encrypts to it.

The client (an E2E proxy, for example) lists a chute's instances itself
(``GET /e2e/instances/{chute_id}``) and asks the sidecar about each listed instance over a Unix
socket. The sidecar fetches the instance's evidence, verifies it and answers; it keeps a pass until
its ``valid_until`` and only for the same listed key, config, version and caller (its API key),
and a refusal for ``refusal_seconds``.

**API** (``API_VERSION``; HTTP/1.1, one request per connection, ``Connection: close``)::

    GET /v1/health
    GET /v1/verify?chute_id=<id>&instance_id=<id>&e2e_pubkey=<b64>[&config_id=<id>][&version=<v>]
        [Authorization: Bearer <API key>]

Query values are percent-encoded; ``+`` is read as itself, never as a space. ``config_id`` and
``version`` are the instance's listing entry's (``config_id`` is required to admit an instance
whose VM image binds its workload; ``version`` only for ``--pin-image-digests``). The optional
``Authorization`` header carries the caller's API key; it is sent only on the keyed per-instance
evidence route for that request, never on the chute-wide route, and never logged or cached.

``/v1/verify`` answers HTTP 200 with::

    {"api": API_VERSION, "verified": bool, "code": str, "reason": str,
     "valid_until": ISO-8601 Z | null, "verified_at": ISO-8601 Z | null,
     "profile": str, "measurement": {"name", "version"} | null, "gpu_mode": str | null,
     "gpu": {"attested": int, "of": int, "mode": str, "one_gpu": bool} | null,
     "workload": {"chute_id": str, "config_id": str, "image_digest": str} | null,
     "layout": "bound" | "unbound" | null, "cached": bool}

``verified`` is true only with ``code`` ``ok``; the client encrypts to the key only then and only
until ``valid_until``. ``gpu`` (inference-v1, a pass with the GPU check on) says what NVIDIA's
verdict covers: ``attested`` GPUs of the matched measurement row's ``of`` (1 of 8 for a pod on
one GPU of a shared VM), under the rule ``mode``; a client may set its own policy on it. ``workload``
(inference-v1, a pass of a quote that binds its workload, VM image 1.6.0 and later; else null) is
the chute, launch config and image digest the TD attested (``InferenceVerdict.attested_workload``):
only values the quote binds and the attestation service signed, never the listing's. ``code`` is one of ``CODES`` (a client treats a code it does not know as
not verified). A malformed request answers HTTP 400 (``bad_request``), an unknown path 404
(``not_found``), another method 405 (``method_not_allowed``), all with the same body shape and
``verified`` false. ``/v1/health`` answers HTTP 200 with the sidecar's settings, among them
``timeout_seconds``: a client waits at least that long (plus a margin) for ``/v1/verify``.

**Profiles.**

- ``inference-v1`` (default): the evidence ``api.chutes.ai`` serves for inference instances,
  checked by ``chutes_attest.inference_evidence``. The sidecar fetches the chute's evidence from
  ``GET /chutes/{chute_id}/evidence?nonce=`` anonymously (a public chute needs no key), at most
  once per ``CHUTE_EVIDENCE_INTERVAL`` seconds per chute (the API allows each caller, by client
  IP when anonymous, one answer per chute per minute; sidecars behind one IP share it) or as long
  as the API's ``Retry-After`` says, in a background fetch that a request's timeout does not
  cancel. An instance that answer does not name (a private chute's, or one newer than the
  answer) is fetched from ``GET /instances/{instance_id}/evidence?nonce=`` with the request's key
  or the sidecar's own (``--api-key-env``); one the answer names as failed or excluded is
  ``unavailable``. A verdict is dated (``verified_at``) and expires from the time its evidence
  was fetched. Intel's DCAP collateral comes from the collateral source
  (Intel PCS by default), the measurement list from the evidence origin's
  ``/servers/tdx/measurements`` or a pinned file, and NVIDIA's verdict from NVIDIA's Remote
  Attestation Service (``--gpu nras``; ``--gpu off`` skips the GPU check and says so in every
  answer).
- ``evidence-v2``: a validator's evidence-v2 relay, checked with the receipt-mode trust inputs
  (``e2e_keys.verify_listed_instance``); the relay is keyed.

**Limits.** One verification per (chute, instance) at a time; at most ``max_concurrency``
verifications at once and ``max_pending`` requests in progress (running or waiting); each
request's waiting and verification within ``timeout`` seconds (``timeout`` when it runs out; not
kept). A request head must arrive within ``HEAD_TIMEOUT`` seconds. Caches are bounded
(``max_entries``, least recently used first out).
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import logging
import math
import os
import re
import stat
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Optional, Tuple
from urllib.parse import quote, unquote, urlsplit

import httpx

from chutes_attest import __version__
from chutes_attest.inference_evidence import checks as ie_checks
from chutes_attest.inference_evidence import nras
from chutes_attest.inference_evidence.chute_evidence import (
    MAX_CHUTE_EVIDENCE_BYTES,
    parse_chute_evidence,
)
from chutes_attest.inference_evidence.common import (
    CHUTE_ID,
    INSTANCE_ID,
    InferenceEvidenceError,
    e2e_public_key,
    key_binding,
    random_nonce,
)
from chutes_attest.inference_evidence.evidence import MAX_EVIDENCE_BYTES, Evidence
from chutes_attest.inference_evidence.measurements import (
    IMAGE_DIGESTS_PATH,
    MAX_IMAGE_DIGESTS_BYTES,
    MAX_MEASUREMENTS_BYTES,
    MEASUREMENTS_PATH,
    ImageDigests,
    MeasurementList,
    parse_image_digests,
    parse_measurements,
)

API_VERSION = "chutes.e2e-verifier.v1"
PROFILES = ("inference-v1", "evidence-v2")
GPU_MODES = ("nras", "off")
DEFAULT_BASE = "https://api.chutes.ai"
DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_AGE = 900
DEFAULT_REFUSAL_SECONDS = 60
DEFAULT_MAX_ENTRIES = 4096
DEFAULT_MAX_CONCURRENCY = 8
DEFAULT_MAX_PENDING = 256
DEFAULT_SOCKET_MODE = 0o660
# The API gives each caller one fresh chute-wide answer per chute per minute.
CHUTE_EVIDENCE_INTERVAL = 60
# The API collects a chute's evidence server by server, for up to two minutes in all.
CHUTE_FETCH_DEADLINE = 150
MAX_RETRY_AFTER = 600
HEAD_TIMEOUT = 5.0
# Chute-wide fetches in flight at once (each may read up to MAX_CHUTE_EVIDENCE_BYTES).
MAX_CHUTE_FETCHES = 4
MEASUREMENTS_TTL = 600
IMAGE_DIGESTS_TTL = 60
JWKS_TTL = 300
COLLATERAL_TTL = 3600
MAX_REQUEST_HEAD = 8192
MAX_QUERY_VALUE = 4096
# The codes a /v1/verify answer names. ``ok`` is the only one with ``verified`` true.
CODES = ie_checks.CODES + (
    "not_served",
    "bad_request",
    "not_found",
    "method_not_allowed",
    "refused",
)
_API_KEY = re.compile(r"[\x21-\x7e]{1,4096}")
_VERSION_VALUE = re.compile(r"[A-Za-z0-9._:+-]{1,128}")
_CONFIG_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
logger = logging.getLogger(__name__)


def _utc(moment: dt.datetime) -> str:
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def origin(value: str, flag: str) -> str:
    """An https origin (scheme and host, optional port and path prefix), without userinfo, query
    or fragment."""
    parts = urlsplit(value)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
    ):
        raise ValueError(f"{flag} must be an https:// origin without userinfo, query or fragment")
    return value.rstrip("/")


# ---------------------------------------------------------------------------- the answers


@dataclass(frozen=True)
class Answer:
    """One ``/v1/verify`` answer (module docstring)."""

    verified: bool
    code: str
    reason: str
    profile: str
    valid_until: Optional[dt.datetime] = None
    verified_at: Optional[dt.datetime] = None
    measurement: Optional[dict] = None
    gpu_mode: Optional[str] = None
    layout: Optional[str] = None
    gpu: Optional[dict] = None
    workload: Optional[dict] = None

    def body(self, *, cached: bool = False) -> dict:
        return {
            "api": API_VERSION,
            "verified": self.verified,
            "code": self.code,
            "reason": self.reason[:2000],
            "valid_until": _utc(self.valid_until) if self.valid_until else None,
            "verified_at": _utc(self.verified_at) if self.verified_at else None,
            "profile": self.profile,
            "measurement": self.measurement,
            "gpu_mode": self.gpu_mode,
            "gpu": self.gpu,
            "workload": self.workload,
            "layout": self.layout,
            "cached": cached,
        }


def refusal(code: str, reason: str, profile: str) -> Answer:
    return Answer(False, code, reason, profile)


@dataclass(frozen=True)
class VerifyRequest:
    chute_id: str
    instance_id: str
    e2e_pubkey: str
    config_id: Optional[str] = None
    version: Optional[str] = None
    api_key: Optional[str] = field(default=None, repr=False)


# ------------------------------------------------------------------- inference-v1: fetching


class Unavailable(Exception):
    """A fetch did not give the bytes a verification needs (no verdict)."""


async def _bounded(response: httpx.Response, limit: int) -> bytes:
    body = bytearray()
    async for chunk in response.aiter_bytes():
        body.extend(chunk)
        if len(body) > limit:
            raise Unavailable(f"{response.request.url.path} answered more than {limit} bytes")
    return bytes(body)


async def _get(
    client: httpx.AsyncClient,
    path: str,
    *,
    limit: int,
    params: Optional[dict] = None,
    headers: Optional[dict] = None,
    timeout: Any = httpx.USE_CLIENT_DEFAULT,
    method: str = "GET",
    content: Optional[bytes] = None,
) -> Tuple[int, bytes, httpx.Headers]:
    """``method path`` on ``client``: the status, the body (at most ``limit`` bytes) and the
    response headers. A transport failure is ``Unavailable``, named by its class only (a request
    may carry a key)."""
    try:
        async with client.stream(
            method, path, params=params, headers=headers, content=content, timeout=timeout
        ) as response:
            return response.status_code, await _bounded(response, limit), response.headers
    except httpx.HTTPError as exc:
        raise Unavailable(f"{method} {path.split('?')[0]} failed ({type(exc).__name__})") from None


@dataclass
class _Timed:
    value: Any
    expires: float


CollateralFetcher = Callable[[bytes], Awaitable[str]]


def pcs_collateral_fetcher(source: str) -> CollateralFetcher:
    """Intel's DCAP collateral for a quote, as dcap-qvl JSON text, from ``source`` (``intel-pcs``,
    ``phala-pccs`` or an https PCCS; ``tdx_verify.resolve_collateral_source``)."""
    from chutes_attest import tdx_verify

    async def fetch(raw: bytes) -> str:
        try:
            collateral = await tdx_verify._fetch_collateral(raw, source)
        except tdx_verify.VerifierUnavailable as exc:
            raise Unavailable(str(exc)) from None
        except Exception as exc:  # dcap-qvl reports every fetch failure as an exception
            raise Unavailable(f"collateral from {source}: {type(exc).__name__}: {exc}") from None
        text = tdx_verify.canonical_collateral_json(collateral)
        if text is None:
            raise Unavailable(f"collateral from {source} has no JSON form")
        return text

    return fetch


def _collateral_key(raw: bytes) -> Optional[str]:
    """What a quote's collateral is cached by: the sha256 of the PCK certificate chain the quote
    carries (dcap-qvl's collateral holds that platform's chain, so two platforms that share an
    FMSPC never share collateral). None when dcap-qvl cannot read the chain: nothing is cached."""
    try:
        import hashlib

        import dcap_qvl  # type: ignore[import-untyped]

        chain = dcap_qvl.Quote.parse(raw).cert_chain_pem_bytes()
        return hashlib.sha256(bytes(chain)).hexdigest() if chain else None
    except Exception:
        return None


def _collateral_lifetime(text: str, now: dt.datetime) -> float:
    """Seconds to keep a collateral: ``COLLATERAL_TTL``, or less when its TCB Info or QE
    Identity is updated sooner."""
    from chutes_attest.inference_evidence.checks import _collateral_next_updates

    updates = _collateral_next_updates(text)
    if not updates:
        return COLLATERAL_TTL
    return max(0.0, min(COLLATERAL_TTL, (min(updates) - now).total_seconds()))


class InferenceSource:
    """Everything the inference-v1 profile fetches, with the caches the module docstring names.

    ``api`` is a client for the evidence origin with no credentials of its own; ``nvidia`` a
    client for NVIDIA's attestation service origin; ``collateral`` fetches Intel's collateral."""

    def __init__(
        self,
        *,
        api: httpx.AsyncClient,
        nvidia: httpx.AsyncClient,
        collateral: CollateralFetcher,
        measurements_file: Optional[MeasurementList] = None,
        own_key: Optional[str] = None,
        monotonic: Callable[[], float] = None,  # type: ignore[assignment]
        clock: Callable[[], dt.datetime] = None,  # type: ignore[assignment]
        max_entries: int = DEFAULT_MAX_ENTRIES,
    ):
        self._api = api
        self._nvidia = nvidia
        self._collateral = collateral
        self._measurements_file = measurements_file
        self._own_key = own_key
        self._monotonic = monotonic or time.monotonic
        self.clock = clock or _now
        self._max_entries = max_entries
        self._measurements: Optional[_Timed] = None
        self._digests: Optional[_Timed] = None
        self._jwks: Optional[_Timed] = None
        self._chutes: "OrderedDict[str, _Timed]" = OrderedDict()
        self._chute_fetches: Dict[str, asyncio.Future] = {}
        self._chute_fetch_slots = asyncio.Semaphore(MAX_CHUTE_FETCHES)
        self._collaterals: "OrderedDict[str, _Timed]" = OrderedDict()
        self._fixed_lock = asyncio.Lock()

    def _fresh(self, timed: Optional[_Timed]) -> bool:
        return timed is not None and self._monotonic() < timed.expires

    def _remember(self, store: OrderedDict, key: Any, value: Any, ttl: float) -> None:
        store[key] = _Timed(value, self._monotonic() + ttl)
        store.move_to_end(key)
        while len(store) > self._max_entries:
            store.popitem(last=False)

    async def measurements(self) -> MeasurementList:
        if self._measurements_file is not None:
            return self._measurements_file
        async with self._fixed_lock:
            if self._fresh(self._measurements):
                return self._measurements.value  # type: ignore[union-attr]
            status, body, _ = await _get(self._api, MEASUREMENTS_PATH, limit=MAX_MEASUREMENTS_BYTES)
            if status != 200:
                raise Unavailable(f"the measurement list answered HTTP {status}")
            try:
                parsed = parse_measurements(body, source="live")
            except InferenceEvidenceError as exc:
                raise Unavailable(f"the measurement list is refused: {exc}") from None
            self._measurements = _Timed(parsed, self._monotonic() + MEASUREMENTS_TTL)
            return parsed

    async def image_digests(self) -> ImageDigests:
        async with self._fixed_lock:
            if self._fresh(self._digests):
                return self._digests.value  # type: ignore[union-attr]
            status, body, _ = await _get(
                self._api, IMAGE_DIGESTS_PATH, params={"limit": 5000}, limit=MAX_IMAGE_DIGESTS_BYTES
            )
            if status != 200:
                raise Unavailable(f"the image digest list answered HTTP {status}")
            try:
                parsed = parse_image_digests(body)
            except InferenceEvidenceError as exc:
                raise Unavailable(f"the image digest list is refused: {exc}") from None
            self._digests = _Timed(parsed, self._monotonic() + IMAGE_DIGESTS_TTL)
            return parsed

    async def chute_evidence(self, chute_id: str):
        """The chute's latest chute-wide answer, ``(ChuteEvidence, nonce, fetched_at)``, or None
        when the API gave none. Fetched anonymously, at most once per
        ``CHUTE_EVIDENCE_INTERVAL`` (or the API's ``Retry-After``), by one background fetch per
        chute that a waiting request's timeout does not cancel; its outcome, an answer or none,
        is kept for that interval."""
        cached = self._chutes.get(chute_id)
        if self._fresh(cached):
            self._chutes.move_to_end(chute_id)
            return cached.value  # type: ignore[union-attr]
        fetch = self._chute_fetches.get(chute_id)
        if fetch is None:
            fetch = asyncio.ensure_future(self._run_chute_fetch(chute_id))
            self._chute_fetches[chute_id] = fetch
        return await asyncio.shield(fetch)

    async def _run_chute_fetch(self, chute_id: str):
        try:
            try:
                async with self._chute_fetch_slots:
                    value, keep = await asyncio.wait_for(
                        self._fetch_chute(chute_id), CHUTE_FETCH_DEADLINE
                    )
            except asyncio.TimeoutError:
                logger.info(
                    "chute evidence for %r: no answer in %s s", chute_id, CHUTE_FETCH_DEADLINE
                )
                value, keep = None, CHUTE_EVIDENCE_INTERVAL
            except Exception as exc:  # never leave waiters without an outcome
                logger.warning("chute evidence for %r: %s", chute_id, type(exc).__name__)
                value, keep = None, CHUTE_EVIDENCE_INTERVAL
            self._remember(self._chutes, chute_id, value, keep)
            return value
        finally:
            self._chute_fetches.pop(chute_id, None)

    async def _fetch_chute(self, chute_id: str):
        """One anonymous chute-wide fetch: ``((ChuteEvidence, nonce, fetched_at) | None, seconds
        to keep it)``."""
        nonce = random_nonce()
        fetched_at = self.clock()
        try:
            status, body, headers = await _get(
                self._api,
                f"/chutes/{quote(chute_id, safe='')}/evidence",
                params={"nonce": nonce, "include_amd": "false"},
                limit=MAX_CHUTE_EVIDENCE_BYTES,
                timeout=CHUTE_FETCH_DEADLINE,
            )
        except Unavailable as exc:
            logger.info("chute evidence for %r: %s", chute_id, exc)
            return None, CHUTE_EVIDENCE_INTERVAL
        if status != 200:
            logger.info("chute evidence for %r: HTTP %s", chute_id, status)
            return None, _retry_after(headers, CHUTE_EVIDENCE_INTERVAL)
        try:
            return (
                parse_chute_evidence(body, chute_id),
                nonce,
                fetched_at,
            ), CHUTE_EVIDENCE_INTERVAL
        except InferenceEvidenceError as exc:
            logger.warning("chute evidence for %r is refused: %s", chute_id, exc)
            return None, CHUTE_EVIDENCE_INTERVAL

    def key_for(self, api_key: Optional[str]) -> Optional[str]:
        return api_key or self._own_key

    async def instance_evidence(
        self, instance_id: str, api_key: Optional[str]
    ) -> Tuple[bytes, str, dt.datetime]:
        """The instance's own evidence (keyed): its bytes, the nonce and the fetch time."""
        key = self.key_for(api_key)
        if key is None:
            raise Unavailable(
                "the chute-wide evidence has no entry for the instance, and its own evidence "
                "route needs an API key (none was given)"
            )
        nonce = random_nonce()
        fetched_at = self.clock()
        status, body, _ = await _get(
            self._api,
            f"/instances/{quote(instance_id, safe='')}/evidence",
            params={"nonce": nonce, "include_amd": "false"},
            headers=_auth(key),
            limit=MAX_EVIDENCE_BYTES,
        )
        if status != 200:
            raise Unavailable(f"the instance's evidence answered HTTP {status}")
        return body, nonce, fetched_at

    async def collateral(self, raw: bytes) -> str:
        key = _collateral_key(raw)
        if key is not None:
            cached = self._collaterals.get(key)
            if self._fresh(cached):
                return cached.value  # type: ignore[union-attr]
        text = await self._collateral(raw)
        if key is not None:
            self._remember(self._collaterals, key, text, _collateral_lifetime(text, self.clock()))
        return text

    async def gpu_answer(self, entries: list, challenge_hex: str) -> nras.GpuAnswer:
        """NVIDIA's answer for these GPU entries under ``challenge_hex``, with a key set that
        names its signing key (fetched after the answer when the cached set does not)."""
        try:
            request = nras.gpu_request(entries, challenge_hex)
        except InferenceEvidenceError:
            # The check refuses the entries itself; it needs no answer to do so.
            return nras.GpuAnswer(b"", None, b"", 0, None, "the GPU evidence is refused")
        try:
            status, body, _ = await _get(
                self._nvidia,
                urlsplit(nras.NRAS_ATTEST_URL).path,
                method="POST",
                content=request,
                headers={"Content-Type": "application/json"},
                limit=nras.MAX_ANSWER_BYTES,
            )
        except Unavailable as exc:
            return nras.GpuAnswer(request, None, b"", 0, None, str(exc))
        answered_at = int(self.clock().timestamp())
        keys = None
        if status == 200:
            keys = await self._keys_for(body)
        return nras.GpuAnswer(request, status, body, answered_at, keys)

    async def _keys_for(self, answer: bytes) -> Optional[nras.GpuKeys]:
        kids = _answer_kids(answer)
        cached = self._jwks.value if self._fresh(self._jwks) else None  # type: ignore[union-attr]
        if cached is not None and kids <= _set_kids(cached):
            return cached
        try:
            status, body, _ = await _get(
                self._nvidia, urlsplit(nras.NRAS_JWKS_URL).path, limit=nras.MAX_KEYS_BYTES
            )
        except Unavailable:
            return cached
        if status != 200:
            return cached
        try:
            keys = nras.parse_gpu_keys(body)
        except InferenceEvidenceError:
            return cached
        self._jwks = _Timed(keys, self._monotonic() + JWKS_TTL)
        return keys


def _auth(api_key: Optional[str]) -> Optional[dict]:
    return {"Authorization": f"Bearer {api_key}"} if api_key else None


def _retry_after(headers: httpx.Headers, default: float) -> float:
    """The answer's ``Retry-After`` in seconds (a number), within ``default`` and
    ``MAX_RETRY_AFTER``; else ``default``."""
    try:
        seconds = float(headers.get("retry-after", ""))
    except ValueError:
        return default
    if not math.isfinite(seconds):
        return default
    return min(max(seconds, default), MAX_RETRY_AFTER)


def _answer_kids(answer: bytes) -> set:
    import base64

    kids = set()
    try:
        value = json.loads(answer)
        tokens = [value[0][1], *value[1].values()]
        for token in tokens:
            header = token.split(".")[0]
            kids.add(json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))["kid"])
    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
        return set()
    return kids


def _set_kids(keys: nras.GpuKeys) -> set:
    return {k.get("kid") for k in keys.document["keys"] if isinstance(k, dict)}


# ---------------------------------------------------------------------- the profiles


@dataclass(frozen=True)
class InferenceSettings:
    gpu: str = "nras"
    require_workload_binding: bool = False
    pin_image_digests: bool = False
    max_age: int = DEFAULT_MAX_AGE
    allow_advisories: bool = False


class InferenceProfile:
    """``inference-v1`` (module docstring)."""

    name = "inference-v1"

    def __init__(self, source: InferenceSource, settings: InferenceSettings):
        if settings.gpu not in GPU_MODES:
            raise ValueError(f"gpu is one of {GPU_MODES}")
        self._source = source
        self._settings = settings

    async def prepare(self, request: VerifyRequest) -> None:
        """Fill the shared caches a verification of ``request`` reads (the measurement list, the
        image digests, the chute's evidence), before the sidecar gives it a permit."""
        await self._source.measurements()
        if self._settings.pin_image_digests:
            await self._source.image_digests()
        await self._source.chute_evidence(request.chute_id)

    async def verify(self, request: VerifyRequest) -> Answer:
        try:
            return await self._verify(request)
        except Unavailable as exc:
            return refusal("unavailable", str(exc), self.name)

    async def _verify(self, request: VerifyRequest) -> Answer:
        source, settings = self._source, self._settings
        measurements = await source.measurements()
        digests = await source.image_digests() if settings.pin_image_digests else None
        evidence: Any
        nonce: str
        asked: Optional[str] = None
        found = await source.chute_evidence(request.chute_id)
        status = "missing"
        if found is not None:
            answer, chute_nonce, fetched_at = found
            status = answer.status(request.instance_id)
            if status == "entry":
                evidence, nonce, asked = (
                    answer.entry(request.instance_id),
                    chute_nonce,
                    request.chute_id,
                )
            elif status in ("failed", "excluded"):
                raise Unavailable(
                    f"the chute's evidence names the instance as {status} (the API could not "
                    "collect its evidence, or left it out)"
                )
        if status != "entry":
            evidence, nonce, fetched_at = await source.instance_evidence(
                request.instance_id, request.api_key
            )
        quote_raw = _quote_of(evidence)
        collateral: Optional[str] = None
        if quote_raw is not None:
            collateral = await source.collateral(quote_raw)
        # Intel's verification runs at the current time; the verdict is dated, and expires, from
        # the time the evidence was fetched.
        at = source.clock()

        def verify(gpu: Optional[nras.GpuAnswer]) -> ie_checks.InferenceVerdict:
            return ie_checks.verify_inference_instance(
                evidence,
                nonce=nonce,
                chute_id=request.chute_id,
                instance_id=request.instance_id,
                e2e_pubkey=request.e2e_pubkey,
                config_id=request.config_id,
                version=request.version,
                measurements=measurements,
                collateral=collateral,
                gpu=gpu,
                at=at,
                now=fetched_at,
                chute_id_asked=asked,
                image_digests=digests,
                require_workload_binding=settings.require_workload_binding,
                max_age=settings.max_age,
                check_gpus=settings.gpu == "nras",
                verify_quote=ie_checks.offline_quote_verifier(
                    allow_advisories=settings.allow_advisories
                ),
            )

        # Every other check first; NVIDIA is asked only about the GPU evidence a verified TD
        # signed (``checks.nvidia_may_be_asked``), then the verdict is computed with its answer.
        verdict = verify(None)
        if settings.gpu == "nras" and ie_checks.nvidia_may_be_asked(verdict):
            challenge = key_binding(nonce, request.e2e_pubkey).hex()
            verdict = verify(await source.gpu_answer(_gpu_entries(evidence), challenge))
        return Answer(
            verified=verdict.admitted,
            code=verdict.code,
            reason=verdict.detail,
            profile=self.name,
            valid_until=verdict.valid_until if verdict.admitted else None,
            verified_at=verdict.verified_at,
            measurement=(
                {"name": verdict.measurement["name"], "version": verdict.measurement["version"]}
                if verdict.measurement
                else None
            ),
            gpu_mode=verdict.gpu_mode if settings.gpu == "nras" else "off",
            layout=verdict.layout,
            gpu=verdict.gpu_attested if verdict.admitted else None,
            workload=verdict.attested_workload,
        )


def _quote_of(evidence: Any) -> Optional[bytes]:
    if isinstance(evidence, Evidence):
        return evidence.quote.raw
    try:
        from chutes_attest.inference_evidence.evidence import parse_evidence

        return parse_evidence(evidence).quote.raw
    except InferenceEvidenceError:
        return None


def _gpu_entries(evidence: Any) -> list:
    if isinstance(evidence, Evidence):
        return list(evidence.gpu_evidence)
    try:
        from chutes_attest.inference_evidence.evidence import parse_evidence

        return list(parse_evidence(evidence).gpu_evidence)
    except InferenceEvidenceError:
        return []


class EvidenceV2Profile:
    """``evidence-v2`` (module docstring): ``e2e_keys.verify_listed_instance`` over the validator
    relay at ``api_base``."""

    name = "evidence-v2"

    def __init__(
        self,
        api_base: str,
        trust: Any,
        *,
        own_key: Optional[str],
        timeout: float,
        clock: Callable[[], dt.datetime] = None,  # type: ignore[assignment]
    ):
        self._api_base = api_base
        self._trust = trust
        self._own_key = own_key
        self._timeout = timeout
        self.clock = clock or _now

    async def verify(self, request: VerifyRequest) -> Answer:
        from chutes_attest import e2e_keys

        key = request.api_key or self._own_key
        if key is None:
            return refusal("unavailable", "the evidence relay needs an API key", self.name)
        try:
            async with e2e_keys.api_client(self._api_base, key, timeout=self._timeout) as client:
                entry, reason = await e2e_keys.verify_listed_instance(
                    client,
                    {"instance_id": request.instance_id, "e2e_pubkey": request.e2e_pubkey},
                    self._trust,
                    chute_id=request.chute_id,
                )
        except e2e_keys.EvidenceV2Disabled as exc:
            return refusal("unavailable", f"evidence v2 disabled: {exc}", self.name)
        except Exception as exc:
            return refusal(
                "unavailable", f"could not verify: {type(exc).__name__}: {exc}", self.name
            )
        if entry is None:
            return refusal(_v2_code(reason), reason, self.name)
        moments = [
            dt.datetime.fromisoformat(entry[name].replace("Z", "+00:00"))
            for name in ("valid_until", "statement_expires_at")
            if isinstance(entry.get(name), str)
        ]
        if not moments:
            return refusal("unavailable", "the verified entry names no validity", self.name)
        return Answer(
            True, "ok", reason, self.name, valid_until=min(moments), verified_at=self.clock()
        )


def _v2_code(reason: str) -> str:
    if "differs" in reason:
        return "key_binding"
    if "another chute" in reason:
        return "workload"
    if "another instance" in reason:
        return "not_listed"
    return "refused"


# ------------------------------------------------------------------------------ the cache


Slot = Tuple[str, str, str, Optional[str], Optional[str], Optional[str]]


@dataclass
class _Entry:
    answer: Answer
    expires: dt.datetime


class Verifier:
    """The sidecar's verdicts (module docstring).

    - An answer is kept per (chute, instance, listed key, config, version, caller): a pass until
      its ``valid_until``, any other answer except ``timeout`` for ``refusal_seconds``. A refusal
      for one listed key never displaces a pass for another. The caller is the SHA-256 of the
      request's API key (none: the requests without one), so an answer reached with one caller's
      key never answers another.
    - One verification per (chute, instance) at a time; concurrent requests for it wait for that
      one and then read the cache.
    - At most ``max_concurrency`` verifications run at once, and at most ``max_pending`` requests
      are in progress (running or waiting); beyond that a request answers ``unavailable``
      ("busy") at once.
    - A request's ``timeout`` covers its waiting and its verification; when it runs out the
      request answers ``timeout`` (not kept: the next request verifies again)."""

    def __init__(
        self,
        profile: Any,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        refusal_seconds: int = DEFAULT_REFUSAL_SECONDS,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
        max_pending: int = DEFAULT_MAX_PENDING,
        only_chute: Optional[str] = None,
        clock: Callable[[], dt.datetime] = _now,
    ):
        if max_entries < 1 or max_concurrency < 1 or max_pending < 1 or timeout <= 0:
            raise ValueError("the sidecar's bounds must be positive")
        self.profile = profile
        self.timeout = timeout
        self.refusal = dt.timedelta(seconds=refusal_seconds)
        self.max_entries = max_entries
        self.max_concurrency = max_concurrency
        self.max_pending = max_pending
        self.only_chute = only_chute
        self._clock = clock
        self._entries: "OrderedDict[Slot, _Entry]" = OrderedDict()
        self._locks: Dict[Tuple[str, str], list] = {}
        self._running = asyncio.Semaphore(max_concurrency)
        self._pending = 0

    @staticmethod
    def _slot(request: VerifyRequest) -> Slot:
        """The cache key: the listing entry and the caller, the sha256 of its API key (None
        without one), so an answer reached with one caller's key never answers another caller.
        The key itself is never kept."""
        caller = (
            hashlib.sha256(request.api_key.encode("utf-8")).hexdigest()
            if request.api_key
            else None
        )
        return (
            request.chute_id,
            request.instance_id,
            request.e2e_pubkey,
            request.config_id,
            request.version,
            caller,
        )

    def _cached(self, slot: Slot) -> Optional[Answer]:
        entry = self._entries.get(slot)
        if entry is None:
            return None
        if self._clock() >= entry.expires:
            del self._entries[slot]
            return None
        self._entries.move_to_end(slot)
        return entry.answer

    def _store(self, slot: Slot, answer: Answer) -> None:
        now = self._clock()
        if answer.verified and answer.valid_until is not None:
            expires = answer.valid_until
        else:
            expires = now + self.refusal
        self._entries[slot] = _Entry(answer, expires)
        self._entries.move_to_end(slot)
        for key in [k for k, v in self._entries.items() if now >= v.expires]:
            del self._entries[key]
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)

    async def verify(self, request: VerifyRequest) -> Tuple[Answer, bool]:
        """The answer for ``request`` and whether it came from the cache."""
        name = self.profile.name
        if self.only_chute is not None and request.chute_id != self.only_chute:
            return refusal(
                "not_served", "this sidecar answers only for its --chute-id", name
            ), False
        slot = self._slot(request)
        cached = self._cached(slot)
        if cached is not None:
            return cached, True
        if self._pending >= self.max_pending:
            return refusal("unavailable", "the sidecar is busy; retry later", name), False
        self._pending += 1
        instance = (request.chute_id, request.instance_id)
        holder = self._locks.setdefault(instance, [asyncio.Lock(), 0])
        holder[1] += 1
        try:
            return await asyncio.wait_for(self._verify_slot(holder[0], slot, request), self.timeout)
        except asyncio.TimeoutError:
            return refusal("timeout", f"no answer within {self.timeout:g} s", name), False
        finally:
            self._pending -= 1
            holder[1] -= 1
            if holder[1] == 0:
                self._locks.pop(instance, None)

    async def _verify_slot(
        self, lock: asyncio.Lock, slot: Slot, request: VerifyRequest
    ) -> Tuple[Answer, bool]:
        async with lock:
            cached = self._cached(slot)
            if cached is not None:
                return cached, True
            prepare = getattr(self.profile, "prepare", None)
            if prepare is not None:
                # Waiting on shared fetches (a chute's evidence, the measurement list) holds no
                # verification permit.
                try:
                    await prepare(request)
                except Exception:  # verify() reports what is missing
                    pass
            async with self._running:
                try:
                    answer = await self.profile.verify(request)
                except Exception as exc:  # a verification never takes the sidecar down
                    logger.exception("verification of %r failed", request.instance_id)
                    answer = refusal(
                        "unavailable", f"could not verify: {type(exc).__name__}", self.profile.name
                    )
            self._store(slot, answer)
            logger.info(
                "chute %r instance %r: %s (%s)",
                request.chute_id,
                request.instance_id,
                answer.code,
                "verified" if answer.verified else "not verified",
            )
            return answer, False


# ----------------------------------------------------------------------- the HTTP surface


_REASONS = {200: "OK", 400: "Bad Request", 404: "Not Found", 405: "Method Not Allowed"}


def _response(status: int, body: dict) -> bytes:
    payload = json.dumps(body, sort_keys=True).encode()
    return (
        f"HTTP/1.1 {status} {_REASONS.get(status, 'Error')}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(payload)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode() + payload


def _error(status: int, code: str, reason: str, profile: str) -> bytes:
    return _response(status, refusal(code, reason, profile).body())


class BadRequest(ValueError):
    pass


def parse_query(query: str) -> Dict[str, str]:
    """``a=b&c=d`` percent-decoded (``+`` stays ``+``); a name given twice, a name without
    ``=``, an undecodable or oversize value is ``BadRequest``."""
    out: Dict[str, str] = {}
    if not query:
        return out
    for part in query.split("&"):
        if "=" not in part:
            raise BadRequest("a query parameter has no value")
        name, _, value = part.partition("=")
        try:
            name, value = unquote(name, errors="strict"), unquote(value, errors="strict")
        except UnicodeDecodeError:
            raise BadRequest("a query parameter is not UTF-8") from None
        if name in out:
            raise BadRequest(f"query parameter {name[:32]!r} is given twice")
        if len(value) > MAX_QUERY_VALUE:
            raise BadRequest(f"query parameter {name[:32]!r} is too long")
        out[name] = value
    return out


VERIFY_PARAMS = ("chute_id", "instance_id", "e2e_pubkey", "config_id", "version")


def verify_request(query: Dict[str, str], authorization: Optional[str]) -> VerifyRequest:
    """A ``/v1/verify`` request from its query and ``Authorization`` header; ``BadRequest`` for
    anything malformed."""
    unknown = sorted(set(query) - set(VERIFY_PARAMS))
    if unknown:
        raise BadRequest(f"unknown query parameter {unknown[0][:32]!r}")
    chute_id, instance_id = query.get("chute_id"), query.get("instance_id")
    if not chute_id or not CHUTE_ID.fullmatch(chute_id):
        raise BadRequest("chute_id is not a chute id")
    if not instance_id or not INSTANCE_ID.fullmatch(instance_id):
        raise BadRequest("instance_id is not an instance id")
    key = query.get("e2e_pubkey")
    try:
        e2e_public_key(key)
    except InferenceEvidenceError:
        raise BadRequest("e2e_pubkey is not the canonical base64 of an ML-KEM-768 key") from None
    config_id = query.get("config_id") or None
    if config_id is not None and not _CONFIG_ID.fullmatch(config_id):
        raise BadRequest("config_id is not a launch config id")
    version = query.get("version") or None
    if version is not None and not _VERSION_VALUE.fullmatch(version):
        raise BadRequest("version is not a version")
    api_key = None
    if authorization is not None:
        scheme, _, token = authorization.strip().partition(" ")
        if scheme.lower() != "bearer" or not _API_KEY.fullmatch(token.strip()):
            raise BadRequest("the Authorization header is not one bearer token")
        api_key = token.strip()
    return VerifyRequest(chute_id, instance_id, key, config_id, version, api_key)  # type: ignore[arg-type]


def _headers(lines: list) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in lines:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep or not name or name != name.strip():
            raise BadRequest("a header line is malformed")
        name = name.lower()
        if name in out:
            raise BadRequest(f"header {name[:32]!r} is given twice")
        out[name] = value.strip()
    return out


async def handle(verifier: Verifier, health: Callable[[], dict], reader, writer) -> None:
    """One request on the socket (module docstring)."""
    profile = verifier.profile.name
    try:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEAD_TIMEOUT)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            writer.write(
                _error(
                    400, "bad_request", "malformed, oversize or incomplete request head", profile
                )
            )
            return
        try:
            text = head.decode("ascii")
            lines = text[:-4].split("\r\n")
            method, target, version = lines[0].split(" ")
            if not version.startswith("HTTP/1."):
                raise BadRequest("not HTTP/1.x")
            headers = _headers(lines[1:])
            if (
                headers.get("content-length", "0") not in ("", "0")
                or "transfer-encoding" in headers
            ):
                raise BadRequest("a request has no body")
            parts = urlsplit(target)
        except (UnicodeDecodeError, ValueError):
            writer.write(_error(400, "bad_request", "malformed request head", profile))
            return
        if method != "GET":
            writer.write(_error(405, "method_not_allowed", "GET only", profile))
            return
        if parts.path == "/v1/health":
            writer.write(_response(200, health()))
            return
        if parts.path != "/v1/verify":
            writer.write(_error(404, "not_found", "not found", profile))
            return
        try:
            request = verify_request(parse_query(parts.query), headers.get("authorization"))
        except BadRequest as exc:
            writer.write(_error(400, "bad_request", str(exc), profile))
            return
        answer, cached = await verifier.verify(request)
        writer.write(_response(200, answer.body(cached=cached)))
    finally:
        try:
            await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()


async def serve(
    verifier: Verifier,
    health: Callable[[], dict],
    socket_path: str,
    *,
    mode: int = DEFAULT_SOCKET_MODE,
) -> asyncio.AbstractServer:
    """Start the sidecar on ``socket_path`` (a stale socket file is replaced; any other file there
    is refused) and set the socket's mode. The socket is bound under a process umask derived from
    ``mode``, restored right after: call it at start-up, before other threads create files."""
    path = Path(socket_path)
    if path.exists() or path.is_symlink():
        if not stat.S_ISSOCK(path.lstat().st_mode):
            raise ValueError(f"{socket_path} exists and is not a socket")
        path.unlink()
    # The socket is created with at most ``mode`` (no window with a wider one), then set to it.
    previous = os.umask(0o777 & ~mode)
    try:
        server = await asyncio.start_unix_server(
            lambda reader, writer: handle(verifier, health, reader, writer),
            path=str(path),
            limit=MAX_REQUEST_HEAD,
        )
    finally:
        os.umask(previous)
    os.chmod(path, mode)
    return server


def health_document(verifier: Verifier, settings: Dict[str, Any]) -> Callable[[], dict]:
    """``/v1/health``'s body: the API, the profile, the bounds and the settings a client needs."""

    def document() -> dict:
        return {
            "api": API_VERSION,
            "status": "ok",
            "chutes_attest": __version__,
            "profile": verifier.profile.name,
            "timeout_seconds": verifier.timeout,
            "refusal_seconds": int(verifier.refusal.total_seconds()),
            "max_concurrency": verifier.max_concurrency,
            "max_pending": verifier.max_pending,
            "chute_id": verifier.only_chute,
            "codes": list(CODES),
            **settings,
        }

    return document
