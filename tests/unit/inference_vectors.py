"""The recorded inference-evidence vectors (``tests/assets/inference``) and a ``verify`` that runs
``checks.verify_inference_instance`` on them offline, with one input changed at a time."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import gzip
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

from chutes_attest.inference_evidence import checks, chute_evidence, measurements, nras
from chutes_attest.inference_evidence.common import key_binding

ASSETS = Path(__file__).resolve().parents[1] / "assets" / "inference"
CASES = ("h200-1.5.0", "h200-1.6.0", "pro6000-1.5.0-one-gpu")
# Stands in for the listed key of a case recorded without its listing (README): the cases'
# ``gpu_challenge`` is the key binding that key gives.
PLACEHOLDER_KEY = base64.b64encode(b"\x5a" * 1184).decode()
OTHER_KEY = base64.b64encode(b"\xee" * 1184).decode()
# Offsets in a TDX quote v4: the TD report starts after the 48-byte header.
TD_ATTRIBUTES = 48 + 120
MRTD = 48 + 136
REPORT_DATA = 48 + 520


def iso(value: str) -> dt.datetime:
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


@dataclass
class Case:
    name: str
    meta: dict
    answer: dict  # the chute-wide answer, parsed
    collateral: str
    nras_answer: bytes
    jwks: bytes
    key: str  # the listed key (PLACEHOLDER_KEY without a listing)

    @property
    def chute_id(self) -> str:
        return self.meta["chute_id"]

    @property
    def instance_id(self) -> str:
        return self.meta["instance_id"]

    @property
    def nonce(self) -> str:
        return self.meta["nonce"]

    @property
    def at(self) -> dt.datetime:
        return iso(self.meta["evidence_at"])

    @property
    def n(self) -> bytes:
        if "gpu_challenge" in self.meta:
            return bytes.fromhex(self.meta["gpu_challenge"])
        return key_binding(self.nonce, self.key)

    def entry(self) -> dict:
        """A copy of the instance's entry in the chute-wide answer."""
        (value,) = [e for e in self.answer["evidence"] if e["instance_id"] == self.instance_id]
        return copy.deepcopy(value)


def load(name: str) -> Case:
    folder = ASSETS / name
    meta = json.loads((folder / "case.json").read_text())
    answer = json.loads(gzip.decompress((folder / "chute-evidence.json.gz").read_bytes()))
    key = PLACEHOLDER_KEY
    if meta["listing"]:
        listing = json.loads((folder / "listing.json").read_text())
        (key,) = [
            i["e2e_pubkey"] for i in listing["instances"] if i["instance_id"] == meta["instance_id"]
        ]
    return Case(
        name=name,
        meta=meta,
        answer=answer,
        collateral=(folder / "collateral.json").read_text(),
        nras_answer=(folder / "nras-answer.json").read_bytes(),
        jwks=(folder / "nras-jwks.json").read_bytes(),
        key=key,
    )


def measurement_list(change: Optional[Callable[[list], None]] = None, *, source: str = "live"):
    rows = json.loads((ASSETS / "tdx-measurements.json").read_bytes())
    if change is None:
        return measurements.parse_measurements(
            (ASSETS / "tdx-measurements.json").read_bytes(), source=source
        )
    change(rows)
    return measurements.parse_measurements(json.dumps(rows).encode(), source=source)


def image_digests():
    return measurements.parse_image_digests((ASSETS / "image-digests.json").read_bytes())


def patch_key_binding(monkeypatch, case: Case) -> None:
    """For a case recorded without its listing: the placeholder key binds the recorded ``n``;
    every other key binds what ``common.key_binding`` computes."""
    if case.meta["listing"]:
        return

    def binding(nonce: str, e2e_pubkey: str) -> bytes:
        if e2e_pubkey == PLACEHOLDER_KEY and nonce == case.nonce:
            return case.n
        return key_binding(nonce, e2e_pubkey)

    monkeypatch.setattr(checks, "key_binding", binding)


def gpu_answer(case: Case, entry: Optional[dict] = None, **changes: Any) -> nras.GpuAnswer:
    """NVIDIA's recorded answer to the recorded request (the original entry's GPUs under ``n``)."""
    original = case.entry()
    request = nras.gpu_request(original["gpu_evidence"], case.n.hex())
    assert hashlib.sha256(request).hexdigest() == case.meta["nras_request_sha256"]
    fields = dict(
        request=request,
        status=200,
        body=case.nras_answer,
        answered_at=int(iso(case.meta["nras_answered_at"]).timestamp()),
        keys=nras.parse_gpu_keys(case.jwks),
    )
    fields.update(changes)
    return nras.GpuAnswer(**fields)


def verify(case: Case, *, entry: Optional[dict] = None, as_bytes: bool = False, **overrides: Any):
    """``verify_inference_instance`` on the case, every input as recorded unless overridden;
    ``entry`` a changed copy of the instance's entry; ``as_bytes`` passes it as a per-instance
    answer instead of a chute-wide entry."""
    entry = entry if entry is not None else case.entry()
    if as_bytes:
        evidence: Any = json.dumps(entry).encode()
        asked = None
    else:
        body = json.dumps(
            {"evidence": [entry], "failed_instance_ids": [], "excluded_instance_ids": []}
        ).encode()
        evidence = chute_evidence.parse_chute_evidence(body, case.chute_id).entry(
            entry.get("instance_id") or case.instance_id
        )
        asked = case.chute_id
    kwargs: dict = dict(
        nonce=case.nonce,
        chute_id=case.chute_id,
        instance_id=case.instance_id,
        e2e_pubkey=case.key,
        config_id=case.meta.get("config_id"),
        version=case.meta.get("version"),
        measurements=measurement_list(),
        collateral=case.collateral,
        gpu=gpu_answer(case),
        at=case.at,
        chute_id_asked=asked,
    )
    kwargs.update(overrides)
    return checks.verify_inference_instance(evidence, **kwargs)


def flip_quote(entry: dict, offset: int, *, mask: int = 0x01) -> dict:
    """The entry with one byte of its outer quote flipped."""
    raw = bytearray(base64.b64decode(entry["quote"]))
    raw[offset] ^= mask
    entry["quote"] = base64.b64encode(bytes(raw)).decode()
    return entry


def results(verdict) -> dict:
    return {id: verdict.checks[id].result for id in checks.CHECKS}
