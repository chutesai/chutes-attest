"""An inference instance's evidence document (``TeeInstanceEvidence``) and its signed attested
body.

``GET /instances/{instance_id}/evidence?nonce=<64 hex>`` answers, and each entry of
``GET /chutes/{chute_id}/evidence?nonce=`` is::

    {"tee_type": "tdx", "quote": b64 TDX quote, "gpu_evidence": [per-GPU objects],
     "gpu_evidence_raw": JSON text | null, "nvswitch_evidence_raw": JSON text | null,
     "workload": {"image_digest", "chute_id", "config_id"} | null,
     "instance_id": str | null, "certificate": b64 DER, "signature": b64 | null,
     "attested_body": b64 | null}

- ``quote``: the TD's quote. REPORTDATA[32:64] is the sha256 of the certificate's DER
  SubjectPublicKeyInfo; REPORTDATA[0:32] is the key binding ``n`` before VM image 1.6.0, and from
  1.6.0 a value bound to ``n``, the workload and the GPU and NVSwitch evidence
  (``report_data``).
- ``gpu_evidence``: one object per GPU (``certificate``, ``evidence``, ``arch``).
  ``gpu_evidence_raw``: the same evidence as the TD returned it, the JSON text a bound quote
  hashes; when present, it must parse to exactly ``gpu_evidence``. ``nvswitch_evidence_raw``:
  the NVSwitch evidence text (``[]`` on a host without NVSwitches), present from 1.6.0.
- ``workload``: present from 1.6.0, the chute, launch config and image digest the quote binds.
- ``certificate``: the TD's attestation service certificate; ``signature`` is
  RSA-PKCS1v15-SHA256 over ``attested_body`` by its key.
- ``attested_body``: the exact bytes the signature covers, the attestation service's answer as
  the instance returned it::

      {"evidence": {"quote" | "tdx_quote": b64, "gpu_evidence" | "nvtrust_evidence": JSON text,
                    "nvswitch_evidence": JSON text?, "workload": {...}?},
       "nonce": the caller's nonce}

  VM images name the quote ``tdx_quote`` (up to 1.4.x) or ``quote`` (from 1.5.0), and the GPU
  evidence ``nvtrust_evidence`` (before 1.6.0) or ``gpu_evidence`` (from 1.6.0). Exactly one name
  of each pair is read; a body naming both, or neither, is refused.
- ``tee_type``: ``"tdx"`` (or absent). Any other value, such as an AMD SEV-SNP report, is refused:
  this profile reads Intel TDX evidence only, so request evidence with ``include_amd=false``.

``parse_evidence`` keeps every field's bytes and reads the quote with ``parse_tdx_quote``: a TDX
quote v4, or a v5 quote whose body descriptor names a TD 1.0 or TD 1.5 report. Parsing is not
verification: Intel's signature and the TDX policy are check I3's, which admits only a quote whose
verified report is a TD 1.0 report (v4, or v5 with a TD 1.0 body).
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Optional, Tuple

from chutes_attest.inference_evidence.common import (
    INSTANCE_ID,
    InferenceEvidenceError,
    b64decode_strict,
    load_json,
)

MAX_EVIDENCE_BYTES = 8 * 1024 * 1024
MAX_ATTESTED_BODY_BYTES = 8 * 1024 * 1024
MAX_GPUS = 64
MAX_WORKLOAD_ID = 128
TDX_QUOTE_VERSIONS = (4, 5)
TDX_TEE_TYPE = 0x81
EVIDENCE_TEE_TYPES = ("tdx",)
# The attested body's names for its quote and its GPU evidence (module docstring).
ATTESTED_QUOTE_FIELDS = ("tdx_quote", "quote")
ATTESTED_GPU_FIELDS = ("nvtrust_evidence", "gpu_evidence")
IMAGE_DIGEST = re.compile(r"sha256:([0-9a-f]{64})")
_HEADER = 48
_TD10_REPORT = 584
# v5's body descriptor (type u16, size u32) and the report sizes per type: TD 1.0, TD 1.5.
_V5_DESCRIPTOR = 6
_V5_BODIES = {2: 584, 3: 648}
_DEBUG_BIT = 0


class EvidenceError(InferenceEvidenceError):
    code = "evidence_refused"


@dataclass(frozen=True)
class TdxQuote:
    """The fields of a TDX quote the checks read (upper-case hex)."""

    raw: bytes
    version: int
    mrtd: str
    rtmr0: str
    rtmr1: str
    rtmr2: str
    rtmr3: str
    report_data: bytes  # 64 bytes
    td_attributes: bytes  # 8 bytes, memory order

    @property
    def rtmrs(self) -> Tuple[str, str, str, str]:
        return (self.rtmr0, self.rtmr1, self.rtmr2, self.rtmr3)

    @property
    def debug(self) -> bool:
        return bool(int.from_bytes(self.td_attributes, "little") & (1 << _DEBUG_BIT))

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()


def parse_tdx_quote(raw: bytes) -> TdxQuote:
    """A TDX quote's fields; ``EvidenceError`` (code ``quote_refused``) when it is not one: a
    non-TDX quote, a version other than 4 or 5, a v5 body that is not a TD report, a truncated body
    or signature section."""

    def refuse(message: str) -> EvidenceError:
        return EvidenceError(message, code="quote_refused")

    if len(raw) < _HEADER:
        raise refuse(f"the quote is {len(raw)} bytes, shorter than a quote header")
    version, att_key_type, tee_type = struct.unpack_from("<HHI", raw, 0)
    if tee_type != TDX_TEE_TYPE:
        raise refuse(f"not a TDX quote (tee_type 0x{tee_type:08x})")
    if version not in TDX_QUOTE_VERSIONS:
        raise refuse(f"TDX quote version {version} (only v4 and v5 are read)")
    if att_key_type not in (2, 3):
        raise refuse(f"unexpected attestation key type {att_key_type}")
    if version == 4:
        start, size = _HEADER, _TD10_REPORT
    else:
        if len(raw) < _HEADER + _V5_DESCRIPTOR:
            raise refuse(f"the TDX quote v5 body descriptor is truncated ({len(raw)} bytes)")
        body_type, size = struct.unpack_from("<HI", raw, _HEADER)
        if _V5_BODIES.get(body_type) != size:
            raise refuse(
                f"the TDX quote v5 body is type {body_type} of {size} bytes, not a TD report"
            )
        start = _HEADER + _V5_DESCRIPTOR
    end = start + size
    if len(raw) < end + 4:
        raise refuse(f"the TDX quote v{version} body is truncated ({len(raw)} bytes)")
    (signature_length,) = struct.unpack_from("<I", raw, end)
    if signature_length == 0 or signature_length > len(raw) - end - 4:
        raise refuse(f"the TDX quote v{version} signature section is empty or truncated")
    td = bytes(raw[start : start + _TD10_REPORT])
    return TdxQuote(
        raw=bytes(raw),
        version=version,
        mrtd=td[136:184].hex().upper(),
        rtmr0=td[328:376].hex().upper(),
        rtmr1=td[376:424].hex().upper(),
        rtmr2=td[424:472].hex().upper(),
        rtmr3=td[472:520].hex().upper(),
        report_data=td[520:584],
        td_attributes=td[120:128],
    )


@dataclass(frozen=True)
class Workload:
    """The chute, launch config and image a 1.6.0+ quote binds (``TeeWorkload``)."""

    image_digest: str  # "sha256:<64 hex>"
    chute_id: str
    config_id: str

    @property
    def image_digest_bytes(self) -> bytes:
        match = IMAGE_DIGEST.fullmatch(self.image_digest)
        if match is None:  # parse_workload refuses it; a Workload built directly may not
            raise EvidenceError(
                "the workload's image_digest is not sha256:<64 hex>", code="workload_refused"
            )
        return bytes.fromhex(match.group(1))

    def record(self) -> dict:
        return {
            "image_digest": self.image_digest,
            "chute_id": self.chute_id,
            "config_id": self.config_id,
        }


def parse_workload(value: Any, what: str) -> Workload:
    """A workload object: ``image_digest`` (``sha256:`` and 64 lowercase hex), ``chute_id`` and
    ``config_id`` (text of 1..128 characters). Other members are ignored (the quote binds these
    three only). Raises ``EvidenceError`` (code ``workload_refused``)."""
    if not isinstance(value, Mapping):
        raise EvidenceError(f"{what} is not an object", code="workload_refused")
    digest, chute_id, config_id = (
        value.get("image_digest"),
        value.get("chute_id"),
        value.get("config_id"),
    )
    if not isinstance(digest, str) or not IMAGE_DIGEST.fullmatch(digest):
        raise EvidenceError(f"{what}: image_digest is not sha256:<64 hex>", code="workload_refused")
    for name, item in (("chute_id", chute_id), ("config_id", config_id)):
        if not isinstance(item, str) or not 1 <= len(item) <= MAX_WORKLOAD_ID:
            raise EvidenceError(
                f"{what}: {name} is not text of 1..{MAX_WORKLOAD_ID} characters",
                code="workload_refused",
            )
        # Hashed as UTF-8 by the bound layout.
        _utf8(item, f"{what}: {name}", "workload_refused")
    return Workload(digest, chute_id, config_id)


@dataclass(frozen=True)
class AttestedBody:
    """What the signed attestation-service answer says: its quote's bytes and the name it came
    under, its GPU evidence text and parsed value and the name it came under, its NVSwitch
    evidence text (None when it carries none), its workload (None when it carries none) and the
    nonce it names (None when it names none)."""

    quote: bytes
    quote_field: str
    gpu_text: str
    gpu_evidence: Any
    gpu_field: str
    nvswitch_text: Optional[str]
    workload: Optional[Workload]
    nonce: Optional[str]


@dataclass(frozen=True)
class Evidence:
    """A parsed evidence document (module docstring). ``sha256`` is the sha256 of the document's
    exact bytes; for an entry of the chute-wide answer, whose own bytes are part of that answer,
    the sha256 of the entry's canonical JSON (sorted keys, no whitespace)."""

    quote: TdxQuote
    gpu_evidence: Tuple[Mapping, ...]
    gpu_evidence_raw: Optional[str]
    nvswitch_evidence_raw: Optional[str]
    workload: Optional[Workload]
    instance_id: Optional[str]
    certificate: bytes  # DER
    signature: Optional[bytes]
    attested_body: Optional[bytes]
    sha256: str
    tee_type: Optional[str] = None


def _optional_b64(value: Any, what: str) -> Optional[bytes]:
    return None if value is None else b64decode_strict(value, what, EvidenceError)


def _optional_text(value: Any, what: str) -> Optional[str]:
    if value is not None:
        _utf8(value, what)
    return value


def _utf8(value: Any, what: str, code: Optional[str] = None) -> bytes:
    """``value``'s UTF-8 bytes: the evidence texts are hashed as UTF-8, so text that has none (a
    lone surrogate) is refused."""
    if not isinstance(value, str):
        raise EvidenceError(f"{what} is not text", code=code)
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        raise EvidenceError(f"{what} is not UTF-8 text", code=code) from None


def parse_evidence(body: bytes) -> Evidence:
    """A per-instance evidence answer (module docstring). Raises ``EvidenceError``."""
    value = load_json(body, "the evidence document", MAX_EVIDENCE_BYTES, EvidenceError)
    return evidence_from_value(value, hashlib.sha256(bytes(body)).hexdigest())


def evidence_from_value(value: Any, sha256: str) -> Evidence:
    """An evidence document already read as JSON (``parse_evidence``; an entry of the chute-wide
    answer), with the digest the caller names it by. Raises ``EvidenceError``."""
    if not isinstance(value, dict):
        raise EvidenceError("the evidence document is not an object")
    tee_type = value.get("tee_type")
    if tee_type is not None and tee_type not in EVIDENCE_TEE_TYPES:
        raise EvidenceError(
            f"evidence for tee_type {str(tee_type)[:40]!r} is not read (Intel TDX only)",
            code="tee_type_refused",
        )
    quote = parse_tdx_quote(
        b64decode_strict(value.get("quote"), "the evidence quote", EvidenceError)
    )
    gpus = value.get("gpu_evidence")
    if not isinstance(gpus, list) or len(gpus) > MAX_GPUS:
        raise EvidenceError(f"gpu_evidence is not a list of at most {MAX_GPUS} entries")
    if not all(isinstance(item, dict) for item in gpus):
        raise EvidenceError("a gpu_evidence entry is not an object")
    gpu_raw = _optional_text(value.get("gpu_evidence_raw"), "gpu_evidence_raw")
    if gpu_raw is not None:
        parsed = load_json(
            _utf8(gpu_raw, "gpu_evidence_raw"),
            "gpu_evidence_raw",
            MAX_EVIDENCE_BYTES,
            EvidenceError,
        )
        if parsed != gpus:
            raise EvidenceError("gpu_evidence is not gpu_evidence_raw parsed")
    nvswitch_raw = _optional_text(value.get("nvswitch_evidence_raw"), "nvswitch_evidence_raw")
    workload = value.get("workload")
    if workload is not None:
        workload = parse_workload(workload, "the evidence's workload")
    instance_id = value.get("instance_id")
    if instance_id is not None and not (
        isinstance(instance_id, str) and INSTANCE_ID.fullmatch(instance_id)
    ):
        raise EvidenceError("the evidence's instance_id is not an instance id")
    certificate = b64decode_strict(
        value.get("certificate"), "the evidence certificate", EvidenceError
    )
    signature = _optional_b64(value.get("signature"), "the evidence signature")
    attested = _optional_b64(value.get("attested_body"), "the evidence attested_body")
    if (signature is None) != (attested is None):
        raise EvidenceError("signature and attested_body come together or not at all")
    return Evidence(
        quote=quote,
        gpu_evidence=tuple(gpus),
        gpu_evidence_raw=gpu_raw,
        nvswitch_evidence_raw=nvswitch_raw,
        workload=workload,
        instance_id=instance_id,
        certificate=certificate,
        signature=signature,
        attested_body=attested,
        sha256=sha256,
        tee_type=tee_type,
    )


def _one_of(inner: dict, names: Tuple[str, ...], what: str) -> str:
    named = [name for name in names if name in inner]
    if len(named) != 1:
        raise EvidenceError(
            f"the attested body names its {what} as both {names[0]} and {names[1]}"
            if named
            else f"the attested body names no {what} ({names[0]} or {names[1]})",
            code="attested_body_refused",
        )
    return named[0]


def parse_attested_body(data: bytes) -> AttestedBody:
    """The signed attestation-service answer (module docstring). Raises ``EvidenceError`` (code
    ``attested_body_refused``)."""

    def refuse(message: str) -> EvidenceError:
        return EvidenceError(message, code="attested_body_refused")

    try:
        value = load_json(data, "the attested body", MAX_ATTESTED_BODY_BYTES, EvidenceError)
    except EvidenceError as exc:
        raise refuse(str(exc)) from None
    inner = value.get("evidence") if isinstance(value, dict) else None
    if not isinstance(inner, dict):
        raise refuse("the attested body has no evidence object")
    quote_field = _one_of(inner, ATTESTED_QUOTE_FIELDS, "quote")
    try:
        quote = b64decode_strict(
            inner[quote_field], f"the attested quote ({quote_field})", EvidenceError
        )
    except EvidenceError as exc:
        raise refuse(str(exc)) from None
    gpu_field = _one_of(inner, ATTESTED_GPU_FIELDS, "GPU evidence")
    text = inner[gpu_field]
    encoded = _utf8(text, f"the attested body's {gpu_field}", "attested_body_refused")
    try:
        gpus = load_json(encoded, gpu_field, MAX_ATTESTED_BODY_BYTES, EvidenceError)
    except EvidenceError as exc:
        raise refuse(str(exc)) from None
    switches = inner.get("nvswitch_evidence")
    if switches is not None:
        _utf8(switches, "the attested body's nvswitch_evidence", "attested_body_refused")
    workload = inner.get("workload")
    if workload is not None:
        try:
            workload = parse_workload(workload, "the attested body's workload")
        except EvidenceError as exc:
            raise refuse(str(exc)) from None
    nonce = value.get("nonce")
    if nonce is not None and not isinstance(nonce, str):
        raise refuse("the attested body's nonce is not text")
    return AttestedBody(
        quote=quote,
        quote_field=quote_field,
        gpu_text=text,
        gpu_evidence=gpus,
        gpu_field=gpu_field,
        nvswitch_text=switches,
        workload=workload,
        nonce=nonce,
    )


def nvswitch_entries(text: Optional[str]) -> Optional[list]:
    """The NVSwitch evidence text as a JSON list, or None when it is absent, not JSON or not a
    list."""
    if text is None:
        return None
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, list) else None
