"""What every module of the inference-evidence profile shares: the refusal type, strict JSON and
base64 readers, the identifier forms, the evidence nonce and the key binding.

The key binding is the value an inference instance's quote and GPU evidence are challenged with:
``n = sha256(nonce + e2e_pubkey)``, over the 64-character hex nonce the caller sent and the
instance's base64 ML-KEM-768 public key exactly as ``GET /e2e/instances/{chute_id}`` lists it,
concatenated as text (the instance computes the same value before it asks its TD for evidence).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import secrets
from typing import Any, Type

# ML-KEM-768 public key size (FIPS 203).
MLKEM768_PUBLIC_KEY_BYTES = 1184
# The evidence routes take exactly 64 hex characters (32 bytes); this package sends lower case.
NONCE_HEX = re.compile(r"[0-9a-f]{64}")
# Chute and instance ids as they may appear in a URL path or a header (the API's are UUIDs).
INSTANCE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}")
CHUTE_ID = INSTANCE_ID


class InferenceEvidenceError(ValueError):
    """Bytes this profile refuses: a malformed evidence document, chute-wide answer, measurement
    list, image-digest list, NVIDIA answer or key. ``code`` names the refusal; the message never
    carries key material."""

    code = "evidence_refused"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _unique_object(pairs: list) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key[:64]!r}")
        out[key] = value
    return out


def load_json(body: Any, what: str, max_bytes: int, error: Type[InferenceEvidenceError]) -> Any:
    """``body`` as strict JSON: at most ``max_bytes``, UTF-8, no duplicate object key (two parsers
    could read different members), no NaN or Infinity. Anything else raises ``error``."""
    if not isinstance(body, (bytes, bytearray)):
        raise error(f"{what}: bytes required, got {type(body).__name__}")
    if len(body) > max_bytes:
        raise error(
            f"{what}: {len(body)} bytes is over the {max_bytes}-byte bound", code="too_large"
        )
    try:
        text = bytes(body).decode("utf-8")
        return json.loads(text, object_pairs_hook=_unique_object, parse_constant=_refuse_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise error(f"{what}: not strict JSON ({type(exc).__name__}: {str(exc)[:120]})") from None


def b64decode_strict(
    value: Any, what: str, error: Type[InferenceEvidenceError], *, canonical: bool = False
) -> bytes:
    """Standard base64 with padding and no other character. ``canonical``: also the one encoding
    of its bytes (a string that is hashed as text, such as an instance's ``e2e_pubkey``)."""
    if not isinstance(value, str) or not value.isascii():
        raise error(f"{what}: base64 text required")
    try:
        data = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise error(f"{what}: not standard base64") from None
    if canonical and base64.b64encode(data).decode("ascii") != value:
        raise error(f"{what}: not the canonical base64 of its bytes")
    return data


def e2e_public_key(value: Any) -> bytes:
    """The 1,184 bytes of an instance's listed ML-KEM-768 public key, given as the canonical
    base64 text the listing carries. Raises ``InferenceEvidenceError`` (code ``key_refused``)."""
    try:
        key = b64decode_strict(value, "the E2E public key", InferenceEvidenceError, canonical=True)
    except InferenceEvidenceError as exc:
        raise InferenceEvidenceError(str(exc), code="key_refused") from None
    if len(key) != MLKEM768_PUBLIC_KEY_BYTES:
        raise InferenceEvidenceError(
            f"the E2E public key is {len(key)} bytes, not an ML-KEM-768 public key "
            f"({MLKEM768_PUBLIC_KEY_BYTES})",
            code="key_refused",
        )
    return key


def check_nonce(value: Any) -> str:
    """``value`` if it is a nonce of the form this package sends (64 lowercase hex characters)."""
    if not isinstance(value, str) or not NONCE_HEX.fullmatch(value):
        raise InferenceEvidenceError(
            "an evidence nonce is 64 lowercase hex characters", code="nonce_refused"
        )
    return value


def random_nonce() -> str:
    """A fresh evidence nonce: 32 random bytes, lowercase hex."""
    return secrets.token_hex(32)


def key_binding(nonce: str, e2e_pubkey_b64: str) -> bytes:
    """``n = sha256(nonce + e2e_pubkey)`` over the text the instance hashes: the nonce as sent and
    the key exactly as listed (32 bytes). Before VM image 1.6.0 it is REPORTDATA[0:32] itself;
    from 1.6.0 it is the first input of the bound value (``report_data``). Either way it is the
    nonce the instance's GPU and NVSwitch evidence answer."""
    if not isinstance(nonce, str) or not isinstance(e2e_pubkey_b64, str):
        raise InferenceEvidenceError(
            "the key binding takes the nonce and the listed key as text", code="nonce_refused"
        )
    if not (nonce + e2e_pubkey_b64).isascii():
        raise InferenceEvidenceError(
            "the key binding's text is ASCII (hex nonce, base64 key)", code="nonce_refused"
        )
    return hashlib.sha256((nonce + e2e_pubkey_b64).encode("ascii")).digest()
