"""The chute-wide evidence route: the evidence of every instance of a chute in one call.

    GET https://api.chutes.ai/chutes/{chute_id}/evidence?nonce=<64 hex>

- No API key for a public chute; a private chute's caller sends its key.
- One nonce for all instances: each instance binds ``sha256(nonce + its e2e_pubkey)``
  (``common.key_binding``), so check I4 still binds each listed key.
- The API allows each caller one fresh answer per chute per 60 seconds; the per-instance route
  (``GET /instances/{id}/evidence``, keyed) serves an instance the chute-wide answer lacks.

The answer (``TeeChuteEvidence``)::

    {"evidence": [<an evidence document, as ``evidence.evidence_from_value`` reads it, naming its
                   "instance_id">],
     "failed_instance_ids": [<instances whose evidence the API could not fetch>],
     "excluded_instance_ids": [<instances left out, such as AMD SEV-SNP ones without
                                include_amd>]}

The API asks every active, verified instance of the chute, which may be more than a
``/e2e/instances`` listing names. ``parse_chute_evidence`` reads it strictly: bounded size,
strict JSON, every entry an evidence document naming its instance, no instance named twice (in
the entries, or in an entry and a list of ids). A malformed answer is refused whole
(``ChuteEvidenceError``) and nothing of it is used.

For a listed instance, ``ChuteEvidence.status`` says what the answer holds: ``entry`` (verify the
entry with ``checks.verify_inference_instance(..., chute_id_asked=<the chute asked>)``),
``failed`` or ``excluded`` (no evidence: not admitted), or ``missing`` (named nowhere, for
example an instance that started after the answer: fetch its own evidence).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Optional, Tuple

from chutes_attest.inference_evidence.common import (
    CHUTE_ID,
    INSTANCE_ID,
    InferenceEvidenceError,
    load_json,
)
from chutes_attest.inference_evidence.evidence import Evidence, EvidenceError, evidence_from_value

CHUTE_EVIDENCE_PATH = "/chutes/{chute_id}/evidence"
# About 350 KB per instance with 8 GPUs.
MAX_CHUTE_EVIDENCE_BYTES = 32 * 1024 * 1024
MAX_ENTRIES = 128
MAX_IDS = 1024
STATUSES = ("entry", "failed", "excluded", "missing")


class ChuteEvidenceError(InferenceEvidenceError):
    code = "chute_evidence_refused"


@dataclass(frozen=True)
class ChuteEvidence:
    """A parsed chute-wide evidence answer, with the ``chute_id`` it was asked for (the caller's:
    the answer does not name its chute) and the sha256 of its exact bytes."""

    chute_id: str
    entries: Tuple[Evidence, ...]
    failed_instance_ids: Tuple[str, ...]
    excluded_instance_ids: Tuple[str, ...]
    sha256: str
    size: int

    def entry(self, instance_id: str) -> Optional[Evidence]:
        for item in self.entries:
            if item.instance_id == instance_id:
                return item
        return None

    def status(self, instance_id: str) -> str:
        """What the answer says of ``instance_id`` (``STATUSES``; module docstring)."""
        if self.entry(instance_id) is not None:
            return "entry"
        if instance_id in self.failed_instance_ids:
            return "failed"
        if instance_id in self.excluded_instance_ids:
            return "excluded"
        return "missing"

    def record(self) -> dict:
        return {
            "chute_id": self.chute_id,
            "sha256": self.sha256,
            "bytes": self.size,
            "entries": [item.instance_id for item in self.entries],
            "failed_instance_ids": list(self.failed_instance_ids),
            "excluded_instance_ids": list(self.excluded_instance_ids),
        }


def _ids(value: Any, name: str) -> Tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > MAX_IDS:
        raise ChuteEvidenceError(f"{name} is not a list of at most {MAX_IDS} instance ids")
    for item in value:
        if not isinstance(item, str) or not INSTANCE_ID.fullmatch(item):
            raise ChuteEvidenceError(f"{name} names something that is not an instance id")
    if len(set(value)) != len(value):
        raise ChuteEvidenceError(f"{name} names an instance twice")
    return tuple(value)


def _canonical_sha256(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def parse_chute_evidence(body: bytes, chute_id: str) -> ChuteEvidence:
    """A ``GET /chutes/{chute_id}/evidence`` answer (module docstring). ``chute_id`` is the chute
    the request named. Raises ``ChuteEvidenceError``."""
    if not isinstance(chute_id, str) or not CHUTE_ID.fullmatch(chute_id):
        raise ChuteEvidenceError("the chute evidence's chute_id is not a chute id")
    value = load_json(body, "the chute evidence", MAX_CHUTE_EVIDENCE_BYTES, ChuteEvidenceError)
    if not isinstance(value, dict) or not isinstance(value.get("evidence"), list):
        raise ChuteEvidenceError("the chute evidence is not an object with an evidence list")
    raw = value["evidence"]
    if len(raw) > MAX_ENTRIES:
        raise ChuteEvidenceError(f"the chute evidence has more than {MAX_ENTRIES} entries")
    entries = []
    for position, item in enumerate(raw):
        try:
            parsed = evidence_from_value(item, _canonical_sha256(item))
        except EvidenceError as exc:
            raise ChuteEvidenceError(
                f"chute evidence entry {position}: {exc}", code=exc.code
            ) from None
        if parsed.instance_id is None:
            raise ChuteEvidenceError(f"chute evidence entry {position} names no instance")
        entries.append(parsed)
    named = [item.instance_id for item in entries]
    if len(set(named)) != len(named):
        raise ChuteEvidenceError("the chute evidence has two entries for one instance")
    failed = _ids(value.get("failed_instance_ids"), "failed_instance_ids")
    excluded = _ids(value.get("excluded_instance_ids"), "excluded_instance_ids")
    seen = set(named)
    for name, ids in (("failed_instance_ids", failed), ("excluded_instance_ids", excluded)):
        both = seen & set(ids)
        if both:
            raise ChuteEvidenceError(
                f"{name} names an instance that has another status ({sorted(both)[0]})"
            )
        seen |= set(ids)
    return ChuteEvidence(
        chute_id=chute_id,
        entries=tuple(entries),
        failed_instance_ids=failed,
        excluded_instance_ids=excluded,
        sha256=hashlib.sha256(bytes(body)).hexdigest(),
        size=len(body),
    )
