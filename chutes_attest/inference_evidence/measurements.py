"""The Intel TDX measurement list a quote is matched against (check I6), and the chutes' image
digests a 1.6.0+ workload may be pinned to (check P8).

**Measurements.** ``GET https://api.chutes.ai/servers/tdx/measurements`` (public, no key) lists
the accepted TDX measurements, one row per published VM image and host class::

    {"version": str, "name": str, "mrtd": 96 hex, "rtmr0".."rtmr3": 96 hex,
     "expected_gpus": [str], "gpu_count": int, "nvswitch_count": int | null,
     "fingerprints": [str] | null}

A runtime quote matches a row when its MRTD and RTMR0-3 equal the row's (case-insensitive hex).
The first matching row is the instance's, as the API matches it. Its ``version`` chooses the
report-data layout (``report_data``), its ``gpu_count`` and ``expected_gpus`` the GPU rule (I7),
and its ``nvswitch_count`` the NVSwitch evidence a bound quote must carry.

The list comes from one of two sources, recorded with every verdict (``MeasurementList.source``):
``live``, the API's list as fetched (so a verdict rests on the API's word for which images are
accepted), or a pinned file in the same format that the caller keeps. A list that is not JSON,
not a list, empty, or has a malformed row is refused whole (``MeasurementListError``).

**Image digests.** ``GET https://api.chutes.ai/chutes/image_digests`` (public) lists, per public
chute, the registry digest recorded for each published version::

    {"items": [{"chute_id": str, "name": str,
                "versions": [{"version": str, "image_digest": "sha256:<64 hex>"}]}], ...}

``ImageDigests.digest(chute_id, version)`` is the digest for an instance's chute and version (the
version ``/e2e/instances`` lists), or None when the list has none.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from chutes_attest.inference_evidence.common import InferenceEvidenceError, load_json
from chutes_attest.inference_evidence.evidence import IMAGE_DIGEST, TdxQuote

MEASUREMENTS_PATH = "/servers/tdx/measurements"
IMAGE_DIGESTS_PATH = "/chutes/image_digests"
MAX_MEASUREMENTS_BYTES = 4 * 1024 * 1024
MAX_IMAGE_DIGESTS_BYTES = 16 * 1024 * 1024
MAX_ROWS = 4096
RTMR_NAMES = ("rtmr0", "rtmr1", "rtmr2", "rtmr3")
HEX48 = re.compile(r"[0-9A-Fa-f]{96}")
MAX_SOURCE = 200


class MeasurementListError(InferenceEvidenceError):
    code = "measurements_refused"


@dataclass(frozen=True)
class MeasurementRow:
    version: str
    name: str
    mrtd: str  # upper-case hex
    rtmrs: Tuple[str, str, str, str]  # RTMR0..RTMR3, upper-case hex
    expected_gpus: Tuple[str, ...]
    gpu_count: int
    nvswitch_count: Optional[int]

    def matches(self, quote: TdxQuote) -> bool:
        return (
            quote.mrtd.upper() == self.mrtd and tuple(r.upper() for r in quote.rtmrs) == self.rtmrs
        )

    def identity(self) -> dict:
        """What a verdict names of the matched row."""
        return {
            "name": self.name,
            "version": self.version,
            "gpu_count": self.gpu_count,
            "nvswitch_count": self.nvswitch_count,
        }


@dataclass(frozen=True)
class MeasurementList:
    """The list a verdict was reached under: its exact bytes, their sha256, where it came from and
    the rows."""

    raw: bytes
    sha256: str
    source: str
    rows: Tuple[MeasurementRow, ...]

    def match(self, quote: TdxQuote) -> Optional[MeasurementRow]:
        """The first row the quote matches, in the list's order."""
        for row in self.rows:
            if row.matches(quote):
                return row
        return None

    def record(self) -> dict:
        return {"sha256": self.sha256, "bytes": len(self.raw), "source": self.source,
                "rows": len(self.rows)}  # fmt: skip


def _hex48(value: Any, what: str) -> str:
    if not isinstance(value, str) or not HEX48.fullmatch(value):
        raise MeasurementListError(f"{what} is not 48 bytes of hex")
    return value.upper()


def _row(value: Any, index: int) -> MeasurementRow:
    what = f"measurement row {index}"
    if not isinstance(value, dict):
        raise MeasurementListError(f"{what} is not an object")
    version, name = value.get("version"), value.get("name")
    if not isinstance(version, str) or not isinstance(name, str):
        raise MeasurementListError(f"{what}: version and name are text")
    mrtd = _hex48(value.get("mrtd"), f"{what}.mrtd")
    rtmrs = tuple(_hex48(value.get(key), f"{what}.{key}") for key in RTMR_NAMES)
    gpus = value.get("expected_gpus")
    if not isinstance(gpus, list) or not all(isinstance(g, str) for g in gpus):
        raise MeasurementListError(f"{what}: expected_gpus is not a list of text")
    count = value.get("gpu_count")
    if type(count) is not int or count < 0:
        raise MeasurementListError(f"{what}: gpu_count is not a non-negative integer")
    switches = value.get("nvswitch_count")
    if switches is not None and (type(switches) is not int or switches < 0):
        raise MeasurementListError(f"{what}: nvswitch_count is not a non-negative integer")
    return MeasurementRow(version, name, mrtd, rtmrs, tuple(gpus), count, switches)  # type: ignore[arg-type]


def parse_measurements(body: bytes, *, source: str) -> MeasurementList:
    """A measurement list (module docstring). ``source`` names where the bytes came from (for
    example ``live`` or ``file:<path>``) and is recorded with every verdict. Raises
    ``MeasurementListError``."""
    if not isinstance(source, str) or not 1 <= len(source) <= MAX_SOURCE:
        raise MeasurementListError(f"the list's source is text of 1..{MAX_SOURCE} characters")
    value = load_json(body, "the measurement list", MAX_MEASUREMENTS_BYTES, MeasurementListError)
    if not isinstance(value, list):
        raise MeasurementListError("the measurement list is not a JSON list")
    if len(value) > MAX_ROWS:
        raise MeasurementListError(f"the measurement list has more than {MAX_ROWS} rows")
    if not value:
        raise MeasurementListError("the measurement list is empty", code="measurements_empty")
    rows = tuple(_row(item, index) for index, item in enumerate(value))
    return MeasurementList(
        raw=bytes(body), sha256=hashlib.sha256(bytes(body)).hexdigest(), source=source, rows=rows
    )


class ImageDigestsError(InferenceEvidenceError):
    code = "image_digests_refused"


@dataclass(frozen=True)
class ImageDigests:
    """A parsed image-digest list: ``(chute_id, version) -> image_digest``, with the sha256 of the
    bytes it was read from."""

    digests: Dict[Tuple[str, str], str]
    sha256: str

    def digest(self, chute_id: str, version: str) -> Optional[str]:
        return self.digests.get((chute_id, version))


def parse_image_digests(body: bytes) -> ImageDigests:
    """A ``GET /chutes/image_digests`` answer (module docstring). A chute and version listed twice
    with different digests is refused. Raises ``ImageDigestsError``."""
    value = load_json(body, "the image digest list", MAX_IMAGE_DIGESTS_BYTES, ImageDigestsError)
    items = value.get("items") if isinstance(value, dict) else None
    if not isinstance(items, list):
        raise ImageDigestsError("the image digest list is not an object with an items list")
    digests: Dict[Tuple[str, str], str] = {}
    for index, item in enumerate(items):
        chute_id = item.get("chute_id") if isinstance(item, dict) else None
        versions: List[Any] = item.get("versions") if isinstance(item, dict) else None  # type: ignore[assignment]
        if not isinstance(chute_id, str) or not isinstance(versions, list):
            raise ImageDigestsError(f"image digest item {index} is malformed")
        for entry in versions:
            version = entry.get("version") if isinstance(entry, dict) else None
            digest = entry.get("image_digest") if isinstance(entry, dict) else None
            if not isinstance(version, str) or not isinstance(digest, str):
                raise ImageDigestsError(f"image digest item {index} has a malformed version")
            if not IMAGE_DIGEST.fullmatch(digest):
                raise ImageDigestsError(f"image digest item {index}: not sha256:<64 hex>")
            if digests.setdefault((chute_id, version), digest) != digest:
                raise ImageDigestsError(f"image digest item {index} lists a version twice")
    return ImageDigests(digests=digests, sha256=hashlib.sha256(bytes(body)).hexdigest())
