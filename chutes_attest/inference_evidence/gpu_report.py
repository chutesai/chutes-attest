"""A GPU's or NVSwitch's signed report in both layouts of its opaque data, which NVIDIA describes at
https://docs.nvidia.com/attestation/specs/latest/opaque-data-format.html.

The opaque data is the list of fields at the end of a report. The device signs it with the rest of
the report. Its first six bytes alone decide the layout:

- ``NVDAOD``: a header of 12 bytes (these six, the profile ``u16``, and one byte each of major
  version, minor version, patch and padding), then the fields, each
  ``type u16 | value type u16 | size u16 | value``. The major version is the report's
  OPAQUE_DATA_VERSION, whatever a field of that type beside the header holds. Profile 0 and major
  version ``MAJOR`` are read here, with any minor version and patch, which NVIDIA defines as
  compatible. Anything else is ``UnknownLayout``, which is no verdict and never a refusal;
- any other six bytes: the fields alone, each ``type u16 | size u16 | value``
  (``nvattest.spdm``).

Integers are little-endian, and the fields end exactly where the opaque data ends. A field's type
means the same in both layouts, so ``nvattest.spdm`` reads the fields of both under one set of rules.
A field is read by its type. The value type isn't checked here. NVIDIA's service checks it where it
compares a field with a reference value.
"""

from __future__ import annotations

import struct

from chutes_attest.inference_evidence.common import InferenceEvidenceError
from chutes_attest.inference_evidence.nvattest import spdm

MAGIC = b"NVDAOD"
HEADER = struct.Struct("<6sHBBBx")
FIELD = struct.Struct("<HHH")
PROFILE = 0
MAJOR = 2


class UnknownLayout(InferenceEvidenceError):
    """A report whose opaque data has a header this version does not know: no verdict."""

    code = "gpu_report_layout_unknown"


def _opaque_data(report: bytes) -> tuple[int, int] | None:
    """Where the opaque data starts and ends; None when the report is cut off before its end, which
    ``nvattest.spdm`` refuses."""
    response = spdm.REQUEST_LENGTH
    record = int.from_bytes(report[response + 5 : response + 8], "little")
    size_at = response + spdm.RESPONSE_HEADER_LENGTH + record + spdm.NONCE_LENGTH
    start = size_at + spdm.OPAQUE_LENGTH_SIZE
    end = start + int.from_bytes(report[size_at:start], "little")
    return (start, end) if end <= len(report) else None


def has_header(report: bytes, name: str = "the report") -> bool:
    """Whether the opaque data has the header, in a version this module reads. ``name`` names the
    report in the messages. Raises ``UnknownLayout``, or ``SpdmError`` for a header that is cut off."""
    bounds = _opaque_data(report)
    if bounds is None:
        return False
    data = report[bounds[0] : bounds[1]]
    if not data.startswith(MAGIC):
        return False
    if len(data) < HEADER.size:
        raise spdm.SpdmError("the header of the opaque data is cut off")
    _magic, profile, major, minor, patch = HEADER.unpack_from(data)
    if (profile, major) != (PROFILE, MAJOR):
        raise UnknownLayout(
            f"{name} has opaque data of version {major}.{minor}.{patch}, profile {profile}, and "
            f"this version of chutes-attest reads version {MAJOR}, profile {PROFILE}"
        )
    return True


def _without_header(report: bytes, name: str) -> bytes:
    """The report with its fields in the layout without a header, OPAQUE_DATA_VERSION from the
    header among them. For ``nvattest.spdm`` only: the device signed ``report``, not this."""
    if not has_header(report, name):
        return report
    start, end = _opaque_data(report)
    fields = []
    position = start + HEADER.size
    while position < end:
        if position + FIELD.size > end:
            raise spdm.SpdmError("a field's header runs past the opaque data")
        kind, _value_type, size = FIELD.unpack_from(report, position)
        position += FIELD.size
        if position + size > end:
            raise spdm.SpdmError(f"opaque-data field {kind} runs past the opaque data")
        version = kind == spdm.GPU_OPAQUE_DATA_VERSION
        fields.append((kind, bytes([MAJOR]) if version else report[position : position + size]))
        position += size
    if spdm.GPU_OPAQUE_DATA_VERSION not in dict(fields):
        fields.append((spdm.GPU_OPAQUE_DATA_VERSION, bytes([MAJOR])))
    data = b"".join(struct.pack("<HH", kind, len(value)) + value for kind, value in fields)
    return (
        report[: start - spdm.OPAQUE_LENGTH_SIZE]
        + struct.pack("<H", len(data))
        + data
        + report[end:]
    )


def parse_gpu_report(report: bytes, name: str = "the report") -> spdm.GpuReport:
    """``spdm.parse_gpu_report`` for both layouts. Raises ``UnknownLayout`` or ``SpdmError``."""
    return spdm.parse_gpu_report(_without_header(report, name))


def parse_switch_report(report: bytes, name: str = "the report") -> spdm.SwitchReport:
    """``spdm.parse_switch_report`` for both layouts. Raises ``UnknownLayout`` or ``SpdmError``."""
    return spdm.parse_switch_report(_without_header(report, name))


__all__ = [
    "MAGIC",
    "MAJOR",
    "PROFILE",
    "UnknownLayout",
    "has_header",
    "parse_gpu_report",
    "parse_switch_report",
]
