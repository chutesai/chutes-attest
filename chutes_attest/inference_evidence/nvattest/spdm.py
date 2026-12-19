"""Stdlib parser for the device-signed SPDM GET_MEASUREMENTS reports.

A GPU or NVSwitch attestation report is the fixed 37-byte GET_MEASUREMENTS request followed by the
MEASUREMENTS response (NVIDIA's layout, ``verifier/attestation/__init__.py:61-91``):

    SPDMVersion(1) RequestResponseCode(1) Param1(1) Param2(1) NumberOfBlocks(1)
    MeasurementRecordLength(3, LE) MeasurementRecord(L1) Nonce(32) OpaqueLength(2, LE)
    OpaqueData(L2) Signature(remainder)

The opaque data is a TLV list ``type u16 LE | size u16 LE | value``. NRAS signature-verifies exactly the
bytes the relying party submits, so every field parsed here from a report whose detached token passed the
appraisal policy is device-signed. The parser is total and bounded: truncation, a TLV past the opaque block
or a second occurrence of a consumed type is a :class:`SpdmError` (a decided negative). Unknown TLV types
are skipped. Consumed fields are sized exactly as NVIDIA's pinned parsers accept them: ``FEATURE_FLAG`` and
``OPAQUE_DATA_VERSION`` are unsigned little-endian integers of any width >= 1; statuses and ``DEVICE_PDI``
are kept raw (statuses are compared as ``int.from_bytes(raw, "little")``); ``SWITCH_PDI`` must be a multiple
of 8 bytes; ``SWITCH_GPU_PDIS`` must hold at least eight 8-byte PDIs (the remainder is one-byte port ids).
``CHIP_INFO`` (Blackwell and later) stays a recorded type; its chip name, decoded as NVIDIA's parser decodes it,
is read only by the ``none`` rule's PCIe-only exemption and only when the report carries it exactly once; it is
never emitted.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

REQUEST_LENGTH = 37
RESPONSE_HEADER_LENGTH = 8
NONCE_LENGTH = 32
OPAQUE_LENGTH_SIZE = 2
TLV_HEADER_LENGTH = 4
PDI_LENGTH = 8
SWITCH_GPU_PDI_COUNT = 8

# NVIDIA's feature-flag table (``verifier/attestation/spdm_msrt_resp_msg.py:365-377``); any other value
# raises in NVIDIA's own parser and is a decided negative here in every mode.
FEATURE_FLAG_NAMES = {0: "SPT", 1: "MPT", 2: "PPCIE"}

# GPU opaque-data types (``verifier/attestation/spdm_msrt_resp_msg.py:263-295``).
GPU_PROTECTED_PCIE_STATUS = 21
GPU_SWITCH_PDI = 22
GPU_LOCK_SWITCH_STATUS = 25
GPU_LINK_CONN = 32
GPU_SYS_ENABLE_STATUS = 33
GPU_OPAQUE_DATA_VERSION = 34
GPU_CHIP_INFO = 35
GPU_FEATURE_FLAG = 36
# Consumed (decision) types: a second occurrence is refused. Recorded types are kept at their first
# occurrence and never decide anything (parsed, not emitted) -- except CHIP_INFO's chip name, which only grants the
# ``none`` rule's PCIe-only exemption and only from a single occurrence (``GpuReport.chip_name``); a missing or
# repeated one grants nothing, so no report is refused for it.
GPU_CONSUMED_TYPES = frozenset(
    {
        GPU_PROTECTED_PCIE_STATUS,
        GPU_SWITCH_PDI,
        GPU_OPAQUE_DATA_VERSION,
        GPU_FEATURE_FLAG,
    }
)
GPU_RECORDED_TYPES = frozenset(
    {GPU_LOCK_SWITCH_STATUS, GPU_LINK_CONN, GPU_SYS_ENABLE_STATUS, GPU_CHIP_INFO}
)

# NVSwitch opaque-data types (``nv_switch_verifier/attestation/spdm_msrt_resp_msg.py:264-292``).
SWITCH_PROTECTED_PCIE_STATUS = 21
SWITCH_DEVICE_PDI = 22
SWITCH_DISABLED_PORTS = 23
SWITCH_LOCK_STATUS = 25
SWITCH_GPU_PDIS = 26
SWITCH_CONSUMED_TYPES = frozenset(
    {
        SWITCH_PROTECTED_PCIE_STATUS,
        SWITCH_DEVICE_PDI,
        SWITCH_DISABLED_PORTS,
        SWITCH_LOCK_STATUS,
        SWITCH_GPU_PDIS,
    }
)

ZERO_PDI_HEX = "00" * PDI_LENGTH


class SpdmError(ValueError):
    """A report that is truncated, inconsistent or carries an unmapped consumed value (decided negative)."""


def _le_uint(raw: bytes, name: str) -> int:
    if not raw:
        raise SpdmError(f"{name} is empty")
    return int.from_bytes(raw, "little")


def status_value(raw: Optional[bytes]) -> Optional[int]:
    """The integer a status field is compared as (``aa`` and ``aa 00`` both read 0xAA; empty reads 0)."""

    if raw is None:
        return None
    return int.from_bytes(raw, "little")


def status_hex(raw: Optional[bytes]) -> Optional[str]:
    return None if raw is None else raw.hex()


def little_endian_hex(raw: bytes) -> str:
    """The reference topology encoding of a GPU-side PDI (``validate_topology.py:165-171``)."""

    return raw[::-1].hex()


def _opaque_tlvs(report: bytes) -> list[tuple[int, bytes]]:
    if not isinstance(report, (bytes, bytearray)):
        raise SpdmError("report is not bytes")
    report = bytes(report)
    if len(report) <= REQUEST_LENGTH:
        raise SpdmError("report is not longer than the GET_MEASUREMENTS request")
    response = report[REQUEST_LENGTH:]
    if len(response) < RESPONSE_HEADER_LENGTH:
        raise SpdmError("MEASUREMENTS response header is truncated")
    record_length = int.from_bytes(response[5:8], "little")
    offset = RESPONSE_HEADER_LENGTH + record_length
    if offset + NONCE_LENGTH + OPAQUE_LENGTH_SIZE > len(response):
        raise SpdmError("MEASUREMENTS response is truncated before the opaque data")
    offset += NONCE_LENGTH
    opaque_length = int.from_bytes(
        response[offset : offset + OPAQUE_LENGTH_SIZE], "little"
    )
    offset += OPAQUE_LENGTH_SIZE
    if offset + opaque_length > len(response):
        raise SpdmError("opaque data runs past the end of the report")
    opaque = response[offset : offset + opaque_length]
    tlvs: list[tuple[int, bytes]] = []
    position = 0
    while position < len(opaque):
        if position + TLV_HEADER_LENGTH > len(opaque):
            raise SpdmError("opaque-data TLV header runs past the opaque block")
        tlv_type = int.from_bytes(opaque[position : position + 2], "little")
        tlv_size = int.from_bytes(opaque[position + 2 : position + 4], "little")
        position += TLV_HEADER_LENGTH
        if position + tlv_size > len(opaque):
            raise SpdmError(f"opaque-data TLV {tlv_type} runs past the opaque block")
        tlvs.append((tlv_type, opaque[position : position + tlv_size]))
        position += tlv_size
    return tlvs


def _consumed(
    tlvs: list[tuple[int, bytes]],
    consumed_types: frozenset[int],
    recorded_types: frozenset[int] = frozenset(),
) -> dict[int, bytes]:
    values: dict[int, bytes] = {}
    for tlv_type, value in tlvs:
        if tlv_type in consumed_types:
            if tlv_type in values:
                raise SpdmError(f"opaque-data type {tlv_type} occurs more than once")
            values[tlv_type] = value
        elif tlv_type in recorded_types:
            values.setdefault(tlv_type, value)
        # every other type is device-signed data this parser does not interpret (skipped)
    return values


@dataclass(frozen=True)
class GpuReport:
    """The consumed fields of one GPU report."""

    feature_flag_value: Optional[int]
    opaque_data_version: Optional[int]
    protected_pcie_status_raw: Optional[bytes]
    lock_switch_status_raw: Optional[bytes]
    switch_pdis: tuple[bytes, ...] = field(default=())
    gpu_link_conn_raw: Optional[bytes] = None
    sys_enable_status_raw: Optional[bytes] = None
    chip_info_raw: Optional[bytes] = None
    chip_info_occurrences: int = 0

    @property
    def chip_name(self) -> Optional[str]:
        """The chip ``CHIP_INFO`` names, decoded as NVIDIA's ``parse_chip_info`` decodes it (UTF-8 up to the first NUL).

        ``None`` when the report carries no ``CHIP_INFO``, carries it more than once (NVIDIA's parser keeps the last
        occurrence and this one the first, so the name would be ambiguous) or carries bytes that are not UTF-8.
        Read only by the ``none`` rule's PCIe-only exemption, which ``None`` never grants.
        """

        if self.chip_info_raw is None or self.chip_info_occurrences != 1:
            return None
        try:
            return self.chip_info_raw.decode("utf-8").split("\x00")[0]
        except UnicodeDecodeError:
            return None

    @property
    def feature_flag(self) -> Optional[str]:
        """``SPT``/``MPT``/``PPCIE``, or ``None`` when no flag applies.

        NVIDIA consumes the flag only when ``OPAQUE_DATA_VERSION >= 1`` (``verifier/cc_admin.py:511-518``),
        so a report without the version (or with version 0) has no flag.
        """

        if self.feature_flag_value is None:
            return None
        if self.opaque_data_version is None or self.opaque_data_version < 1:
            return None
        return FEATURE_FLAG_NAMES[self.feature_flag_value]

    @property
    def protected_pcie_status(self) -> Optional[int]:
        return status_value(self.protected_pcie_status_raw)

    def switch_pdi_set(self) -> frozenset[str]:
        """Distinct non-zero switch PDIs in the reference's little-endian encoding."""

        return frozenset(
            little_endian_hex(pdi)
            for pdi in self.switch_pdis
            if little_endian_hex(pdi) != ZERO_PDI_HEX
        )

    def attested_mode(self) -> dict:
        return {
            "feature_flag": self.feature_flag,
            "opaque_data_version": self.opaque_data_version,
            "protected_pcie_status": status_hex(self.protected_pcie_status_raw),
        }

    def describe(self) -> str:
        return (
            f"(feature_flag={self.feature_flag}, opaque_data_version={self.opaque_data_version}, "
            f"protected_pcie_status={status_hex(self.protected_pcie_status_raw)})"
        )


@dataclass(frozen=True)
class SwitchReport:
    """The consumed fields of one NVSwitch report."""

    device_pdi_raw: Optional[bytes]
    gpu_pdis: tuple[bytes, ...]
    port_ids: tuple[int, ...]
    protected_pcie_status_raw: Optional[bytes]
    lock_status_raw: Optional[bytes]
    disabled_ports_raw: Optional[bytes]

    @property
    def device_pdi(self) -> Optional[str]:
        """Raw hex (the reference's switch-side encoding, ``validate_topology.py:94-99``)."""

        return None if self.device_pdi_raw is None else self.device_pdi_raw.hex()

    def gpu_pdi_set(self) -> frozenset[str]:
        """Distinct non-zero GPU PDIs this switch lists (raw hex; compared only among switches)."""

        return frozenset(
            pdi.hex() for pdi in self.gpu_pdis if pdi.hex() != ZERO_PDI_HEX
        )

    @property
    def protected_pcie_status(self) -> Optional[int]:
        return status_value(self.protected_pcie_status_raw)

    @property
    def lock_status(self) -> Optional[int]:
        return status_value(self.lock_status_raw)


def describe_gpu_report(report: bytes) -> str:
    """Best-effort ``(feature_flag, opaque_data_version, protected_pcie_status)`` of a report (never raises).

    Used only for the one stderr reason a refusal writes, including for a report this parser refuses.
    """

    try:
        values: dict[int, bytes] = {}
        for tlv_type, value in _opaque_tlvs(report):
            values.setdefault(tlv_type, value)
    except SpdmError as exc:
        return f"(unparseable: {exc})"
    flag_raw = values.get(GPU_FEATURE_FLAG)
    flag = (
        None
        if flag_raw is None
        else int.from_bytes(flag_raw, "little")
        if flag_raw
        else "empty"
    )
    if isinstance(flag, int):
        flag = FEATURE_FLAG_NAMES.get(flag, flag)
    version_raw = values.get(GPU_OPAQUE_DATA_VERSION)
    version = (
        None
        if version_raw is None
        else int.from_bytes(version_raw, "little")
        if version_raw
        else "empty"
    )
    return (
        f"(feature_flag={flag}, opaque_data_version={version}, "
        f"protected_pcie_status={status_hex(values.get(GPU_PROTECTED_PCIE_STATUS))})"
    )


def parse_gpu_report(report: bytes) -> GpuReport:
    tlvs = _opaque_tlvs(report)
    values = _consumed(tlvs, GPU_CONSUMED_TYPES, GPU_RECORDED_TYPES)
    feature_flag_value: Optional[int] = None
    if GPU_FEATURE_FLAG in values:
        feature_flag_value = _le_uint(values[GPU_FEATURE_FLAG], "FEATURE_FLAG")
        if feature_flag_value not in FEATURE_FLAG_NAMES:
            raise SpdmError(
                f"FEATURE_FLAG {feature_flag_value} is not a known multi-GPU mode"
            )
    opaque_data_version: Optional[int] = None
    if GPU_OPAQUE_DATA_VERSION in values:
        opaque_data_version = _le_uint(
            values[GPU_OPAQUE_DATA_VERSION], "OPAQUE_DATA_VERSION"
        )
    switch_pdis: tuple[bytes, ...] = ()
    if GPU_SWITCH_PDI in values:
        raw = values[GPU_SWITCH_PDI]
        if len(raw) % PDI_LENGTH:
            raise SpdmError("SWITCH_PDI is not a multiple of 8 bytes")
        switch_pdis = tuple(
            raw[index : index + PDI_LENGTH] for index in range(0, len(raw), PDI_LENGTH)
        )
    return GpuReport(
        feature_flag_value=feature_flag_value,
        opaque_data_version=opaque_data_version,
        protected_pcie_status_raw=values.get(GPU_PROTECTED_PCIE_STATUS),
        lock_switch_status_raw=values.get(GPU_LOCK_SWITCH_STATUS),
        switch_pdis=switch_pdis,
        gpu_link_conn_raw=values.get(GPU_LINK_CONN),
        sys_enable_status_raw=values.get(GPU_SYS_ENABLE_STATUS),
        chip_info_raw=values.get(GPU_CHIP_INFO),
        chip_info_occurrences=sum(
            1 for tlv_type, _value in tlvs if tlv_type == GPU_CHIP_INFO
        ),
    )


def parse_switch_report(report: bytes) -> SwitchReport:
    values = _consumed(_opaque_tlvs(report), SWITCH_CONSUMED_TYPES)
    gpu_pdis: tuple[bytes, ...] = ()
    port_ids: tuple[int, ...] = ()
    if SWITCH_GPU_PDIS in values:
        raw = values[SWITCH_GPU_PDIS]
        needed = SWITCH_GPU_PDI_COUNT * PDI_LENGTH
        if len(raw) < needed:
            raise SpdmError("SWITCH_GPU_PDIS holds fewer than eight 8-byte PDIs")
        gpu_pdis = tuple(
            raw[index : index + PDI_LENGTH] for index in range(0, needed, PDI_LENGTH)
        )
        port_ids = tuple(raw[needed:])
    return SwitchReport(
        device_pdi_raw=values.get(SWITCH_DEVICE_PDI),
        gpu_pdis=gpu_pdis,
        port_ids=port_ids,
        protected_pcie_status_raw=values.get(SWITCH_PROTECTED_PCIE_STATUS),
        lock_status_raw=values.get(SWITCH_LOCK_STATUS),
        disabled_ports_raw=values.get(SWITCH_DISABLED_PORTS),
    )
