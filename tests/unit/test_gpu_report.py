"""The two layouts of a report's opaque data (``inference_evidence.gpu_report``): the same fields read
to the same report, and what neither layout allows."""

from __future__ import annotations

import dataclasses
import struct

import pytest
from chutes_attest.inference_evidence import gpu_report
from chutes_attest.inference_evidence.nvattest import spdm

from tests.fixtures import nvidia_synthetic as nv

CHIP_INFO = 35
GPUS = {
    "one": nv.Board(1).gpus[0].fields,
    "on a board": nv.Board(8, 4).gpus[0].fields,
    "with a chip": {**nv.Board(1, flag=nv.MPT).gpus[0].fields, CHIP_INFO: b"GB100\x00"},
}


def report(fields, header=nv.HEADER) -> bytes:
    return nv.signed_report(nv.opaque_data(list(fields), header))


def headed(*parts: bytes) -> bytes:
    """A report whose opaque data is the header and ``parts``."""
    return nv.signed_report(nv.HEADER + b"".join(parts))


def field(kind: int, value: bytes, value_type: int = nv.VALUE_TYPE) -> bytes:
    return struct.pack("<HHH", kind, value_type, len(value)) + value


@pytest.mark.parametrize("name", GPUS)
def test_a_gpu_report_reads_the_same_in_both_layouts(name):
    fields = GPUS[name].items()
    old, new = (gpu_report.parse_gpu_report(report(fields, h)) for h in (None, nv.HEADER))
    assert (old.opaque_data_version, new.opaque_data_version) == (1, 2)
    assert dataclasses.replace(new, opaque_data_version=1) == old


def test_a_switch_report_reads_the_same_in_both_layouts():
    fields = {**nv.Board(8, 4).switches[0].fields, nv.STATUS: b"\xaa"}.items()
    old, new = (gpu_report.parse_switch_report(report(fields, h)) for h in (None, nv.HEADER))
    assert new == old and old.lock_status == 1 and len(old.gpu_pdis) == 8


@pytest.mark.parametrize("name", GPUS)
def test_a_report_without_the_header_is_read_as_it_is(name):
    raw = report(GPUS[name].items(), None)
    assert not gpu_report.has_header(raw)
    assert gpu_report._without_header(raw, "the report") is raw


@pytest.mark.parametrize("version", [None, b"\x00\x02", b"\x02\x00", b"\x00\x00", b"\x01", b""])
def test_the_header_states_the_version_whatever_the_field_says(version):
    fields = [(nv.FEATURE_FLAG, b"\x00\x00")]
    if version is not None:
        fields.append((nv.OPAQUE_VERSION, version))
    read = gpu_report.parse_gpu_report(report(fields))
    assert read.opaque_data_version == 2 and read.feature_flag == "SPT"


@pytest.mark.parametrize("value_type", [0x00, 0x05, 0x85, 0x87, 0xFFFF])
def test_a_field_is_read_by_its_type(value_type):
    raw = headed(field(nv.FEATURE_FLAG, b"\x02\x00", value_type), field(0xFFFF, b"x", value_type))
    assert gpu_report.parse_gpu_report(raw).feature_flag == "PPCIE"


@pytest.mark.parametrize("tail", [bytes([0, 0, 0]), bytes([1, 0, 0]), bytes([255, 255, 255])])
def test_minor_version_patch_and_padding_do_not_count(tail):
    header = b"NVDAOD" + bytes([0, 0, 2]) + tail
    assert gpu_report.has_header(report(GPUS["one"].items(), header))


@pytest.mark.parametrize("major", [0, 1, 3, 255])
@pytest.mark.parametrize("profile", [0, 1, 256])
def test_another_version_or_profile_is_unknown(major, profile):
    header = b"NVDAOD" + struct.pack("<HBBBB", profile, major, 4, 5, 0)
    raw = report(GPUS["one"].items(), header)
    for read in (gpu_report.has_header, gpu_report.parse_gpu_report, gpu_report.parse_switch_report):
        with pytest.raises(gpu_report.UnknownLayout) as refused:
            read(raw, "GPU 3's report")
        assert str(refused.value) == (
            f"GPU 3's report has opaque data of version {major}.4.5, profile {profile}, and this "
            "version of chutes-attest reads version 2, profile 0"
        )


@pytest.mark.parametrize("start", [b"NVDAO", b"nvdaod", b"\x00NVDAOD", b"NVDAO\x00"])
def test_any_other_start_is_the_layout_without_a_header(start):
    raw = nv.signed_report(start + bytes([0, 0, 2, 0, 0, 0]) + field(nv.FEATURE_FLAG, b"\x00\x00"))
    assert not gpu_report.has_header(raw)
    with pytest.raises(spdm.SpdmError, match="past the opaque block"):
        gpu_report.parse_gpu_report(raw)


@pytest.mark.parametrize("length", range(6, 12))
def test_a_header_that_is_cut_off_is_refused(length):
    with pytest.raises(spdm.SpdmError, match="header of the opaque data is cut off"):
        gpu_report.parse_gpu_report(nv.signed_report(nv.HEADER[:length]))


@pytest.mark.parametrize(
    ("parts", "match"),
    [
        ([field(nv.FEATURE_FLAG, b"\x00\x00"), b"\x00"], "a field's header runs past"),
        ([field(nv.FEATURE_FLAG, b"\x00\x00")[:5]], "a field's header runs past"),
        ([field(nv.FEATURE_FLAG, b"\x00\x00")[:-1]], "field 36 runs past"),
        ([struct.pack("<HHH", 7, 0, 0xFFFF)], "field 7 runs past"),
        ([field(nv.FEATURE_FLAG, b"\x00\x00")] * 2, "type 36 occurs more than once"),
        (
            [field(nv.FEATURE_FLAG, b"\x00\x00"), field(nv.FEATURE_FLAG, b"\x00\x00", 0x86)],
            "type 36 occurs more than once",
        ),
        ([field(nv.STATUS, b"\x55")] * 2, "type 21 occurs more than once"),
        ([field(nv.OPAQUE_VERSION, b"\x00\x02")] * 2, "type 34 occurs more than once"),
        ([field(nv.FEATURE_FLAG, b"")], "FEATURE_FLAG is empty"),
        ([field(nv.FEATURE_FLAG, b"\x03\x00")], "not a known multi-GPU mode"),
        ([field(nv.GPU_SWITCH_PDIS, b"\x00" * 9)], "multiple of 8"),
    ],
)
def test_fields_no_device_signs_are_refused(parts, match):
    with pytest.raises(spdm.SpdmError, match=match):
        gpu_report.parse_gpu_report(headed(*parts))


@pytest.mark.parametrize("length", [0, 36, 41, 80, 140])
def test_a_report_cut_off_before_its_opaque_data_ends_is_refused(length):
    raw = report(GPUS["one"].items())[:length]
    assert not gpu_report.has_header(raw)
    with pytest.raises(spdm.SpdmError):
        gpu_report.parse_gpu_report(raw)


def test_a_report_with_the_header_alone_has_no_fields():
    read = gpu_report.parse_gpu_report(headed())
    assert (read.opaque_data_version, read.feature_flag, read.protected_pcie_status) == (2, None, None)
