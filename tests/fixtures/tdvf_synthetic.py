"""Synthetic TDVF (OVMF) images for the CFV derivation tests; never a real Google firmware binary.

``synthetic_tdvf`` builds a minimal OVMF image whose TDVF metadata names ``cfv`` (at offset 0) as
its CFV section, laid out like Google's builds (GUIDed table footer, TDX metadata entry, TDVF
descriptor). ``TDVF_MUTATIONS`` are four malformed layouts plus a CFV section cut off by truncating
the image to its last page, each with the message ``derive_cfv_sha384`` refuses it with.
"""

import struct

# The OVMF table footer GUID 96b582de-1fb2-45f7-baea-a366c55a082d and the TDX metadata GUID
# e47a6535-984a-4798-865e-4685a7bf8ec2, each in its little-endian byte order.
_TABLE_FOOTER_GUID = bytes.fromhex("de82b596b21ff745baeaa366c55a082d")
_TDX_METADATA_GUID = bytes.fromhex("35657ae44a989847865e4685a7bf8ec2")


def synthetic_tdvf(cfv: bytes, *, size: int = 0x10000, cfv_sections: int = 1) -> bytes:
    fw = bytearray(size)
    fw[: len(cfv)] = cfv
    sections = [
        # data_offset, raw_size, memory_address, memory_size, type, attributes
        (len(cfv), 0x1000, 0xFFE20000, 0x1000, 0, 1),  # BFV
        *[(0, len(cfv), 0xFFE00000, -(-len(cfv) // 0x1000) * 0x1000, 1, 0)]
        * cfv_sections,
        (0, 0, 0x809000, 0x2000, 2, 0),  # TD HOB
        (0, 0, 0x800000, 0x6000, 3, 0),  # TEMP_MEM
    ]
    descriptor_offset = size - 0x1000
    descriptor = b"TDVF" + struct.pack(
        "<III", 16 + 32 * len(sections), 1, len(sections)
    )
    for section in sections:
        descriptor += struct.pack("<IIQQII", *section)
    fw[descriptor_offset : descriptor_offset + len(descriptor)] = descriptor
    entry = struct.pack("<I", size - descriptor_offset) + struct.pack("<H", 4 + 18)
    entry += _TDX_METADATA_GUID
    footer = struct.pack("<H", len(entry) + 18) + _TABLE_FOOTER_GUID
    table_end = size - 32
    fw[table_end - len(footer) - len(entry) : table_end] = entry + footer
    return bytes(fw)


# (expected message, mutation of synthetic_tdvf(b"\x01" * 0x2000))
TDVF_MUTATIONS = [
    ("footer GUID", lambda fw: fw[:-48] + b"\x00" * 16 + fw[-32:]),
    ("2 CFV sections", lambda fw: synthetic_tdvf(b"\x01" * 0x2000, cfv_sections=2)),
    ("0 CFV sections", lambda fw: synthetic_tdvf(b"\x01" * 0x2000, cfv_sections=0)),
    ("invalid TDVF descriptor", lambda fw: fw.replace(b"TDVF", b"XDVF")),
    ("the CFV section lies outside the binary", lambda fw: fw[-0x1000:]),
]
