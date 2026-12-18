"""NVIDIA certificate-chain identity.

The device identity is the sha256 of the DER of the chain's identity certificate, selected structurally: the
first certificate ABOVE the leaf (position >= 1) that carries a subject serialNumber (OID 2.5.4.5) and neither
TCG DICE FWID extension (``2.23.133.5.4.1``, ``2.23.133.5.4.1.1`` — the OIDs NVIDIA's local verifier reads,
``verifier/cc_admin_utils.py:94``). On the Hopper asset that is position 1 (``GH100 A01 GSP BROM``, a per-device
serial, no FWID) while position 0 (``GH100 A01 GSP FMC LF``, FWID extension) is the per-firmware leaf whose
X.509 serial NVIDIA's reference writes as ``ueid``. Re-encoding the same chain (line endings, whitespace)
changes the whole-blob hash but never the identity. A chain layout unlike the asset's fails loudly instead of
keying continuity on the wrong certificate.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

DICE_FWID_OIDS = frozenset({"2.23.133.5.4.1", "2.23.133.5.4.1.1"})
MAX_CHAIN_LENGTH = 16
MAX_SERIAL_HEX = 64
MAX_COMMON_NAME = 128
MAX_DECIMAL_SERIAL = 60
_HEX = re.compile(r"[0-9A-Fa-f]+")


class ChainError(ValueError):
    """The certificate chain cannot name a device identity (decided negative)."""


@dataclass(frozen=True)
class ChainIdentity:
    device_certificate_sha256: str
    device_serial: str
    identity_certificate_cn: str
    leaf_certificate_sha256: str
    leaf_certificate_serial: str

    def document(self) -> dict:
        return {
            "device_certificate_sha256": self.device_certificate_sha256,
            "device_serial": self.device_serial,
            "identity_certificate_cn": self.identity_certificate_cn,
            "leaf_certificate_sha256": self.leaf_certificate_sha256,
            "leaf_certificate_serial": self.leaf_certificate_serial,
        }


def parse_pem_chain(pem: bytes) -> list[x509.Certificate]:
    try:
        certificates = x509.load_pem_x509_certificates(pem)
    except ValueError as exc:
        raise ChainError(f"certificate chain is not PEM: {exc}") from exc
    if len(certificates) < 2:
        raise ChainError("certificate chain needs at least two certificates")
    if len(certificates) > MAX_CHAIN_LENGTH:
        raise ChainError("certificate chain is too long")
    for index in range(len(certificates) - 1):
        if certificates[index].issuer != certificates[index + 1].subject:
            raise ChainError(
                f"certificate {index} is not issued by certificate {index + 1}"
            )
    return certificates


def _der_sha256(certificate: x509.Certificate) -> str:
    return hashlib.sha256(certificate.public_bytes(Encoding.DER)).hexdigest()


def _subject_serial(certificate: x509.Certificate) -> str | None:
    attributes = certificate.subject.get_attributes_for_oid(NameOID.SERIAL_NUMBER)
    if not attributes:
        return None
    value = attributes[0].value
    return value if isinstance(value, str) else None


def _has_dice_fwid(certificate: x509.Certificate) -> bool:
    return any(
        extension.oid.dotted_string in DICE_FWID_OIDS
        for extension in certificate.extensions
    )


def chain_identity(pem: bytes) -> ChainIdentity:
    certificates = parse_pem_chain(pem)
    identity: x509.Certificate | None = None
    for certificate in certificates[1:]:
        if _subject_serial(certificate) is not None and not _has_dice_fwid(certificate):
            identity = certificate
            break
    if identity is None:
        raise ChainError("no serial-bearing, non-DICE certificate above the leaf")
    serial = _subject_serial(identity) or ""
    if not (1 <= len(serial) <= MAX_SERIAL_HEX) or not _HEX.fullmatch(serial):
        raise ChainError(
            "identity certificate serialNumber is not a hexadecimal device serial"
        )
    common_names = identity.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    common_name = common_names[0].value if common_names else ""
    if not isinstance(common_name, str) or not (
        1 <= len(common_name) <= MAX_COMMON_NAME
    ):
        raise ChainError("identity certificate has no usable common name")
    leaf = certificates[0]
    if leaf.serial_number < 0:
        raise ChainError("leaf certificate serial is negative")
    leaf_serial = str(leaf.serial_number)
    if len(leaf_serial) > MAX_DECIMAL_SERIAL:
        raise ChainError("leaf certificate serial is too long")
    return ChainIdentity(
        device_certificate_sha256=_der_sha256(identity),
        device_serial=serial.upper(),
        identity_certificate_cn=common_name,
        leaf_certificate_sha256=_der_sha256(leaf),
        leaf_certificate_serial=leaf_serial,
    )
