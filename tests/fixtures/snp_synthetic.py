"""Deterministic, cryptographically valid synthetic SEV-SNP fixtures.

These exercise parsing, certificate-chain, CRL, report-signature, VMPL, TCB and id_key_digest
logic. They are synthetic and are not hardware evidence.
``tests/unit/test_chutes_attest_snp_synthetic.py`` pins the report's sha256.
"""

import hashlib
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Mapping, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID, ObjectIdentifier

_SYNTHETIC_RSA_PRIVATE_KEY_PEM = b"""-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDWwArWUCxrrfnZ
MDbsF3S+9T6V3Vl2QwJC3+vobnCclAj+kXFi5kmg2yVBoLSGDbSNNK3f2N6qeIdX
cdztKHBuyHVPk2uhjJ8ojxFgPGwRrXVcMjCHKD9b5fX1+hxqUieA4ePLwbl3GXMz
4w3Og4TfL6QWRdi4P6ZSSJknf+SXprBYsjYbOpEh0jC6Qf4m36tOmsjiAkv773Eg
F93+7Y0Lc1jzL/pVtvkHL8ScfMG96zKkdN/HCWyVq5H3HFzbJncJ22T8/S9Nf3e1
o9H4HFx4H6j8JDNbdwdaEYkY/7Wf2c6lrUta1c+ROt74BBUBA4eZa7kD4GjOTlml
QOemUAM/AgMBAAECggEAAy4b2vmb9spAQW2b2posUema0ChTe1NZtLjRKwN7qm3s
xixMNA05+OZV4mdpVPTeABtQGdkBzx9yzaIzhdWL+LACQLfrp5xH/RdFSBoM9aQO
cVuS6WV4rrk0j7xw8EggKqHtuCY5w2A+mv2ZRj4fWRjBAs1s/KmAooZNsk6MCYzY
6d5WkB0xF040hyioi4QyvSXVshs2YAIDq6Ldhup1/naw2fqPDYs+5zzs1+kf0zRr
hTCaG5APwgFcYtLVhi8HH13dnDzprI7pPPzJ17F7MWsoFnifbnH5F4gHfAswFP9W
Z2EjdAdeCKiOc3BPLEiL17Kppnh0LNapGFWQwHcrZQKBgQD4or98PwKuE4Y7AJDF
k+CTqvYKhA0C7Ngj2bRcnmUO49oJWv+FM6y7b9s/4u6B1hnvDbiN9RLCjI+79Lcs
mCeEHGU5tW1J8rXe/dvq28q0He2GPAh7iftHPNt9gpDjA/WqzogBFzZQfA0xf0DC
7AM1LKvoEhg7h/1uGRrrnCzQVQKBgQDdHFxjfACz1vTS8StMT8zGTaGemM5AKgai
9tlfaC+fR3e6P9icJUItG+z2dT6oRrbTlaXzm1DswTJq/03Ai6dssMuCKxFN0dzG
PznE9KqU/aXvJb2S3vYioqcSS3k1emmB9ATB2E+vnJtAAPAAjJGAIGIU9we1tFs5
oNAZ1riJQwKBgQDSYAJdgoMl/2coLUZRptnymEkuhKTtwLDxRJeTdoJTov8tw01I
y3xv7Ck7WSwtt5ah6p4pnx+MdZp4kosatHNbGRudRKGAXFj+oRWfFvHgjSIY3lrf
DNUMZbXh8MPfEc6gA7iYE6flWdFf/CgzxbbBG1cpOYY/eMU6jwt0J+TTMQKBgExD
9QYHhoKBeU6tCr82oy4fJsj6ceGl3UYmmNGUsSBiWUSvsvogy9OdVz2nMSZ/xZ3z
dxswjlgrR0Wqq9nnEaemz3slecF6yojC1B1AOvpLBwoW3W2kZAeMTM49pCAzCeNe
FKn7/3hWLyKDcETwN1uXT91lW45sGC8nbcAL1PjbAoGBALswYqveRV9C1uuBzdto
GvmmB6f9/M+pSeDD4DDItrvVLpPd4itsdfuPV21x2h/X4Y3vB04NHG1n5K0V4ngx
BOA2WofOts17unrueXFocBez9RkZ/EQoK7yUmTly8sK4TmM7tLh2lGW22xXfxB0Q
Tf4B4NlHkFvF2ZEnHpowiTpd
-----END PRIVATE KEY-----
"""

SYNTHETIC_MODEL = "Synthetic"
SYNTHETIC_TCB = {"bootloader": 7, "tee": 0, "snp": 23, "microcode": 72}
SYNTHETIC_POLICY = 0x30000
SYNTHETIC_VMPL = 0
SYNTHETIC_MEASUREMENT = (
    hashlib.sha384(b"chutes synthetic SNP measurement v1").hexdigest().upper()
)
SYNTHETIC_ID_KEY_DIGEST = (
    hashlib.sha384(b"chutes synthetic SNP id key v1").hexdigest().upper()
)
SYNTHETIC_REPORT_DATA = ("11" * 32 + "22" * 32).upper()
SYNTHETIC_VCEK_SEED = 42
_VCEK_PRODUCT_NAME_OID = "1.3.6.1.4.1.3704.1.2"

SYNTHETIC_HOST_DATA = hashlib.sha256(b"synthetic host data").digest()
SYNTHETIC_AUTHOR_KEY_DIGEST = hashlib.sha384(b"synthetic author key").digest()
SYNTHETIC_CHIP_ID = hashlib.sha512(b"synthetic chip id").digest()
SYNTHETIC_CPUID = (0x19, 0x11, 0x01)
SYNTHETIC_FIRMWARE = (1, 55, 0)
# Family-19h (Genoa/Milan) TCB_VERSION byte positions.
_TCB_BYTE_LAYOUT = {"bootloader": 0, "tee": 1, "snp": 6, "microcode": 7}
# Turin (family 1Ah) TCB_VERSION byte positions (AMD 56860 rev 1.59 Table 4).
TURIN_TCB_BYTE_LAYOUT = {"fmc": 0, "bootloader": 1, "tee": 2, "snp": 3, "microcode": 7}
# Synthetic Turin values: every component distinct, so a body read in the family-19h layout
# (bootloader <- fmc, tee <- bootloader, snp <- 0) never satisfies a Turin floor by accident.
SYNTHETIC_TURIN_TCB = {"fmc": 1, "bootloader": 9, "tee": 2, "snp": 5, "microcode": 81}
# EPYC 9005 "Turin" CPUID 0x00B00F21 (AMD-SB-3019): family 0Fh + 0Bh = 1Ah, model 02h, stepping 1.
SYNTHETIC_TURIN_CPUID = (0x1A, 0x02, 0x01)
# A Turin CHIP_ID: the 8-byte PSN the VCEK hwID carries (AMD 57230 section 3.1), zero-padded.
SYNTHETIC_TURIN_PSN = hashlib.sha256(b"synthetic turin psn").digest()[:8]
SYNTHETIC_TURIN_CHIP_ID = SYNTHETIC_TURIN_PSN + bytes(56)
_VCEK_FMC_SPL_OID = "1.3.6.1.4.1.3704.1.3.9"
_VCEK_HWID_OID = "1.3.6.1.4.1.3704.1.4"


def pack_synthetic_tcb(
    parts: Mapping[str, int], layout: Mapping[str, int] = _TCB_BYTE_LAYOUT
) -> int:
    """Pack SVN bytes into a TCB_VERSION (default: the family-19h bootloader/tee/snp/microcode
    layout; pass ``TURIN_TCB_BYTE_LAYOUT`` for Turin's five components)."""
    value = 0
    for component, byte in layout.items():
        value |= (int(parts[component]) & 0xFF) << (8 * byte)
    return value


def build_synthetic_snp_report_body(
    *,
    version: int = 3,
    tcb: Mapping[str, int] = SYNTHETIC_TCB,
    committed_tcb: Optional[Mapping[str, int]] = None,
    current_tcb: Optional[Mapping[str, int]] = None,
    launch_tcb: Optional[Mapping[str, int]] = None,
    platform_info: int = 0,
    signing_key_word: int = 0,
    cpuid: Tuple[int, int, int] = SYNTHETIC_CPUID,
    launch_mit_vector: Optional[int] = None,
    current_mit_vector: Optional[int] = None,
    firmware: Tuple[int, int, int] = SYNTHETIC_FIRMWARE,
    policy: int = SYNTHETIC_POLICY,
    vmpl: int = SYNTHETIC_VMPL,
    report_data: str = SYNTHETIC_REPORT_DATA,
    measurement: str = SYNTHETIC_MEASUREMENT,
    host_data: bytes = SYNTHETIC_HOST_DATA,
    id_key_digest: str = SYNTHETIC_ID_KEY_DIGEST,
    author_key_digest: bytes = SYNTHETIC_AUTHOR_KEY_DIGEST,
    chip_id: bytes = SYNTHETIC_CHIP_ID,
    tcb_layout: Mapping[str, int] = _TCB_BYTE_LAYOUT,
) -> bytes:
    """Render the signed body (bytes 0x000..0x29F) of a synthetic SNP report.

    ``tcb`` is REPORTED_TCB; COMMITTED/CURRENT/LAUNCH default to the same value.  ``firmware``
    is (major, minor, build) and is written to both the current and the committed slots.  The
    mitigation vectors are written verbatim (``None`` leaves the slots zero, which is what a
    report older than version 5 carries).  ``tcb_layout`` packs every TCB value (default the
    family-19h layout).  Nothing here signs: the policy vectors carry only this body, and the
    signed fixture builder wraps it with a live signature.
    """
    body = bytearray(0x2A0)
    struct.pack_into("<I", body, 0x00, version)
    struct.pack_into("<Q", body, 0x08, policy)
    struct.pack_into("<I", body, 0x30, vmpl)
    struct.pack_into(
        "<Q", body, 0x38, pack_synthetic_tcb(current_tcb or tcb, tcb_layout)
    )
    struct.pack_into("<Q", body, 0x40, platform_info)
    struct.pack_into("<I", body, 0x48, signing_key_word)
    body[0x50:0x90] = bytes.fromhex(report_data)
    body[0x90:0xC0] = bytes.fromhex(measurement)
    body[0xC0:0xE0] = host_data
    body[0xE0:0x110] = bytes.fromhex(id_key_digest)
    body[0x110:0x140] = author_key_digest
    struct.pack_into("<Q", body, 0x180, pack_synthetic_tcb(tcb, tcb_layout))
    body[0x188:0x18B] = bytes(cpuid)
    body[0x1A0:0x1E0] = chip_id
    struct.pack_into(
        "<Q", body, 0x1E0, pack_synthetic_tcb(committed_tcb or tcb, tcb_layout)
    )
    major, minor, build = firmware
    body[0x1E8:0x1EB] = bytes((build, minor, major))
    body[0x1EC:0x1EF] = bytes((build, minor, major))
    struct.pack_into(
        "<Q", body, 0x1F0, pack_synthetic_tcb(launch_tcb or tcb, tcb_layout)
    )
    struct.pack_into("<Q", body, 0x1F8, launch_mit_vector or 0)
    struct.pack_into("<Q", body, 0x200, current_mit_vector or 0)
    return bytes(body)


def synthetic_vcek_key(seed: int = SYNTHETIC_VCEK_SEED):
    """The deterministic P-384 VCEK key of the synthetic chain (never a real key)."""
    return ec.derive_private_key(seed, ec.SECP384R1())


def sign_synthetic_snp_report(body: bytes, vcek_key=None) -> bytes:
    """Sign a 0x2A0-byte body with the synthetic VCEK key -> a full 1184-byte report.

    RFC 6979 deterministic ECDSA keeps the bytes reproducible across runs; R and S are written
    little-endian in 72-byte fields exactly as AMD firmware lays them out.
    """
    if len(body) != 0x2A0:
        raise ValueError("synthetic SNP report body must be exactly 0x2A0 bytes")
    key = vcek_key or synthetic_vcek_key()
    signature = key.sign(body, ec.ECDSA(hashes.SHA384(), deterministic_signing=True))
    r_value, s_value = decode_dss_signature(signature)
    report = bytearray(1184)
    report[:0x2A0] = body
    report[0x2A0 : 0x2A0 + 72] = r_value.to_bytes(72, "little")
    report[0x2A0 + 72 : 0x2A0 + 144] = s_value.to_bytes(72, "little")
    return bytes(report)


def build_synthetic_snp_report(*, vcek_key=None, **body_fields) -> bytes:
    """Render and sign a synthetic report; keyword arguments are the body writer's.

    Defaults produce a v3 report at the Genoa code floor whose COMMITTED/CURRENT/LAUNCH TCB equal
    REPORTED, with the synthetic CPUID and firmware version, no PLATFORM_INFO bits, a VCEK
    signing-key word and zero mitigation vectors.
    """
    return sign_synthetic_snp_report(
        build_synthetic_snp_report_body(**body_fields), vcek_key
    )


@dataclass(frozen=True)
class SyntheticSnpBundle:
    report: bytes
    vcek_der: bytes
    ask_pem: bytes
    ark_pem: bytes
    ca_pem: bytes
    crl_der: bytes
    aux: bytes
    ark_spki_sha384: str
    model: str = SYNTHETIC_MODEL
    product_name: Optional[str] = SYNTHETIC_MODEL


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _certificate(
    public_key,
    subject: x509.Name,
    issuer: x509.Name,
    issuer_key,
    serial: int,
    *,
    is_ca: bool,
    extensions=(),
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(serial)
        .not_valid_before(datetime(2025, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2045, 1, 1, tzinfo=timezone.utc))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    for oid, value in extensions:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(ObjectIdentifier(oid), value),
            critical=False,
        )
    return builder.sign(issuer_key, hashes.SHA384())


def synthetic_issuer_key():
    """The embedded RSA test key that signs the synthetic ARK, ASK, VCEK and CRLs."""
    return serialization.load_pem_private_key(
        _SYNTHETIC_RSA_PRIVATE_KEY_PEM, password=None
    )


def build_synthetic_snp_crl(
    bundle: "SyntheticSnpBundle",
    *,
    issuer: str = "ask",
    revoked_serials=(),
    issuer_key=None,
) -> bytes:
    """A CRL (DER) issued by the bundle's ARK or ASK listing ``revoked_serials``.

    Synthetic serials: ARK 1, ASK 2, VCEK 3. An ``issuer="ark"`` CRL is the shape of AMD's
    per-product KDS CRL (which lists ASK serials); ``issuer="ask"`` is a leaf-governing CRL.
    """
    key = issuer_key or synthetic_issuer_key()
    certificate = x509.load_pem_x509_certificate(
        bundle.ark_pem if issuer == "ark" else bundle.ask_pem
    )
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(certificate.subject)
        .last_update(datetime(2025, 1, 1, tzinfo=timezone.utc))
        .next_update(datetime(2045, 1, 1, tzinfo=timezone.utc))
    )
    for serial in revoked_serials:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(datetime(2025, 6, 1, tzinfo=timezone.utc))
            .build()
        )
    return builder.sign(key, hashes.SHA384()).public_bytes(serialization.Encoding.DER)


_DEFAULT_PRODUCT_NAME = object()


def _der_integer(value: int) -> bytes:
    """A DER INTEGER for an SPL byte (0..255), as AMD encodes the VCEK TCB extensions."""
    if not 0 <= value <= 0xFF:
        raise ValueError("synthetic SPL must be a byte")
    content = bytes([value]) if value < 0x80 else b"\x00" + bytes([value])
    return b"\x02" + bytes([len(content)]) + content


def build_synthetic_snp_bundle(
    *,
    model: str = SYNTHETIC_MODEL,
    product_name=_DEFAULT_PRODUCT_NAME,
    issuer_key=None,
    vcek_seed: int = SYNTHETIC_VCEK_SEED,
    leaf_common_name: Optional[str] = None,
    ask_common_name: Optional[str] = None,
    ark_common_name: Optional[str] = None,
    report_fields: Optional[Mapping[str, object]] = None,
    vcek_tcb: Mapping[str, int] = SYNTHETIC_TCB,
    vcek_hwid: Optional[bytes] = None,
) -> SyntheticSnpBundle:
    """Build a synthetic ARK -> ASK -> VCEK chain, CRL, GHCB table and signed report.

    ``model`` names the synthetic processor family (certificate CNs ``ARK-<model>``,
    ``ASK-<model>``, ``VCEK-<model>``); ``product_name`` is the VCEK productName extension
    (OID 1.3.6.1.4.1.3704.1.2, IA5String) and defaults to ``model``; ``None`` omits the
    extension.  ``issuer_key`` (default: the embedded RSA test key) signs ARK/ASK/VCEK and the
    CRL; ``vcek_seed`` derives the P-384 VCEK key.  ``report_fields`` are body-writer overrides.
    ``vcek_tcb`` are the VCEK's SPL extensions (a ``fmc`` key adds Turin's fmcSPL OID
    1.3.6.1.4.1.3704.1.3.9) and ``vcek_hwid`` the raw hwID extension (omitted when None).
    """
    if product_name is _DEFAULT_PRODUCT_NAME:
        product_name = model
    if issuer_key is None:
        issuer_key = serialization.load_pem_private_key(
            _SYNTHETIC_RSA_PRIVATE_KEY_PEM, password=None
        )
    vcek_key = synthetic_vcek_key(vcek_seed)
    ark_name = _name(ark_common_name or f"ARK-{model}")
    ark = _certificate(
        issuer_key.public_key(),
        ark_name,
        ark_name,
        issuer_key,
        1,
        is_ca=True,
    )
    ask = _certificate(
        issuer_key.public_key(),
        _name(ask_common_name or f"ASK-{model}"),
        ark.subject,
        issuer_key,
        2,
        is_ca=True,
    )
    tcb_oids = (
        ("1.3.6.1.4.1.3704.1.3.1", "bootloader"),
        ("1.3.6.1.4.1.3704.1.3.2", "tee"),
        ("1.3.6.1.4.1.3704.1.3.3", "snp"),
        ("1.3.6.1.4.1.3704.1.3.8", "microcode"),
    )
    if "fmc" in vcek_tcb:
        tcb_oids = ((_VCEK_FMC_SPL_OID, "fmc"),) + tcb_oids
    tcb_extensions = [
        (oid, _der_integer(vcek_tcb[component])) for oid, component in tcb_oids
    ]
    if vcek_hwid is not None:
        tcb_extensions.append((_VCEK_HWID_OID, bytes(vcek_hwid)))
    if product_name is not None:
        encoded_name = product_name.encode("ascii")
        tcb_extensions.append(
            (
                _VCEK_PRODUCT_NAME_OID,
                b"\x16" + bytes([len(encoded_name)]) + encoded_name,
            )
        )
    vcek = _certificate(
        vcek_key.public_key(),
        _name(leaf_common_name or f"VCEK-{model}"),
        ask.subject,
        issuer_key,
        3,
        is_ca=False,
        extensions=tcb_extensions,
    )

    report = build_synthetic_snp_report(vcek_key=vcek_key, **dict(report_fields or {}))

    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ask.subject)
        .last_update(datetime(2025, 1, 1, tzinfo=timezone.utc))
        .next_update(datetime(2045, 1, 1, tzinfo=timezone.utc))
        .sign(issuer_key, hashes.SHA384())
    )
    certs = [
        vcek.public_bytes(serialization.Encoding.DER),
        ask.public_bytes(serialization.Encoding.DER),
        ark.public_bytes(serialization.Encoding.DER),
    ]
    header_size = 24 * 4
    aux = bytearray(header_size + sum(len(cert) for cert in certs))
    cert_offset = header_size
    for index, cert_der in enumerate(certs):
        entry_offset = index * 24
        aux[entry_offset : entry_offset + 16] = bytes([index + 1]) * 16
        struct.pack_into("<II", aux, entry_offset + 16, cert_offset, len(cert_der))
        aux[cert_offset : cert_offset + len(cert_der)] = cert_der
        cert_offset += len(cert_der)

    ark_spki = ark.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    ask_pem = ask.public_bytes(serialization.Encoding.PEM)
    ark_pem = ark.public_bytes(serialization.Encoding.PEM)
    return SyntheticSnpBundle(
        report=report,
        vcek_der=certs[0],
        ask_pem=ask_pem,
        ark_pem=ark_pem,
        ca_pem=ask_pem + ark_pem,
        crl_der=crl.public_bytes(serialization.Encoding.DER),
        aux=bytes(aux),
        ark_spki_sha384=hashlib.sha384(ark_spki).hexdigest(),
        model=model,
        product_name=product_name,
    )


SYNTHETIC_SNP_BUNDLE = build_synthetic_snp_bundle()
