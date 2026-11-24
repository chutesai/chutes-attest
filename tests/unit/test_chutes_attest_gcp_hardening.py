import asyncio
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID, ObjectIdentifier

_REPO = Path(__file__).resolve().parents[2]
_ATTEST_SRC = _REPO
if str(_ATTEST_SRC) not in sys.path:
    sys.path.insert(0, str(_ATTEST_SRC))

from chutes_attest import gcp_vtpm  # noqa: E402
from chutes_attest.quote import QuoteParseError  # noqa: E402

GOOGLE_CA_URL = (
    "http://privateca-content-01234567-0000-1111-2222-0123456789ab."
    "storage.googleapis.com/path/ca.crt"
)
EXPECTED_SECURITY_FLAGS = {2: True, 3: False, 4: False, 5: False}
GCP_ASSETS = _REPO / "tests" / "assets" / "snp"


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/ca.crt",
        "http://169.254.169.254/ca.crt",
        "http://metadata.google.internal/ca.crt",
        "http://user@privateca-content-a.storage.googleapis.com/ca.crt",
        "http://privateca-content-a.storage.googleapis.com:8080/ca.crt",
        "http://evil.example/ca.crt",
    ],
)
def test_standalone_google_ca_allowlist_rejects_ssrf_targets(url):
    with pytest.raises(QuoteParseError, match="allowlist|invalid"):
        gcp_vtpm._validate_google_ca_url(url)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "address", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "fe80::1"]
)
async def test_standalone_fetch_rejects_private_and_link_local_dns(address):
    loop = asyncio.get_running_loop()
    with patch.object(
        loop,
        "getaddrinfo",
        new=AsyncMock(return_value=[(2, 1, 6, "", (address, 0))]),
    ):
        with pytest.raises(QuoteParseError, match="non-public"):
            await gcp_vtpm._public_google_ca_addresses(
                "privateca-content-a.storage.googleapis.com"
            )


@pytest.mark.asyncio
async def test_standalone_fetch_pins_public_address_against_dns_rebinding():
    loop = asyncio.get_running_loop()
    resolver = AsyncMock(
        side_effect=[
            [(2, 1, 6, "", ("8.8.8.8", 0))],
            [(2, 1, 6, "", ("169.254.169.254", 0))],
        ]
    )
    request = AsyncMock(return_value=b"certificate")
    with (
        patch.object(loop, "getaddrinfo", new=resolver),
        patch.object(gcp_vtpm, "_request_google_ca_address", request),
    ):
        content = await gcp_vtpm._fetch_google_ca_object(GOOGLE_CA_URL)
    assert content == b"certificate"
    assert resolver.await_count == 1
    assert request.await_args.args[1] == "8.8.8.8"


class _Writer:
    def write(self, _data):
        pass

    async def drain(self):
        pass

    def close(self):
        pass

    async def wait_closed(self):
        pass


@pytest.mark.asyncio
async def test_standalone_fetch_refuses_redirect():
    reader = asyncio.StreamReader()
    reader.feed_data(
        b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\n"
        b"Content-Length: 0\r\n\r\n"
    )
    reader.feed_eof()
    with patch.object(
        asyncio,
        "open_connection",
        new=AsyncMock(return_value=(reader, _Writer())),
    ):
        with pytest.raises(QuoteParseError, match="redirects are forbidden"):
            await gcp_vtpm._request_google_ca_address(
                GOOGLE_CA_URL,
                "8.8.8.8",
                method="GET",
                body=b"",
                content_type=None,
            )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response",
    [
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: "
            + str(gcp_vtpm._MAX_GOOGLE_CA_OBJECT_BYTES + 1).encode()
            + b"\r\n\r\n"
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            + f"{gcp_vtpm._MAX_GOOGLE_CA_OBJECT_BYTES + 1:x}\r\n".encode()
        ),
    ],
)
async def test_standalone_fetch_rejects_oversized_objects_before_read(response):
    reader = asyncio.StreamReader()
    reader.feed_data(response)
    reader.feed_eof()
    with patch.object(
        asyncio,
        "open_connection",
        new=AsyncMock(return_value=(reader, _Writer())),
    ):
        with pytest.raises(QuoteParseError, match="too large"):
            await gcp_vtpm._request_google_ca_address(
                GOOGLE_CA_URL,
                "8.8.8.8",
                method="GET",
                body=b"",
                content_type=None,
            )


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _der_length(length):
    if length < 128:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der(tag, content):
    return bytes([tag]) + _der_length(len(content)) + content


def _der_integer(value):
    encoded = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if encoded[0] & 0x80:
        encoded = b"\x00" + encoded
    return _der(0x02, encoded)


def _google_identity_der(security_flags):
    security = b"".join(
        [
            _der(0xA0, _der_integer(0)),
            _der(0xA1, _der(0x01, b"\xff")),
            *[
                _der(0xA0 + tag, _der(0x01, b"\xff" if value else b"\x00"))
                for tag, value in security_flags.items()
            ],
        ]
    )
    return _der(
        0x30,
        _der(0x0C, b"us-central1-a")
        + _der_integer(100000000001)
        + _der(0x0C, b"example-project")
        + _der_integer(1000000000000000001)
        + _der(0x0C, b"example-instance")
        + _der(0xA0, _der(0x30, security)),
    )


def _ak_key_usage(**overrides):
    values = {
        "digital_signature": True,
        "content_commitment": False,
        "key_encipherment": False,
        "data_encipherment": False,
        "key_agreement": False,
        "key_cert_sign": False,
        "crl_sign": False,
        "encipher_only": None,
        "decipher_only": None,
    }
    values.update(overrides)
    if values["key_agreement"]:
        values["encipher_only"] = bool(values["encipher_only"])
        values["decipher_only"] = bool(values["decipher_only"])
    return x509.KeyUsage(**values)


def _google_ak(key_usage):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.LOCALITY_NAME, "us-central1-a"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Google Compute Engine"),
            x509.NameAttribute(
                NameOID.ORGANIZATIONAL_UNIT_NAME, "example-project"
            ),
            x509.NameAttribute(NameOID.COMMON_NAME, "1000000000000000001"),
        ]
    )
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(key_usage, critical=True)
        .add_extension(
            x509.UnrecognizedExtension(
                ObjectIdentifier("1.3.6.1.4.1.11129.2.1.21"),
                _google_identity_der(EXPECTED_SECURITY_FLAGS),
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )


def _certificate(
    subject_key,
    issuer_key,
    *,
    subject,
    issuer,
    is_ca,
    crl_url=None,
    ocsp_url=None,
):
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if crl_url:
        builder = builder.add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        full_name=[x509.UniformResourceIdentifier(crl_url)],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]
            ),
            critical=False,
        )
    if ocsp_url:
        builder = builder.add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        x509.AuthorityInformationAccessOID.OCSP,
                        x509.UniformResourceIdentifier(ocsp_url),
                    )
                ]
            ),
            critical=False,
        )
    return builder.sign(issuer_key, hashes.SHA256())


def _crl(
    issuer,
    issuer_key,
    revoked=None,
    *,
    expired=False,
    future=False,
):
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer.subject)
        .last_update(now + timedelta(minutes=1) if future else now - timedelta(hours=2))
        .next_update(
            now + timedelta(hours=2)
            if future
            else (now - timedelta(minutes=1) if expired else now + timedelta(hours=2))
        )
    )
    if revoked is not None:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(revoked.serial_number)
            .revocation_date(now - timedelta(minutes=1))
            .build()
        )
    return builder.sign(issuer_key, hashes.SHA256())


def _revoked_ocsp_response(cert, issuer, issuer_key):
    now = datetime.now(timezone.utc)
    return (
        ocsp.OCSPResponseBuilder()
        .add_response(
            cert=cert,
            issuer=issuer,
            algorithm=hashes.SHA256(),
            cert_status=ocsp.OCSPCertStatus.REVOKED,
            this_update=now - timedelta(minutes=1),
            next_update=now + timedelta(hours=1),
            revocation_time=now - timedelta(minutes=2),
            revocation_reason=x509.ReasonFlags.key_compromise,
        )
        .responder_id(ocsp.OCSPResponderEncoding.HASH, issuer)
        .sign(issuer_key, hashes.SHA256())
    )


@pytest.mark.asyncio
async def test_standalone_advertised_crl_revoked_certificate_fails_closed():
    issuer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = _certificate(
        issuer_key,
        issuer_key,
        subject=_name("issuer"),
        issuer=_name("issuer"),
        is_ca=True,
    )
    leaf = _certificate(
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        issuer_key,
        subject=_name("leaf"),
        issuer=issuer.subject,
        is_ca=False,
        crl_url=GOOGLE_CA_URL,
    )
    revoked = _crl(issuer, issuer_key, leaf).public_bytes(serialization.Encoding.DER)
    with patch.object(
        gcp_vtpm,
        "_fetch_google_ca_object",
        new_callable=AsyncMock,
        return_value=revoked,
    ):
        with pytest.raises(QuoteParseError, match="revoked"):
            await gcp_vtpm._check_certificate_revocation(leaf, issuer, "leaf")


@pytest.mark.asyncio
@pytest.mark.parametrize("crl_kwargs", [{"expired": True}, {"future": True}])
async def test_standalone_advertised_stale_or_future_crl_fails_closed(crl_kwargs):
    issuer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = _certificate(
        issuer_key,
        issuer_key,
        subject=_name("issuer"),
        issuer=_name("issuer"),
        is_ca=True,
    )
    leaf = _certificate(
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        issuer_key,
        subject=_name("leaf"),
        issuer=issuer.subject,
        is_ca=False,
        crl_url=GOOGLE_CA_URL,
    )
    stale = _crl(issuer, issuer_key, **crl_kwargs).public_bytes(
        serialization.Encoding.DER
    )
    with patch.object(
        gcp_vtpm,
        "_fetch_google_ca_object",
        new_callable=AsyncMock,
        return_value=stale,
    ):
        with pytest.raises(QuoteParseError, match="not current"):
            await gcp_vtpm._check_certificate_revocation(leaf, issuer, "leaf")


@pytest.mark.asyncio
async def test_standalone_advertised_revocation_fetch_failure_fails_closed():
    issuer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = _certificate(
        issuer_key,
        issuer_key,
        subject=_name("issuer"),
        issuer=_name("issuer"),
        is_ca=True,
    )
    leaf = _certificate(
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        issuer_key,
        subject=_name("leaf"),
        issuer=issuer.subject,
        is_ca=False,
        crl_url=GOOGLE_CA_URL,
    )
    with patch.object(
        gcp_vtpm,
        "_fetch_google_ca_object",
        new_callable=AsyncMock,
        side_effect=OSError("status service unavailable"),
    ):
        with pytest.raises(
            QuoteParseError, match="Could not establish fresh revocation"
        ):
            await gcp_vtpm._check_certificate_revocation(leaf, issuer, "leaf")


@pytest.mark.asyncio
async def test_standalone_advertised_ocsp_revoked_certificate_fails_closed():
    issuer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = _certificate(
        issuer_key,
        issuer_key,
        subject=_name("issuer"),
        issuer=_name("issuer"),
        is_ca=True,
    )
    leaf = _certificate(
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        issuer_key,
        subject=_name("leaf"),
        issuer=issuer.subject,
        is_ca=False,
        ocsp_url=GOOGLE_CA_URL,
    )
    revoked = _revoked_ocsp_response(leaf, issuer, issuer_key).public_bytes(
        serialization.Encoding.DER
    )
    with patch.object(
        gcp_vtpm,
        "_fetch_google_ca_object",
        new_callable=AsyncMock,
        return_value=revoked,
    ):
        with pytest.raises(QuoteParseError, match="revoked"):
            await gcp_vtpm._check_certificate_revocation(leaf, issuer, "leaf")


@pytest.mark.asyncio
async def test_standalone_missing_revocation_mechanism_is_explicit_not_advertised():
    now = datetime.now(timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = (
        x509.CertificateBuilder()
        .subject_name(_name("issuer"))
        .issuer_name(_name("issuer"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(_name("leaf"))
        .issuer_name(issuer.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    assert (
        await gcp_vtpm._check_certificate_revocation(leaf, issuer, "leaf")
        == "revocation_not_advertised"
    )


@pytest.mark.parametrize(
    "security_flags",
    [
        {2: True, 3: False, 4: False},
        {2: True, 3: False, 4: False, 5: False, 6: False},
    ],
)
def test_standalone_requires_exact_signed_security_flag_tags(security_flags):
    with pytest.raises(QuoteParseError, match="flag|unknown"):
        gcp_vtpm._parse_google_instance_identity(_google_identity_der(security_flags))


def test_standalone_rejects_flipped_pinned_security_flag():
    identity = gcp_vtpm._parse_google_instance_identity(
        _google_identity_der(EXPECTED_SECURITY_FLAGS)
    )
    with pytest.raises(QuoteParseError, match="do not match"):
        gcp_vtpm._check_google_security_flag_policy(
            identity,
            {2: False, 3: False, 4: False, 5: False},
        )


@pytest.mark.parametrize(
    "overrides",
    [
        {"digital_signature": False},
        {"content_commitment": True},
        {"key_encipherment": True},
        {"data_encipherment": True},
        {"key_agreement": True},
        {"key_agreement": True, "encipher_only": True},
        {"key_agreement": True, "decipher_only": True},
        {"key_cert_sign": True},
        {"crl_sign": True},
    ],
)
def test_standalone_google_ak_key_usage_is_exact_attestation_signing(overrides):
    with pytest.raises(QuoteParseError, match="keyUsage"):
        gcp_vtpm._check_google_ak_constraints(_google_ak(_ak_key_usage(**overrides)))
