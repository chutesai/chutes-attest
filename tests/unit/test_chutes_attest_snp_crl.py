import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

_REPO = Path(__file__).resolve().parents[2]
_ATTEST_SRC = _REPO
if str(_ATTEST_SRC) not in sys.path:
    sys.path.insert(0, str(_ATTEST_SRC))

from chutes_attest import snp_verify  # noqa: E402
from chutes_attest.quote import QuoteParseError  # noqa: E402


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _certificate(subject_key, issuer_key, *, subject, issuer, is_ca):
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .sign(issuer_key, hashes.SHA256())
    )


def _crl(issuer, key, *, expired=False, future=False, revoked=None):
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
    return builder.sign(key, hashes.SHA256())


def _chain():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = _certificate(
        key,
        key,
        subject=_name("ARK-test"),
        issuer=_name("ARK-test"),
        is_ca=True,
    )
    leaf = _certificate(
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        key,
        subject=_name("VCEK-test"),
        issuer=issuer.subject,
        is_ca=False,
    )
    return key, issuer, leaf


def _cache_entry(crl, issuer):
    content = crl.public_bytes(serialization.Encoding.DER)
    return snp_verify._cache_record(content, crl, issuer)


@pytest.fixture(autouse=True)
def _clear_crl_cache():
    snp_verify._CRL_CACHE.clear()
    yield
    snp_verify._CRL_CACHE.clear()


@pytest.mark.asyncio
async def test_standalone_revoked_vcek_fails_closed():
    key, issuer, leaf = _chain()
    revoked = _crl(issuer, key, revoked=leaf).public_bytes(serialization.Encoding.DER)
    with patch.object(
        snp_verify, "_fetch_crl", new_callable=AsyncMock, return_value=revoked
    ):
        with pytest.raises(QuoteParseError, match="revoked"):
            await snp_verify._check_revocation(leaf, issuer, issuer, "Genoa", timeout=1)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [({"expired": True}, "expired"), ({"future": True}, "not yet valid")],
)
def test_standalone_crl_rejects_expired_and_future_lists(kwargs, message):
    key, issuer, _leaf = _chain()
    with pytest.raises(QuoteParseError, match=message):
        snp_verify._check_crl_freshness(_crl(issuer, key, **kwargs))


@pytest.mark.asyncio
async def test_standalone_fresh_cache_survives_kds_outage():
    key, issuer, leaf = _chain()
    snp_verify._CRL_CACHE["Genoa"] = _cache_entry(_crl(issuer, key), issuer)
    with patch.object(
        snp_verify,
        "_fetch_crl",
        new_callable=AsyncMock,
        side_effect=OSError("KDS unavailable"),
    ) as fetch:
        await snp_verify._check_revocation(leaf, issuer, issuer, "Genoa", timeout=1)
    fetch.assert_not_awaited()


@pytest.mark.asyncio
async def test_standalone_recently_expired_cache_survives_only_a_real_kds_outage():
    key, issuer, leaf = _chain()
    snp_verify._CRL_CACHE["Genoa"] = _cache_entry(
        _crl(issuer, key, expired=True), issuer
    )
    with patch.object(
        snp_verify,
        "_fetch_crl",
        new_callable=AsyncMock,
        side_effect=OSError("KDS unavailable"),
    ) as fetch:
        await snp_verify._check_revocation(
            leaf,
            issuer,
            issuer,
            "Genoa",
            timeout=1,
            outage_grace_seconds=120,
        )
    fetch.assert_awaited_once_with("Genoa", 1)


@pytest.mark.asyncio
async def test_standalone_grace_never_masks_malformed_kds_status():
    key, issuer, leaf = _chain()
    snp_verify._CRL_CACHE["Genoa"] = _cache_entry(
        _crl(issuer, key, expired=True), issuer
    )
    with patch.object(
        snp_verify,
        "_fetch_crl",
        new_callable=AsyncMock,
        return_value=b"not a CRL",
    ):
        with pytest.raises(QuoteParseError, match="malformed"):
            await snp_verify._check_revocation(
                leaf,
                issuer,
                issuer,
                "Genoa",
                timeout=1,
                outage_grace_seconds=120,
            )


@pytest.mark.asyncio
async def test_standalone_crl_signature_must_match_named_issuer():
    key, issuer, leaf = _chain()
    wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = _crl(issuer, wrong_key).public_bytes(serialization.Encoding.DER)
    with patch.object(
        snp_verify, "_fetch_crl", new_callable=AsyncMock, return_value=forged
    ):
        with pytest.raises(QuoteParseError, match="signature or issuer"):
            await snp_verify._check_revocation(leaf, issuer, issuer, "Genoa", timeout=1)


@pytest.mark.asyncio
async def test_standalone_expired_cache_never_extends_trust_during_outage():
    key, issuer, leaf = _chain()
    stale = _crl(issuer, key, expired=True)
    snp_verify._CRL_CACHE["Genoa"] = _cache_entry(stale, issuer)
    with patch.object(
        snp_verify,
        "_fetch_crl",
        new_callable=AsyncMock,
        side_effect=OSError("KDS unavailable"),
    ):
        with pytest.raises(QuoteParseError, match="no authenticated current"):
            await snp_verify._check_revocation(
                leaf,
                issuer,
                issuer,
                "Genoa",
                timeout=1,
                outage_grace_seconds=30,
            )
    assert "Genoa" not in snp_verify._CRL_CACHE


def test_standalone_crl_grace_is_hard_capped():
    key, issuer, _leaf = _chain()
    with pytest.raises(QuoteParseError, match="safe maximum"):
        snp_verify._check_crl_freshness(
            _crl(issuer, key),
            outage_grace_seconds=snp_verify.MAX_CRL_OUTAGE_GRACE_SECONDS + 1,
        )


@pytest.mark.asyncio
async def test_standalone_poisoned_cache_is_deleted_before_authenticated_refresh():
    key, issuer, leaf = _chain()
    wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = _crl(issuer, wrong_key)
    snp_verify._CRL_CACHE["Genoa"] = _cache_entry(forged, issuer)
    fresh = _crl(issuer, key)
    fresh_der = fresh.public_bytes(serialization.Encoding.DER)

    with patch.object(
        snp_verify, "_fetch_crl", new_callable=AsyncMock, return_value=fresh_der
    ) as fetch:
        await snp_verify._check_revocation(leaf, issuer, issuer, "Genoa", timeout=1)

    fetch.assert_awaited_once_with("Genoa", 1)
    cached, cached_issuer = snp_verify._load_cached_crl(
        snp_verify._CRL_CACHE["Genoa"], issuer, issuer
    )
    assert cached.is_signature_valid(issuer.public_key())
    assert cached_issuer is issuer


@pytest.mark.asyncio
async def test_standalone_forged_fetch_is_never_cached():
    _key, issuer, leaf = _chain()
    wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = _crl(issuer, wrong_key).public_bytes(serialization.Encoding.DER)
    with patch.object(
        snp_verify, "_fetch_crl", new_callable=AsyncMock, return_value=forged
    ):
        with pytest.raises(QuoteParseError, match="signature or issuer"):
            await snp_verify._check_revocation(leaf, issuer, issuer, "Genoa", timeout=1)
    assert snp_verify._CRL_CACHE == {}
