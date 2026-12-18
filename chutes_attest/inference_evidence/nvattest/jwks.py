"""NRAS token verification against NVIDIA's key set up to a pinned anchor, and the single JWKS fetch.

SDK-free, with a verified certificate chain: ``verify_token`` uses PyJWT and ``cryptography`` only, and imports
nothing from the NVIDIA SDK, so the same module verifies a stored token offline (the runner VM's I7 and the client's
R7 re-check) as it verifies a fresh one here.

``verify_token(token, jwks, anchors=..., now=...)`` accepts a token only when all of these hold:
- its header names a ``kid`` of 1..256 characters, and exactly one key of the set carries that ``kid``;
- that key's ``x5c`` is a list of 1..``MAX_X5C`` base64 DER certificates;
- every link of the ``x5c`` verifies: each certificate is issued by the next one (issuer name and signature,
  ``Certificate.verify_directly_issued_by``), and each issuing certificate is a CA (``basicConstraints`` CA, its
  ``pathLenConstraint`` respected, ``keyCertSign`` when it states a ``keyUsage``);
- a certificate of the ``x5c`` is a pinned anchor: the sha256 of its DER is in ``anchors`` (the policy's
  ``signer.x5c_anchor_sha256s``). NRAS's key set carries two certificates per key, the signing certificate and the
  NVIDIA Attestation Service GPU intermediate that issued it; NVIDIA's root (``NVIDIA Attestation Service CA 001``)
  is not in the ``x5c``, so the pinned anchors are the intermediates;
- the signing certificate (``x5c[0]``) holds a P-384 key, with ``digitalSignature`` when it states a ``keyUsage``;
- the token is an ES384 JWS under that key (``jwt.decode`` with ``algorithms=["ES384"]``) whose claims are an object
  with integer ``iat`` and ``exp``;
- every certificate of the ``x5c`` is valid at the token's ``iat``;
- ``now`` (default: the current time, ``current_time()``) is before ``exp``. An offline re-check passes the time it
  recorded. ``nbf`` is not checked (as NVIDIA's SDK does not).

Anything else is a decided negative (:class:`TokenError`).

``fetch_jwks``: ONE fetch per run, after a TRUE ``attest()``: ``requests.get(<origin>/.well-known/jwks.json,
timeout=10, allow_redirects=False)`` (the URL NVIDIA's SDK derives, ``nras_utils.create_jwks_url``). Anything other
than a 200 answer whose body is a JSON object with a ``keys`` list -- a transport exception, any other status (a
redirect is not followed) or a malformed body -- is :class:`VerifierUnavailable` (``jwks: ...``; exit 2): NRAS judged
the evidence moments earlier, so the evidence can neither select nor influence this answer. ``requests`` is imported
by the fetch only, so token verification imports no network library.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Iterable, Optional

import jwt
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec

JWKS_TIMEOUT_SECONDS = 10
JWKS_PATH = "/.well-known/jwks.json"
MAX_KID_LENGTH = 256
MAX_X5C = 8
SIGNATURE_ALGORITHM = "ES384"


class VerifierUnavailable(Exception):
    """No verdict: the canonical unavailable document with ``reason`` (exit 2)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class TokenError(ValueError):
    """An NRAS token that does not verify against the key set up to a pinned anchor (decided negative)."""


def jwks_url(verifier_url: str) -> str:
    """``<scheme>://<netloc>/.well-known/jwks.json`` of the verifier URL (NVIDIA's ``create_jwks_url``)."""

    parsed = urllib.parse.urlparse(verifier_url)
    return f"{parsed.scheme}://{parsed.netloc}{JWKS_PATH}"


def fetch_jwks(verifier_url: str) -> dict:
    import requests

    url = jwks_url(verifier_url)
    try:
        response = requests.get(
            url, timeout=JWKS_TIMEOUT_SECONDS, allow_redirects=False
        )
    except requests.RequestException as exc:
        raise VerifierUnavailable(
            f"jwks: {type(exc).__name__}: {str(exc)[:200]}"
        ) from exc
    status = getattr(response, "status_code", None)
    if status != 200:
        raise VerifierUnavailable(f"jwks: HTTP {status}")
    try:
        body = response.json()
    except ValueError as exc:
        raise VerifierUnavailable("jwks: the answer is not JSON") from exc
    if not isinstance(body, dict) or not isinstance(body.get("keys"), list):
        raise VerifierUnavailable("jwks: the answer is not a JSON key set")
    return body


def current_time() -> int:
    """The verification time when the caller passes none (the single clock read; tests replace it)."""

    return int(time.time())


@dataclass(frozen=True)
class VerifiedToken:
    claims: dict
    kid: str
    signer_x5c_sha256: str
    anchor_x5c_sha256: str


def _integer(value: Any) -> Optional[int]:
    """``value`` when it is a JSON integer (``bool`` is not), else ``None``."""

    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _key_for(jwks: Any, kid: str) -> dict:
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list):
        raise TokenError("the key set is not a JSON key set")
    matching = [key for key in keys if isinstance(key, dict) and key.get("kid") == kid]
    if not matching:
        raise TokenError(f"no key for kid {kid!r}")
    if len(matching) > 1:
        raise TokenError(f"the key set names kid {kid!r} more than once")
    return matching[0]


def _certificates(key: dict, kid: str) -> tuple[list[x509.Certificate], list[str]]:
    chain = key.get("x5c")
    if not isinstance(chain, list) or not 1 <= len(chain) <= MAX_X5C:
        raise TokenError(
            f"the key of kid {kid!r} has no x5c of 1..{MAX_X5C} certificates"
        )
    certificates: list[x509.Certificate] = []
    digests: list[str] = []
    for position, text in enumerate(chain):
        try:
            if not isinstance(text, str):
                raise TypeError("not text")
            der = base64.b64decode(text, validate=True)
            certificate = x509.load_der_x509_certificate(der)
        except (binascii.Error, ValueError, TypeError) as exc:
            raise TokenError(
                f"x5c[{position}] of kid {kid!r} is not a DER certificate"
            ) from exc
        certificates.append(certificate)
        # The digest of the DER bytes exactly as the key set serves them (the pins are computed the same way).
        digests.append(hashlib.sha256(der).hexdigest())
    return certificates, digests


def _verify_links(certificates: list[x509.Certificate], kid: str) -> None:
    for position in range(len(certificates) - 1):
        subject, issuer = certificates[position], certificates[position + 1]
        try:
            subject.verify_directly_issued_by(issuer)
        except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm) as exc:
            raise TokenError(
                f"x5c[{position}] of kid {kid!r} is not issued by x5c[{position + 1}]: "
                f"{type(exc).__name__}"
            ) from exc
        try:
            constraints = issuer.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
        except x509.ExtensionNotFound as exc:
            raise TokenError(
                f"x5c[{position + 1}] of kid {kid!r} issues a certificate but is not a CA"
            ) from exc
        if not constraints.ca:
            raise TokenError(
                f"x5c[{position + 1}] of kid {kid!r} issues a certificate but is not a CA"
            )
        # The CAs between the signing certificate and this issuer (RFC 5280 §4.2.1.9).
        below = position
        if constraints.path_length is not None and below > constraints.path_length:
            raise TokenError(
                f"x5c[{position + 1}] of kid {kid!r} exceeds its path length constraint"
            )
        try:
            usage = issuer.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound:
            usage = None
        if usage is not None and not usage.key_cert_sign:
            raise TokenError(
                f"x5c[{position + 1}] of kid {kid!r} may not sign certificates"
            )


def _signing_key(certificate: x509.Certificate, kid: str) -> ec.EllipticCurvePublicKey:
    key = certificate.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP384R1
    ):
        raise TokenError(f"the signing certificate of kid {kid!r} holds no P-384 key")
    try:
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        usage = None
    if usage is not None and not usage.digital_signature:
        raise TokenError(f"the signing certificate of kid {kid!r} may not sign")
    return key


def _valid_at(certificates: list[x509.Certificate], instant: int, kid: str) -> None:
    for position, certificate in enumerate(certificates):
        before = int(certificate.not_valid_before_utc.timestamp())
        after = int(certificate.not_valid_after_utc.timestamp())
        if not before <= instant <= after:
            raise TokenError(
                f"x5c[{position}] of kid {kid!r} is not valid at the token's iat"
            )


def verify_token(
    token: object,
    jwks: Any,
    *,
    anchors: Iterable[str],
    now: Optional[int] = None,
) -> VerifiedToken:
    """Verify one NRAS token (module docstring); raises :class:`TokenError`."""

    pinned = frozenset(anchors)
    if not pinned:
        raise TokenError("no x5c anchor is pinned")
    if not isinstance(token, str) or not token:
        raise TokenError("token is not a string")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise TokenError(f"token header is unreadable: {type(exc).__name__}") from exc
    kid = header.get("kid")
    if not isinstance(kid, str) or not (1 <= len(kid) <= MAX_KID_LENGTH):
        raise TokenError("token carries no usable kid")
    key = _key_for(jwks, kid)
    certificates, digests = _certificates(key, kid)
    _verify_links(certificates, kid)
    anchor = next((digest for digest in digests if digest in pinned), None)
    if anchor is None:
        raise TokenError(f"the x5c of kid {kid!r} reaches no pinned anchor")
    public_key = _signing_key(certificates[0], kid)
    try:
        claims = jwt.decode(
            token,
            public_key,
            algorithms=[SIGNATURE_ALGORITHM],
            options={
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
                "verify_aud": False,
                "verify_iss": False,
            },
        )
    except (jwt.PyJWTError, ValueError, TypeError) as exc:
        raise TokenError(f"token signature is invalid: {type(exc).__name__}") from exc
    if not isinstance(claims, dict):
        raise TokenError("token claims are not an object")
    issued, expires = _integer(claims.get("iat")), _integer(claims.get("exp"))
    if issued is None or expires is None:
        raise TokenError("token iat or exp is not an integer")
    _valid_at(certificates, issued, kid)
    instant = _integer(current_time() if now is None else now)
    if instant is None:
        raise TokenError("the verification time is not an integer")
    if instant >= expires:
        raise TokenError("token has expired")
    return VerifiedToken(
        claims=claims,
        kid=kid,
        signer_x5c_sha256=digests[0],
        anchor_x5c_sha256=anchor,
    )
