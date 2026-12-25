"""GPU and NVSwitch evidence and NVIDIA attestation answers signed by test keys.

``Board`` holds the devices of one machine: certificate chains under a test root in the layout of
NVIDIA's (leaf, device identity, intermediate, root) and signed SPDM reports with the fields a mode
is read from, in either layout of the opaque data (``HEADER``). ``Nras`` answers as NVIDIA's Remote
Attestation Service does, under a test signer.
``install`` puts both test roots in place of the pinned NVIDIA certificates. Every key is made at
run time."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import functools
import hashlib
import json
import struct

import httpx
import jwt
from chutes_attest import gpu_nras
from chutes_attest.inference_evidence import nras
from chutes_attest.inference_evidence.nvattest import policy as rules
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

NOW = 1798150000
NONCE = "a7" * 32
ISSUER = "https://nras.attestation.nvidia.com"
KID = "test-signing-key"
COOKIE = "session=set-by-the-service"
SPT, MPT, PPCIE = 0, 1, 2
# Opaque-data types of the reports (``nvattest.spdm``).
STATUS, GPU_SWITCH_PDIS, OPAQUE_VERSION, FEATURE_FLAG = 21, 22, 34, 36
SWITCH_DEVICE_PDI, LOCK_STATUS, SWITCH_GPU_PDIS = 22, 25, 26
# The header of the opaque data: profile 0, version 2.0.0. The value type of every field below it is
# a raw value of the category device mode.
HEADER = b"NVDAOD" + bytes([0, 0, 2, 0, 0, 0])
VALUE_TYPE = 0x85


@functools.cache
def key(name: str) -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP384R1())


def certificate(subject, issuer, subject_key, issuer_key, *, ca, device=None):
    def name(common, serial=None):
        parts = [x509.NameAttribute(NameOID.COMMON_NAME, common)]
        if serial is not None:
            parts.append(x509.NameAttribute(NameOID.SERIAL_NUMBER, serial))
        return x509.Name(parts)

    start = dt.datetime.fromtimestamp(NOW, dt.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name(subject, device))
        .issuer_name(issuer if isinstance(issuer, x509.Name) else name(issuer))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start - dt.timedelta(days=30))
        .not_valid_after(start + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(issuer_key, hashes.SHA384())
    )


@functools.cache
def root(name: str) -> x509.Certificate:
    return certificate(name, name, key(name), key(name), ca=True)


def device_chain(chip: str, device: str, *, under: str = "device root") -> list:
    ica = certificate("device ICA", under, key("ica"), key(under), ca=True)
    identity = certificate(
        f"{chip} A01 GSP BROM", "device ICA", key("identity"), key("ica"), ca=True, device=device
    )
    leaf = certificate(
        f"{chip} A01 GSP FMC LF", identity.subject, key("leaf"), key("identity"), ca=False
    )
    return [leaf, identity, ica, root(under)]


def opaque_data(fields: list, header: bytes | None = None) -> bytes:
    if header is None:
        return b"".join(struct.pack("<HH", kind, len(raw)) + raw for kind, raw in fields)
    return header + b"".join(
        struct.pack("<HHH", kind, VALUE_TYPE, len(raw)) + raw for kind, raw in fields
    )


def signed_report(opaque: bytes, nonce: str = NONCE, *, by: str = "leaf") -> bytes:
    record = b"\x01" * 55
    body = (
        b"\x11\xe0\x01\xff"
        + bytes.fromhex(nonce)
        + b"\x00"
        + b"\x11\x60\x00\x00\x01"
        + len(record).to_bytes(3, "little")
        + record
        + b"\x02" * 32
        + struct.pack("<H", len(opaque))
        + opaque
    )
    r, s = utils.decode_dss_signature(key(by).sign(body, ec.ECDSA(hashes.SHA384())))
    return body + r.to_bytes(48, "big") + s.to_bytes(48, "big")


def pdi(kind: int, index: int) -> bytes:
    return bytes([kind, index + 1]) + b"\x5c" * 6


class Unit:
    """One device: its chain, and its report's fields and header (None: the layout without one), all
    free to change before ``item``. ``opaque`` replaces the bytes made of them."""

    def __init__(self, chip, device, fields, arch=None):
        self.chip, self.arch, self.fields = chip, arch, dict(fields)
        self.chain = device_chain(chip, device)
        self.nonce, self.signer = NONCE, "leaf"
        self.header = self.opaque = None

    def item(self) -> dict:
        pem = b"".join(part.public_bytes(Encoding.PEM) for part in self.chain)
        opaque = self.opaque
        if opaque is None:
            opaque = opaque_data(list(self.fields.items()), self.header)
        report = signed_report(opaque, self.nonce, by=self.signer)
        item = {
            "certificate": base64.b64encode(pem).decode(),
            "evidence": base64.b64encode(report).decode(),
        }
        return item if self.arch is None else {**item, "arch": self.arch}


class Board:
    """``gpus`` GPUs and ``switches`` NVSwitches, every one linked to every other kind. ``header``
    is that of every report; with one, the GPUs' OPAQUE_DATA_VERSION field is the driver's
    ``00 02``."""

    def __init__(
        self, gpus=1, switches=0, *, flag=None, chip="GH100", arch="HOPPER", header=None
    ):
        flag = (PPCIE if switches else SPT) if flag is None else flag
        self.gpus = [
            Unit(
                chip,
                f"{0xA000 + index:X}",
                {
                    STATUS: b"\xaa" if flag == PPCIE else b"\x55",
                    GPU_SWITCH_PDIS: b"".join(pdi(1, n)[::-1] for n in range(switches)),
                    OPAQUE_VERSION: b"\x01\x00" if header is None else b"\x00\x02",
                    FEATURE_FLAG: struct.pack("<H", flag),
                },
                arch,
            )
            for index in range(gpus)
        ]
        self.switches = [
            Unit(
                "LS_10",
                f"{0xB000 + index:X}",
                {
                    SWITCH_DEVICE_PDI: pdi(1, index),
                    SWITCH_GPU_PDIS: b"".join(
                        pdi(2, n) if n < gpus else bytes(8) for n in range(8)
                    ),
                    LOCK_STATUS: b"\x01\x00",
                },
            )
            for index in range(switches)
        ]
        for unit in self.gpus + self.switches:
            unit.header = header

    def evidence(self) -> tuple[list, list]:
        return [unit.item() for unit in self.gpus], [unit.item() for unit in self.switches]


def policy(claims_version: str = "3.0") -> rules.Policy:
    """``gpu_nras``'s packaged policy with the test signer trusted."""
    return trusting_test_signer(_PACKAGED(claims_version))


def trusting_test_signer(packaged: rules.Policy) -> rules.Policy:
    """``packaged`` with the test intermediate as its one signer anchor."""
    document = copy.deepcopy(packaged.document)
    der = _signers()[1].public_bytes(Encoding.DER)
    document["signer"]["x5c_anchor_sha256s"] = [hashlib.sha256(der).hexdigest()]
    return rules.Policy(document=document, sha256=packaged.sha256)


_PACKAGED = gpu_nras.load_policy


@functools.cache
def _signers() -> tuple:
    issuer = certificate("NRAS ICA", "NRAS root", key("nras-ica"), key("nras-root"), ca=True)
    return (
        certificate("NRAS signer", "NRAS ICA", key("nras"), key("nras-ica"), ca=False),
        issuer,
    )


class Nras:
    """NVIDIA's service for one ``Board``. ``change`` maps a token name (``overall`` or a device's,
    with the leg's prefix) to a function that edits its claims; ``status`` maps the last part of a
    URL to an HTTP status or an exception; ``requests`` keeps what was sent. It answers in the claims
    version asked for, or in ``version``. Every answer sets ``COOKIE``, as NVIDIA's service sets a
    cookie of its own."""

    def __init__(self, board: Board, *, nonce: str = NONCE):
        self.board, self.nonce = board, nonce
        self.change, self.status, self.requests = {}, {}, []
        self.signer, self.version = key("nras"), None

    def token(self, claims: dict) -> str:
        return jwt.encode(claims, self.signer, algorithm="ES384", headers={"kid": KID})

    def _times(self) -> dict:
        return {"iss": ISSUER, "iat": NOW - 1, "nbf": NOW - 1, "exp": NOW + 3600}

    def answer(self, leg: rules.LegSpec, units: list, asked: str = "3.0") -> list:
        version = self.version or asked
        document = _PACKAGED(version if leg is rules.GPU_LEG else "3.0").document
        tokens = {}
        for index, unit in enumerate(units):
            name = f"{leg.key_prefix}{index}"
            claims = {
                **copy.deepcopy(document[leg.required]),
                **{claim: "96.00.00.00.01" for claim in leg.present_results},
                **self._times(),
                "eat_nonce": self.nonce,
                "hwmodel": unit.chip,
                "ueid": str(unit.chain[0].serial_number),
            }
            self.change.get(name, lambda _claims: None)(claims)
            tokens[name] = self.token(claims)
        overall = {
            **self._times(),
            "x-nvidia-overall-att-result": True,
            "x-nvidia-ver": version,
            "eat_nonce": self.nonce,
            "submods": {
                name: ["DIGEST", ["SHA-256", hashlib.sha256(token.encode()).hexdigest()]]
                for name, token in tokens.items()
            },
        }
        self.change.get(f"{leg.key_prefix}overall", lambda _claims: None)(overall)
        return [["JWT", self.token(overall)], tokens]

    def keys(self) -> dict:
        x5c = [
            base64.b64encode(part.public_bytes(Encoding.DER)).decode() for part in _signers()
        ]
        return {"keys": [{"kid": KID, "kty": "EC", "x5c": x5c}]}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        response = self._respond(request)
        response.headers["set-cookie"] = f"{COOKIE}; Path=/; Secure; HttpOnly"
        return response

    def _respond(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        route = request.url.path.rsplit("/", 1)[1]
        status = self.status.get(route, 200)
        if isinstance(status, Exception):
            raise status
        if status != 200:
            return httpx.Response(status, json={}, headers={"location": "https://other.example/"})
        if route == "jwks.json":
            return httpx.Response(200, json=self.keys())
        asked = json.loads(request.content)["claims_version"]
        if route == "switch" and asked != nras.CLAIMS_VERSION:
            return httpx.Response(400, json={"errorCode": 4019, "message": "INVALID_CLAIMS_VERSION"})
        leg, units = (
            (rules.GPU_LEG, self.board.gpus)
            if route == "gpu"
            else (rules.SWITCH_LEG, self.board.switches)
        )
        return httpx.Response(200, json=self.answer(leg, units, asked))


def install(monkeypatch, service) -> None:
    """``gpu_nras`` with the test roots pinned, the clock at ``NOW`` and ``service`` as NVIDIA."""
    der = root("device root").public_bytes(Encoding.DER)
    monkeypatch.setattr(gpu_nras, "DEVICE_ROOT_SHA256", hashlib.sha256(der).hexdigest())
    monkeypatch.setattr(gpu_nras, "load_policy", policy)
    monkeypatch.setattr(gpu_nras, "_now", lambda: NOW)
    monkeypatch.setattr(
        gpu_nras,
        "_client",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(service)),
    )
