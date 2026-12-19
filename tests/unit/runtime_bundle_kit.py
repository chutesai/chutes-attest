"""A synthetic, signed evidence-v2 bundle for tests of the evidence-v2 consumers (``e2e-keys``).

``signed_bundle()`` builds what a validator relay serves for one chute instance: a runtime
statement signed by a freshly generated agent key, the agent's self-signed certificate, and a
serving certificate the agent issued with the workload delegation claims ``workload_delegation``
reads. The statement, its signature, the certificate identities and the delegation leaf all
verify for real; only the quote is a placeholder, so tests stub the hardware checks and the
receipt signature check (``stub_verdicts``). Every key here is a test key that signs nothing
outside these tests.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from chutes_attest import receipt as receipts
from chutes_attest import runtime_verifier as runtime
from chutes_attest.intent import VerificationIntent
from chutes_attest.statement import (
    canonical,
    cert_identity,
    sign_bytes,
    statement_report_data_nonce,
)
from chutes_attest.verifier import Check
from chutes_attest.workload_delegation import OID as DELEGATION_OID

CHUTE = "chute"
INSTANCE = "instance"
CONFIG = "config"
OWNER = "owner"
DIGEST = "sha256:" + "a" * 64
RECEIPT_ID = "1" * 64
# A 1,184-byte stand-in for an ML-KEM-768 public key (the attested one) and another key.
REAL_KEY = base64.b64encode(bytes(range(256)) * 4 + bytes(160)).decode()
OTHER_KEY = base64.b64encode(b"\xee" * 1184).decode()


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _delegation_leaf(agent_key, agent_cert, leaf_key, claims: dict, now: datetime):
    raw = canonical(claims)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(f"chute-{claims['config_id']}"))
        .issuer_name(agent_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(claims["delegation_serial"])
        .not_valid_before(now - timedelta(seconds=30))
        .not_valid_after(now + timedelta(hours=12))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
        .add_extension(x509.UnrecognizedExtension(DELEGATION_OID, raw), critical=False)
        .sign(agent_key, hashes.SHA256())
    )


def signed_bundle(e2e_pubkey: str = REAL_KEY):
    """``(value, agent_key)``: an evidence-v2 envelope whose statement names ``e2e_pubkey``,
    signed for the caller nonce ``"c" * 64`` (``resign`` signs it again for another nonce)."""
    now = datetime.now(timezone.utc)
    key, leaf_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    agent = (
        x509.CertificateBuilder()
        .subject_name(_name("synthetic-agent"))
        .issuer_name(_name("synthetic-agent"))
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    agent_pem = agent.public_bytes(serialization.Encoding.PEM).decode()
    agent_spki = cert_identity(agent_pem)[1]
    claims = {
        "schema": "chutes.workload-delegation-claims",
        "version": 1,
        "config_id": CONFIG,
        "chute_id": CHUTE,
        "user_id": OWNER,
        "job_id": None,
        "server_id": "server",
        "container_repository": "registry/repo",
        "container_manifest_digest": DIGEST,
        "launch_token_sha256": "b" * 64,
        "issuer_spki_sha256": agent_spki,
        "delegation_serial": 2,
        "lease_id": None,
        "lease_generation": None,
        "process_incarnation": "process",
        "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    leaf = _delegation_leaf(key, agent, leaf_key, claims, now)
    leaf_pem = leaf.public_bytes(serialization.Encoding.PEM).decode()
    _, leaf_spki, leaf_digest = cert_identity(leaf_pem)
    statement = {
        "schema": "chutes.runtime-statement.v1",
        "version": 1,
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=120)).isoformat(),
        "caller_nonce": "c" * 64,
        "platform": {
            "tee_type": "tdx",
            "provider": "bare-metal",
            "deployment_model": "model-b",
            "release_id": "release",
            "release_target_sha256": "d" * 64,
            "measurement_name": "shape",
            "image_sha256": "e" * 64,
            "image_version": "1.0.0",
            "profile_id": "shape",
        },
        "workload": {
            "kind": "chute",
            "config_id": CONFIG,
            "instance_id": INSTANCE,
            "chute_id": CHUTE,
            "job_id": None,
            "owner": OWNER,
            "container_manifest_digest": DIGEST,
            "descriptor_closure_sha256": None,
            "code_sha256": hashlib.sha256(b"synthetic chute source").hexdigest(),
            "validator_ss58": "5SyntheticValidatorHotkeyForTests",
            "container_repository": "registry/repo",
        },
        "generation": {
            "workload_process_incarnation": "runtime-process",
            "boot_generation": 1,
            "enrollment_generation": 1,
            "placement_generation": 1,
            "process_incarnation": "process",
            "attestation_id": None,
            "lease_id": None,
            "lease_generation": None,
            "launch_reservation_id": "reservation",
        },
        "keys": {
            "agent_spki_sha256": agent_spki,
            "serving_spki_sha256": leaf_spki,
            "serving_certificate_sha256": leaf_digest,
            "e2e_pubkey": e2e_pubkey,
        },
        "gpu": None,
        "posture": {
            "debug_attribute": None,
            "dev_flags": [],
            "serving_key_is_agent_key": False,
            "statement_key_exported_to_workload": False,
        },
        "binding": {"report_data_nonce": "", "report_data_protocol": "runtime-statement"},
    }
    value = {
        "schema": "chutes.instance-evidence.v2",
        "version": 2,
        "instance_id": INSTANCE,
        "tee_type": "tdx",
        "provider": "bare-metal",
        "deployment_model": "model-b",
        "quote": "cXVvdGU=",
        "snp_cert_chain": None,
        "vtpm_quote": None,
        "nvidia_evidence": [],
        "nvswitch_evidence": [],
        "event_log": None,
        "event_log_sha256": None,
        "statement": statement,
        "statement_signature": "",
        "agent_certificate": agent_pem,
        "serving_certificate": leaf_pem,
        "receipt_id": None,
        "measurement_name": "shape",
        "relay": "direct",
        "release_status": None,
        "superseded_by_release_id": None,
    }
    resign(value, key)
    return value, key


def resign(value: dict, key) -> dict:
    """Bind and sign the statement again (after a test changed it)."""
    statement = value["statement"]
    statement["binding"]["report_data_nonce"] = statement_report_data_nonce(statement)
    value["statement_signature"] = base64.b64encode(sign_bytes(key, canonical(statement))).decode()
    return value


def release_receipt(value: dict) -> receipts.ReleaseReceipt:
    """A release receipt that selects the bundle's platform (its signatures are not checked:
    ``stub_verdicts`` replaces ``verify_receipt``)."""
    platform = value["statement"]["platform"]
    pin = {
        "name": platform["measurement_name"],
        "role": "chute",
        "image_sha256": platform["image_sha256"],
        "tee_type": "tdx",
        "provider": "bare-metal",
        **{key: "A" * 96 for key in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "runtime_rtmr3")},
    }
    return receipts.ReleaseReceipt(
        receipt_id=RECEIPT_ID,
        created_at="unused",
        receipt_signature={},
        transparency={},
        document={
            "release_id": platform["release_id"],
            "compute_type": "cpu",
            "artifacts": [
                {
                    "role": "chute",
                    "sha256": platform["image_sha256"],
                    "version": platform["image_version"],
                }
            ],
            "expected_measurements": [pin],
            "launch_profiles": [
                {
                    "role": "chute",
                    "measurement_name": pin["name"],
                    "profile_id": platform["profile_id"],
                    "shape_id": None,
                    "gpu_count": 0,
                }
            ],
            "qualification": {"status": "predicted-only", "records": []},
            "reproduction": {"matched": False},
        },
    )


def intent(receipt: receipts.ReleaseReceipt) -> VerificationIntent:
    return VerificationIntent(
        receipt_ids=[receipt.receipt_id],
        owner=OWNER,
        chute_id=CHUTE,
        container_manifest_digest=DIGEST,
        require_hardware_qualified=False,
        require_reproduced=False,
    )


def verified_receipt() -> dict:
    """``verify_receipt``'s structured result with every check passed."""
    return {
        "passed": True,
        "checks": {name: "passed" for name in receipts.RECEIPT_CHECKS},
        "checkpoint": None,
    }


def stub_verdicts(monkeypatch, seen: list | None = None) -> None:
    """Replace the receipt signature check and the hardware checks with passing verdicts (the
    bundle's quote is a placeholder); ``seen`` collects ``verify_receipt``'s keyword arguments."""

    def verify_receipt(*args, **kwargs):
        if seen is not None:
            seen.append(kwargs)
        return verified_receipt()

    monkeypatch.setattr(receipts, "verify_receipt", verify_receipt)
    monkeypatch.setattr(
        runtime,
        "hardware_checks",
        AsyncMock(return_value=([Check("hardware_signature", True)], {"intel": "verified"}, None)),
    )
