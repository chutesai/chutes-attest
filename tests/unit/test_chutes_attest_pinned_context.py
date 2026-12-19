"""The pinned TLS context.

``pinned_ssl_context``, the TLS context of the owner's image-key request and of provisioning,
never writes a TLS key log, even with ``SSLKEYLOGFILE`` set (which ``ssl.create_default_context``
honours when Python does not run with ``-I``). Checked on the context and on a live handshake with
a throwaway self-signed certificate.

The README tells callers to require ``key_state: "applied"``: an awaiting statement is not a
running image.

The pin is exactly one certificate. ``ssl`` loads every block of a ``cadata`` string as a trust
anchor while a PEM parser reads the first, so ``single_certificate`` and ``pinned_ssl_context``
refuse a PEM that holds anything beyond one certificate, and the context loads only that
certificate's re-encoding.
"""

import asyncio
import ssl
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

import pytest
from chutes_attest.verifier import pinned_ssl_context, single_certificate
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

README = Path(__file__).resolve().parents[2] / "README.md"


def _certificate(directory: Path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pinned-td")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "server.crt", directory / "server.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def test_the_pinned_context_ignores_sslkeylogfile(tmp_path, monkeypatch):
    cert_path, _ = _certificate(tmp_path)
    keylog = tmp_path / "keys.log"
    monkeypatch.setenv("SSLKEYLOGFILE", str(keylog))
    # The default context honours the variable (no -I): the hazard the pin must not inherit.
    assert ssl.create_default_context().keylog_filename == str(keylog)
    context = pinned_ssl_context(cert_path.read_text())
    assert context.keylog_filename is None
    assert context.check_hostname is False
    assert context.verify_mode == ssl.CERT_REQUIRED
    # No renegotiation: no later handshake on a connection can present another certificate.
    assert context.options & ssl.OP_NO_RENEGOTIATION


async def _handshake(cert_path, key_path, client_context):
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.keylog_filename = None
    server_context.load_cert_chain(cert_path, key_path)

    async def answer(reader, writer):
        writer.write(b"ok")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(answer, "127.0.0.1", 0, ssl=server_context)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=client_context
        )
        assert await reader.read(2) == b"ok"
        assert writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        writer.close()
    finally:
        server.close()
        await server.wait_closed()


def _secret_lines(path: Path) -> list:
    lines = path.read_text().splitlines() if path.exists() else []
    return [line for line in lines if line and not line.startswith("#")]


@pytest.mark.asyncio
async def test_a_pinned_handshake_writes_no_key_log_secrets(tmp_path, monkeypatch):
    cert_path, key_path = _certificate(tmp_path)
    pem = cert_path.read_text()
    # Control: an unpinned default context logs the handshake's secrets to SSLKEYLOGFILE.
    control = tmp_path / "control.log"
    monkeypatch.setenv("SSLKEYLOGFILE", str(control))
    unpinned = ssl.create_default_context(cadata=pem)
    unpinned.check_hostname = False
    unpinned.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    await _handshake(cert_path, key_path, unpinned)
    assert _secret_lines(control), "the control handshake logged no secrets"
    # The pin: ``create_default_context`` opens the key log the environment names (OpenSSL writes
    # its header comment) before the pin turns it off, so no secret line is ever written.
    keylog = tmp_path / "keys.log"
    monkeypatch.setenv("SSLKEYLOGFILE", str(keylog))
    await _handshake(cert_path, key_path, pinned_ssl_context(pem))
    assert _secret_lines(keylog) == []


def _two_certificates(tmp_path):
    """A genuine certificate and another one, each with its own key, in its own directory."""
    pairs = []
    for name in ("genuine", "other"):
        directory = tmp_path / name
        directory.mkdir()
        pairs.append(_certificate(directory))
    return pairs


def test_a_single_certificate_is_pinned_alone(tmp_path):
    cert_path, _ = _certificate(tmp_path)
    pem = cert_path.read_text()
    der = x509.load_pem_x509_certificate(pem.encode()).public_bytes(
        serialization.Encoding.DER
    )
    # As chutes-attest writes it, as bytes, with CRLF line ends, or with blank
    # lines around it: one certificate, and the context holds exactly that one.
    for value in (
        pem,
        pem.encode(),
        pem.replace("\n", "\r\n"),
        "\n\n" + pem + "\n \n",
        ssl.DER_cert_to_PEM_cert(der),
    ):
        assert single_certificate(value).public_bytes(serialization.Encoding.DER) == der
        context = pinned_ssl_context(value)
        assert context.cert_store_stats()["x509"] == 1
        assert context.get_ca_certs(binary_form=True) == [der]


def test_a_pem_that_is_not_exactly_one_certificate_is_refused(tmp_path):
    (genuine_path, _), (other_path, _) = _two_certificates(tmp_path)
    genuine, other = genuine_path.read_text(), other_path.read_text()
    key = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    # x509.load_pem_x509_certificate reads the first block of each of these without complaint.
    for relayed in (
        genuine + other,
        genuine + "\n\n" + other,
        genuine + genuine,
        genuine + key.decode(),
        genuine + "trailing data",
        "leading data\n" + genuine,
        (genuine + other).encode(),
    ):
        with pytest.raises(ValueError, match="exactly one PEM certificate"):
            single_certificate(relayed)
        with pytest.raises(ValueError, match="exactly one PEM certificate"):
            pinned_ssl_context(relayed)
    for not_a_certificate in ("", "not a certificate", key.decode(), None, 5):
        with pytest.raises(ValueError):
            single_certificate(not_a_certificate)
        with pytest.raises(ValueError):
            pinned_ssl_context(not_a_certificate)


@pytest.mark.asyncio
async def test_a_listener_holding_only_an_appended_certificates_key_is_refused(
    tmp_path,
):
    """The relay appends its own certificate to the attested one and runs a listener that
    holds only that certificate's key."""
    (genuine_path, _), (other_path, other_key) = _two_certificates(tmp_path)
    genuine = genuine_path.read_text()
    relayed = genuine + other_path.read_text()
    # Control: to ``ssl`` every block of the relayed string is a trust anchor, so a context built
    # from the string as it is completes TLS with that listener.
    unpinned = ssl.create_default_context(cadata=relayed)
    unpinned.keylog_filename = None
    unpinned.check_hostname = False
    unpinned.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    assert unpinned.cert_store_stats()["x509"] == 2
    await _handshake(other_path, other_key, unpinned)
    # The pin refuses the relayed string, and a pin of the attested certificate alone refuses
    # the listener.
    with pytest.raises(ValueError, match="exactly one PEM certificate"):
        pinned_ssl_context(relayed)
    with pytest.raises(ssl.SSLCertVerificationError):
        await _handshake(other_path, other_key, pinned_ssl_context(genuine))


def test_the_readme_tells_callers_to_require_an_applied_key():
    text = " ".join(README.read_text(encoding="utf-8").split())
    assert (
        '**A caller must require `key_state: "applied"`.** An awaiting statement is not a running image.'
        in text
    )
    assert "an independent verifier must refuse it too" in text


def _issued_leaf(directory: Path, issuer_cert_path: Path, issuer_key_path: Path):
    """A leaf with its own key, issued by the pinned (CA-capable) certificate's key."""
    issuer_cert = x509.load_pem_x509_certificate(issuer_cert_path.read_bytes())
    issuer_key = serialization.load_pem_private_key(issuer_key_path.read_bytes(), None)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "issued-leaf")]))
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(issuer_key, hashes.SHA256())
    )
    cert_path, key_path = directory / "leaf.crt", directory / "leaf.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@pytest.mark.asyncio
async def test_a_leaf_the_pinned_certificate_issued_is_refused(tmp_path):
    """The pinned certificate may act as a CA: with PARTIAL_CHAIN, OpenSSL alone accepts any leaf
    its key issued. The pin requires the peer's leaf to hold the pinned key itself."""
    pinned_cert, pinned_key = _certificate(tmp_path)
    leaf_dir = tmp_path / "leaf"
    leaf_dir.mkdir()
    leaf_cert, leaf_key = _issued_leaf(leaf_dir, pinned_cert, pinned_key)
    pem = pinned_cert.read_text()
    # Control: the context without the leaf rule completes TLS with the issued leaf.
    unpinned = ssl.create_default_context(cadata=pem)
    unpinned.keylog_filename = None
    unpinned.check_hostname = False
    unpinned.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    await _handshake(leaf_cert, leaf_key, unpinned)
    # The pin: refused before any data is exchanged; the pinned certificate itself still passes.
    with pytest.raises(ssl.SSLCertVerificationError, match="pinned public key"):
        await _handshake(leaf_cert, leaf_key, pinned_ssl_context(pem))
    await _handshake(pinned_cert, pinned_key, pinned_ssl_context(pem))


def test_a_blocking_socket_on_the_pin_checks_the_leaf_too(tmp_path):
    """The context's socket class runs the same rule as its SSL objects (asyncio, httpx)."""
    import socket
    import threading

    pinned_cert, pinned_key = _certificate(tmp_path)
    leaf_dir = tmp_path / "leaf"
    leaf_dir.mkdir()
    leaf_cert, leaf_key = _issued_leaf(leaf_dir, pinned_cert, pinned_key)
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(leaf_cert, leaf_key)
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def serve():
        connection, _ = listener.accept()
        try:
            with server_context.wrap_socket(connection, server_side=True):
                pass
        except (ssl.SSLError, OSError):
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
            with pytest.raises(ssl.SSLCertVerificationError, match="pinned public key"):
                pinned_ssl_context(pinned_cert.read_text()).wrap_socket(
                    raw, server_hostname="127.0.0.1"
                )
    finally:
        thread.join(timeout=10)
        listener.close()


async def _https_answer(cert_path, key_path, body: bytes):
    """A one-request HTTPS listener answering ``body`` (an asyncio TLS server)."""
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert_path, key_path)

    async def answer(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            await writer.drain()
        except (ssl.SSLError, ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    return await asyncio.start_server(answer, "127.0.0.1", 0, ssl=server_context)


@pytest.mark.asyncio
async def test_the_evidence_fetch_pins_the_leaf_and_bounds_the_answer(tmp_path, monkeypatch):
    """``_fetch_evidence_b64`` (the TDX quote and SEV-SNP report requests): the issued leaf is
    refused before the request is sent, the environment's proxy is never used, and an answer
    over its limit is refused."""
    import httpx
    from chutes_attest import verifier

    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    pinned_cert, pinned_key = _certificate(tmp_path)
    leaf_dir = tmp_path / "leaf"
    leaf_dir.mkdir()
    leaf_cert, leaf_key = _issued_leaf(leaf_dir, pinned_cert, pinned_key)
    pem = pinned_cert.read_text()
    for cert_path, key_path, body, expected in (
        (pinned_cert, pinned_key, b'"cXVvdGU="', "cXVvdGU="),
        (leaf_cert, leaf_key, b'"cXVvdGU="', httpx.ConnectError),
        (pinned_cert, pinned_key, b'"' + b"A" * (verifier.MAX_QUOTE_ANSWER_BYTES + 4) + b'"', RuntimeError),
    ):
        server = await _https_answer(cert_path, key_path, body)
        port = server.sockets[0].getsockname()[1]
        try:
            if isinstance(expected, str):
                got = await verifier._fetch_evidence_b64("127.0.0.1", port, "tdx/quote", "ab" * 32, pem, 10)
                assert got == expected
            else:
                with pytest.raises(expected):
                    await verifier._fetch_evidence_b64("127.0.0.1", port, "tdx/quote", "ab" * 32, pem, 10)
        finally:
            server.close()
            await server.wait_closed()
