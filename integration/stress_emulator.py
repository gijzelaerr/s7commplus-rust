"""Run the s7commplus emulator for integration/stress.py.

Prints the kind of session and the port, then serves until stdin closes. DB2 has 65536 bytes, and replies come in
fragments of at most 400 bytes. The session is `plain` (V1), `sessionkey` (V1 with an HMAC on every frame; the emulator
cannot open the client's key blob, so it holds the key that follows from KEY2 and CHALLENGE, and the client must be given
that KEY2) or `tls` (V2, printed as `tls:SHA256` with the SHA-256 of the emulator's certificate).

usage: stress_emulator.py plain|sessionkey|tls
"""

import datetime
import hashlib
import sys
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from s7commplus.protocol import ProtocolVersion
from s7commplus.server import S7CommPlusServer
from s7commplus.v1_session_key.key_derivation import derive_session_key

CHALLENGE = bytes(range(20))
KEY2 = bytes(range(100, 124))
FRAGMENT = 400


def certificate(directory: Path) -> tuple[Path, Path, str]:
    """A new self-signed certificate: its key and certificate files, and its SHA-256."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "stress test PLC")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    key_path, cert_path = directory / "key.pem", directory / "cert.pem"
    key_path.write_bytes(
        key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    cert_path.write_bytes(cert.public_bytes(pem))
    return (
        key_path,
        cert_path,
        hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
    )


def main() -> None:
    session = sys.argv[1]
    if session == "sessionkey":
        server = S7CommPlusServer(
            public_key_fingerprint="01:BD426B091F08731A",
            session_challenge=CHALLENGE,
            session_key=derive_session_key(KEY2, CHALLENGE),
            max_response_pdu=FRAGMENT,
        )
    elif session == "tls":
        server = S7CommPlusServer(
            protocol_version=ProtocolVersion.V2, max_response_pdu=FRAGMENT
        )
    else:
        server = S7CommPlusServer(max_response_pdu=FRAGMENT)
    server.register_raw_db(1, bytearray(range(16)))
    server.register_raw_db(2, bytearray(65536))
    if session == "tls":
        with tempfile.TemporaryDirectory() as directory:
            key, cert, fingerprint = certificate(Path(directory))
            server.start(port=0, use_tls=True, tls_cert=str(cert), tls_key=str(key))
        session = f"tls:{fingerprint}"
    else:
        server.start(port=0)
    print(session, server.port, flush=True)
    try:
        sys.stdin.read()
    finally:
        server.stop()


if __name__ == "__main__":
    main()
