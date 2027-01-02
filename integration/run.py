"""End-to-end tests of the Rust client against the Python s7commplus emulator.

Starts emulators in this process and runs target/release/s7commplus-cli against them:

- a plain V1 session, with whole replies and with replies split into 8-byte fragments;
- a V2 session over TLS (records inside COTP), with the certificate pinned and with a
  CA, and with a wrong pin, which must fail;
- password legitimation over TLS, legacy (S7-1500 FW V2.9) and new (FW V3.1, AES with
  the TLS 1.3 OMS exporter secret), with the right and a wrong password;
- V1 SessionKey sessions (S7-1200/1500 without TLS) with a key of family 01 and of
  family 00, whole and in 8-byte fragments, with the V1 password legitimation. The
  emulator holds a fixed session key, so both clients are given the key2 it derives
  from (the Rust client with --test-key2).

Each data check also reads back through the Python client, so both agree on the PLC's
memory.

usage: run.py
"""

import datetime
import hashlib
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import comment_documents
import program_checks
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from s7commplus import Client, StoredTrace
from s7commplus.protocol import AccessLevel, DataType, FunctionCode, ProtocolVersion
from s7commplus.server import S7CommPlusServer
from s7commplus.v1_session_key.key_derivation import derive_session_key
from s7commplus.v1_session_key.real_plc import authenticator
from s7commplus.vlq import encode_uint32_vlq

ROOT = Path(__file__).resolve().parent.parent
CLI = (
    ROOT
    / "target"
    / "release"
    / ("s7commplus-cli.exe" if os.name == "nt" else "s7commplus-cli")
)

LEGACY_DEVICE = "1;6ES7 512-1DK01-0AB0 ;V2.9"
NEW_DEVICE = "1;6ES7 512-1DK01-0AB0 ;V3.1"

failures = 0

# The SessionKey emulator's challenge, and the key2 both clients use instead of a random
# one: the emulator cannot open the blob, so it holds the session key derived from them.
CHALLENGE = bytes(range(20))
KEY2 = bytes(range(100, 124))
SESSION_KEY = derive_session_key(KEY2, CHALLENGE)


class SessionKeyServer(S7CommPlusServer):
    """The emulator in SessionKey mode, with the ServerSessionVersion struct id as a
    4-byte word as a real CPU 1214C writes it (s7commplus-lean
    integration/sessionkey_emulator.py, s7commplus#136 and #151)."""

    @staticmethod
    def _build_server_session_version_struct() -> bytes:
        paom = b"1;6ES7 215-1AG40-0XB0 ;V4.2"
        return (
            bytes([0x00, DataType.STRUCT])
            + struct.pack(">I", 314)
            + encode_uint32_vlq(315)
            + bytes([0x00, DataType.UDINT])
            + encode_uint32_vlq(ProtocolVersion.V1)
            + encode_uint32_vlq(319)
            + bytes([0x00, DataType.WSTRING])
            + encode_uint32_vlq(len(paom))
            + paom
            + bytes([0x00])
        )


class NoTypeTimesServer(S7CommPlusServer):
    """Does not answer the filtered EXPLORE for a type-info time."""

    def _type_object(self, explore_id: int) -> bytes | None:
        return None


class FamilyOnlyServer(SessionKeyServer):
    """Names only its key family in the CreateObject reply, as some PLCs do, while it
    still checks the SecurityKey against its full fingerprint."""

    def _handle_create_object(self, seq_num: int, request_data: bytes) -> bytes:
        full = self._public_key_fingerprint
        self._public_key_fingerprint = full[:2] if full else full
        try:
            return super()._handle_create_object(seq_num, request_data)
        finally:
            self._public_key_fingerprint = full


class BlobKeyServer(SessionKeyServer):
    """A CPU 1215C (6ES7 215-1HG40-0XB0) on FW V4.0: its CreateObject names no public key, and
    it verifies frames with the key inside the SecurityKey blob instead of the one derived from
    it (gijzelaerr/s7commplus-python#335). It is only tested with the V2 ObjectQualifier in the
    session setup, so this emulator refuses the V1 one."""

    @staticmethod
    def _build_server_session_version_struct() -> bytes:
        return SessionKeyServer._build_server_session_version_struct().replace(
            b"1;6ES7 215-1AG40-0XB0 ;V4.2", b"1;6ES7 215-1HG40-0XB0 ;V4.0"
        )

    def _handle_create_object(self, seq_num: int, request_data: bytes) -> bytes:
        full = self._public_key_fingerprint
        self._public_key_fingerprint = (
            ""  # the emulator sends the challenge only with a fingerprint
        )
        try:
            return super()._handle_create_object(seq_num, request_data)
        finally:
            self._public_key_fingerprint = full

    def _is_valid_session_key_setup(self, request_data: bytes) -> bool:
        v2_qualifier = bytes.fromhex("896b0004") + bytes(6)
        return request_data.endswith(
            v2_qualifier
        ) and super()._is_valid_session_key_setup(request_data)


class HighOmsServer(SessionKeyServer):
    """An S7-1200 that reports SystemOMS 897 (CPU 1214C 6ES7 214-1AG40-0XB0, FW V4.7): it refuses a
    password unless the session setup echoed the legacy SystemOMS 704 (gijzelaerr/s7commplus-python#353).
    To show that a client without a password echoes the PLC's own value, this emulator refuses
    the reads of a session that echoed 704 and gave no password."""

    _echoed_legacy = False
    _legitimated = False

    @staticmethod
    def _build_server_session_version_struct() -> bytes:
        element = encode_uint32_vlq(315) + bytes([0x00, DataType.UDINT])
        struct_value = SessionKeyServer._build_server_session_version_struct().replace(
            b"1;6ES7 215-1AG40-0XB0 ;V4.2", b"1;6ES7 214-1AG40-0XB0 ;V4.7"
        )
        reported = element + encode_uint32_vlq(ProtocolVersion.V1)
        assert struct_value.count(reported) == 1
        return struct_value.replace(reported, element + encode_uint32_vlq(897))

    def _is_valid_session_key_setup(self, request_data: bytes) -> bool:
        element = encode_uint32_vlq(315) + bytes([0x00, DataType.UDINT])
        self._echoed_legacy = element + encode_uint32_vlq(704) in request_data
        self._legitimated = False
        return (self._echoed_legacy or element + encode_uint32_vlq(897) in request_data) and (
            super()._is_valid_session_key_setup(request_data)
        )

    def _handle_set_var_substreamed(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        if not self._echoed_legacy:
            return self._build_error_response(seq_num, session_id, FunctionCode.SET_VAR_SUBSTREAMED)
        self._legitimated = True
        return super()._handle_set_var_substreamed(seq_num, session_id, request_data)

    def _handle_get_multi_variables(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        if self._echoed_legacy and not self._legitimated:
            return self._build_error_response(seq_num, session_id, FunctionCode.GET_MULTI_VARIABLES)
        return super()._handle_get_multi_variables(seq_num, session_id, request_data)


def give_python_client_key2() -> None:
    """The Python client builds its blob with KEY2, so it derives the emulator's key."""
    original = authenticator.RealPlcAuthenticator.__init__

    def with_key2(
        self: authenticator.RealPlcAuthenticator,
        key1: bytes | None = None,
        key2: bytes | None = None,
    ) -> None:
        original(self, key1, KEY2)

    authenticator.RealPlcAuthenticator.__init__ = with_key2  # type: ignore[method-assign]


def cli(
    port: int, *args: str, flags: tuple[str, ...] = ()
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(CLI), *flags, "127.0.0.1", str(port), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )


def expect(condition: bool, message: str) -> None:
    global failures
    if condition:
        print(f"ok: {message}")
    else:
        failures += 1
        print(f"FAIL: {message}")


def certificate(directory: str) -> tuple[str, str, str]:
    """A self-signed ECDSA P-256 certificate for 127.0.0.1: its path, its key's path and its SHA-256."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    import ipaddress

    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = os.path.join(directory, "plc.pem")
    key_path = os.path.join(directory, "plc.key")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    return (
        cert_path,
        key_path,
        hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
    )


@contextmanager
def emulator(
    tls: tuple[str, str] | None = None,
    fingerprint: str | None = None,
    family_only: bool = False,
    blob_key_signs: bool = False,
    high_oms: bool = False,
    type_times: bool = True,
    **options: object,
) -> Iterator[S7CommPlusServer]:
    version = ProtocolVersion.V2 if tls else ProtocolVersion.V1
    if fingerprint is not None:
        server_class = FamilyOnlyServer if family_only else SessionKeyServer
        if blob_key_signs:
            server_class = BlobKeyServer
        if high_oms:
            server_class = HighOmsServer
        server: S7CommPlusServer = server_class(
            public_key_fingerprint=fingerprint,
            session_challenge=CHALLENGE,
            session_key=KEY2 if blob_key_signs else SESSION_KEY,
            **options,  # type: ignore[arg-type]
        )
    else:
        plain_class = S7CommPlusServer if type_times else NoTypeTimesServer
        server = plain_class(protocol_version=version, **options)  # type: ignore[arg-type]
    server.register_raw_db(1, bytearray(range(16)))
    server.register_raw_db(7, bytearray(4)).titles = {
        1033: "Recipe data",
        1031: "Rezeptdaten",
    }
    server.stored_traces[0x71000002] = StoredTrace(
        0x71000002,
        "Motor",
        None,
        None,
        3,
        1000,
        b"req",
        b"trg",
        b"int",
        b"res",
        b"samples",
    )
    # The 49th session would else have the id of the PROFINET interface.
    server._next_session_id = 0x3C0
    if tls:
        server.start(
            host="127.0.0.1", port=0, use_tls=True, tls_cert=tls[0], tls_key=tls[1]
        )
    else:
        server.start(host="127.0.0.1", port=0)
    time.sleep(0.05)
    try:
        yield server
    finally:
        server.stop()


def python_client(
    port: int, tls_ca: str | None = None, password: str | None = None
) -> Client:
    client = Client()
    if tls_ca:
        client.connect(
            "127.0.0.1", port=port, use_tls=True, tls_ca=tls_ca, password=password
        )
    else:
        client.connect("127.0.0.1", port=port)
    return client


def data_checks(
    port: int, label: str, flags: tuple[str, ...] = (), tls_ca: str | None = None
) -> None:
    def run(
        *args: str, extra: tuple[str, ...] = ()
    ) -> subprocess.CompletedProcess[str]:
        return cli(port, *args, flags=flags + extra)

    info = run("info")
    expect(
        info.returncode == 0 and "session" in info.stdout,
        f"{label}: info: {info.stdout!r} {info.stderr!r}",
    )
    read = run("read", "1", "2", "4")
    expect(
        read.returncode == 0 and read.stdout.strip() == "02030405",
        f"{label}: read DB1.2..6: {read.stdout!r} {read.stderr!r}",
    )
    whole = run("read", "1", "0", "16")
    expect(
        whole.stdout.strip() == bytes(range(16)).hex(),
        f"{label}: read DB1.0..16: {whole.stdout!r} {whole.stderr!r}",
    )
    write = run("write", "1", "0", "aabb")
    expect(write.returncode == 0, f"{label}: write DB1.0..2: {write.stderr!r}")
    after = run("read", "1", "0", "4")
    expect(
        after.stdout.strip() == "aabb0203",
        f"{label}: read after write: {after.stdout!r}",
    )

    items = ["1:0:4", "7:0:4", "99:0:1", "1:12:4", "1:14:4"]
    multi = run("read-multi", *items, extra=("--max-items", "2"))
    lines = multi.stdout.splitlines()
    expect(
        multi.returncode == 0
        and len(lines) == 5
        and lines[:2] == ["aabb0203", "00000000"]
        and lines[3] == "0c0d0e0f"
        and lines[2].startswith("error ")
        and lines[4].startswith("error "),
        f"{label}: read-multi over three requests: {multi.stdout!r} {multi.stderr!r}",
    )
    one = run(
        "read-multi", *items, extra=("--max-items", "0", "--max-request-bytes", "0")
    )
    expect(
        one.stdout == multi.stdout,
        f"{label}: read-multi in one request agrees: {one.stdout!r}",
    )
    too_large = run("read-multi", "1:0:4", extra=("--max-request-bytes", "50"))
    expect(
        too_large.returncode != 0 and "alone needs" in too_large.stderr,
        f"{label}: an item too large is refused: {too_large.stderr.strip()!r}",
    )
    written = run(
        "write-multi", "7:0:0102", "99:0:aa", "7:2:0304", extra=("--max-items", "1")
    )
    wl = written.stdout.splitlines()
    expect(
        written.returncode == 0
        and len(wl) == 3
        and wl[0] == "ok"
        and wl[2] == "ok"
        and wl[1].startswith("error "),
        f"{label}: write-multi over three requests: {written.stdout!r} {written.stderr!r}",
    )
    lids = run("read-lids", "0x8A0E0001", "3", "0", "4")
    expect(
        lids.returncode == 0 and lids.stdout.strip() == "0x14 aabb0203",
        f"{label}: read-lids DB1 [3, 0, 4]: {lids.stdout!r} {lids.stderr!r}",
    )
    browse = run("browse")
    expect(
        browse.returncode == 0 and browse.stdout.split("\n")[:2] == ["1 DB1", "7 DB7"],
        f"{label}: browse: {browse.stdout!r} {browse.stderr!r}",
    )
    missing = run("read", "99", "0", "1")
    expect(
        missing.returncode != 0,
        f"{label}: read of a missing DB fails: {missing.stderr.strip()!r}",
    )

    client = python_client(port, tls_ca)
    try:
        expect(
            client.db_read(1, 0, 4).hex() == "aabb0203",
            f"{label}: the Python client reads the Rust client's write",
        )
        expect(
            client.db_read(7, 0, 4).hex() == "01020304",
            f"{label}: the Python client reads the Rust write-multi",
        )
        client.db_write(7, 0, b"\x0a\x0b")
    finally:
        client.disconnect()
    mine = run("read", "7", "0", "4")
    expect(
        mine.stdout.strip() == "0a0b0304",
        f"{label}: the Rust client reads the Python client's write: {mine.stdout!r}",
    )


def plain_checks() -> None:
    with emulator() as server:
        data_checks(server.port, "plain V1")
    with emulator(max_response_pdu=8) as server:
        data_checks(server.port, "plain V1, 8-byte fragments")


def tls_checks(directory: str) -> None:
    cert_path, key_path, pin = certificate(directory)
    with emulator((cert_path, key_path)) as server:
        info = cli(server.port, "info", flags=("--tls-pin", pin))
        expect(
            info.returncode == 0
            and "tls true" in info.stdout
            and "version 2" in info.stdout,
            f"TLS: info: {info.stdout!r} {info.stderr!r}",
        )
        data_checks(
            server.port, "TLS V2, pinned", flags=("--tls-pin", pin), tls_ca=cert_path
        )
        ca = cli(server.port, "read", "1", "0", "2", flags=("--tls-ca", cert_path))
        expect(
            ca.returncode == 0 and ca.stdout.strip() == "aabb",
            f"TLS: verified against the CA: {ca.stdout!r} {ca.stderr!r}",
        )
        # the certificate names 127.0.0.1 only
        other_name = subprocess.run(
            [str(CLI), "--tls-ca", cert_path, "localhost", str(server.port), "info"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        expect(
            other_name.returncode != 0 and "not valid for name" in other_name.stderr,
            f"TLS: a certificate for another host is refused: {other_name.stderr.strip()!r}",
        )
        wrong = cli(server.port, "info", flags=("--tls-pin", "00" * 32))
        expect(
            wrong.returncode != 0 and "pinned" in wrong.stderr,
            f"TLS: a wrong pin is refused: {wrong.stderr.strip()!r}",
        )
        unchecked = cli(server.port, "info", flags=("--tls",))
        expect(
            unchecked.returncode != 0 and "--tls-pin" in unchecked.stderr,
            f"TLS: refused without a way to check the certificate: {unchecked.stderr.strip()!r}",
        )
        insecure = cli(server.port, "info", flags=("--tls-insecure",))
        expect(
            insecure.returncode == 0 and "tls true" in insecure.stdout,
            f"TLS: --tls-insecure accepts any certificate: {insecure.stderr.strip()!r}",
        )
        key_log = os.path.join(directory, "keys.log")
        logged = subprocess.run(
            [
                str(CLI),
                "--tls-pin",
                pin,
                "--tls-key-log",
                "127.0.0.1",
                str(server.port),
                "info",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            env={**os.environ, "SSLKEYLOGFILE": key_log},
        )
        lines = Path(key_log).read_text().split() if os.path.exists(key_log) else []
        expect(
            logged.returncode == 0 and "CLIENT_TRAFFIC_SECRET_0" in lines,
            f"TLS: --tls-key-log writes the session's secrets to SSLKEYLOGFILE: {lines[:1]!r} {logged.stderr!r}",
        )
    with emulator((cert_path, key_path), max_response_pdu=8) as server:
        data_checks(
            server.port,
            "TLS V2, 8-byte fragments",
            flags=("--tls-pin", pin),
            tls_ca=cert_path,
        )

    for device, mode in ((LEGACY_DEVICE, "legacy"), (NEW_DEVICE, "new")):
        options = {
            "device_string": device,
            "protection_level": AccessLevel.HMI_ACCESS,
            "password": "secret",
        }
        with emulator((cert_path, key_path), **options) as server:
            flags = ("--tls-pin", pin)
            before = cli(server.port, "info", flags=flags)
            expect(
                "protection-level 3" in before.stdout and device in before.stdout,
                f"{mode} legitimation: level 3 and the device string before a login: {before.stdout!r} {before.stderr!r}",
            )
            good = cli(server.port, "info", flags=flags + ("--password", "secret"))
            expect(
                good.returncode == 0 and "protection-level 0" in good.stdout,
                f"{mode} legitimation: the right password drops the level: {good.stdout!r} {good.stderr!r}",
            )
            bad = cli(server.port, "info", flags=flags + ("--password", "wrong"))
            expect(
                bad.returncode != 0 and "authentication failed" in bad.stderr,
                f"{mode} legitimation: a wrong password is refused: {bad.stderr.strip()!r}",
            )
            read = cli(
                server.port,
                "read",
                "1",
                "2",
                "4",
                flags=flags + ("--password", "secret"),
            )
            expect(
                read.stdout.strip() == "02030405",
                f"{mode} legitimation: read after the login: {read.stdout!r} {read.stderr!r}",
            )


def subscription_checks(
    label: str,
    tls: tuple[str, str] | None,
    flags: tuple[str, ...],
    fingerprint: str | None = None,
) -> None:
    """A data subscription on DB3's Int (LID 2) and a missing DB9: the initial value,
    a change written in the emulator, and the error for the missing item."""
    with emulator(tls, fingerprint=fingerprint) as server:
        db = server.register_symbolic_db(
            3, bytearray(16), 0x90000001, b"", {(2,): ("Int", 0, 0)}
        )
        db.write(0, b"\x00\x2a")
        process = subprocess.Popen(
            [
                str(CLI),
                *flags,
                "127.0.0.1",
                str(server.port),
                "subscribe",
                "14",
                "8A0E0003.2",
                "8A0E0009.2",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert process.stdout is not None
        first = process.stdout.readline().strip()
        db.write(0, b"\x04\xd2")
        second = process.stdout.readline().strip()
        # Twelve more changes: past the credit limit of 10, so they arrive only if the
        # client replenishes the credits.
        later = []
        for value in range(12):
            db.write(0, bytes([0, value]))
            later.append(process.stdout.readline().strip())
        try:
            _, stderr = process.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            _, stderr = process.communicate()
        expect(
            "1=002a" in first and "2=error" in first,
            f"{label} subscription: the initial value and the missing item's error: {first!r} {stderr.strip()!r}",
        )
        expect("1=04d2" in second, f"{label} subscription: the change: {second!r}")
        expect(
            later[-1].endswith("1=000b") and process.returncode == 0,
            f"{label} subscription: changes past the credit limit, then the delete: {later!r} {stderr.strip()!r}",
        )


def sessionkey_checks() -> None:
    give_python_client_key2()
    key2 = ("--test-key2", KEY2.hex())
    for fingerprint in ("01:BD426B091F08731A", "00:0448ACCBD5A0BFD2"):
        family = fingerprint[:2]
        for max_response_pdu in (None, 8):
            label = f"SessionKey family {family}" + (
                ", 8-byte fragments" if max_response_pdu else ""
            )
            with emulator(
                fingerprint=fingerprint, max_response_pdu=max_response_pdu
            ) as server:
                info = cli(server.port, "info", flags=key2)
                expect(
                    info.returncode == 0
                    and f"session-key {fingerprint}" in info.stdout
                    and "tls false" in info.stdout,
                    f"{label}: info: {info.stdout!r} {info.stderr!r}",
                )
                data_checks(server.port, label, flags=key2)
                legitimated = cli(
                    server.port,
                    "read",
                    "1",
                    "2",
                    "4",
                    flags=key2 + ("--password", "secret"),
                )
                expect(
                    legitimated.returncode == 0
                    and legitimated.stdout.strip() == "02030405",
                    f"{label}: read after the V1 legitimation: {legitimated.stdout!r} {legitimated.stderr!r}",
                )
                wrong_key = cli(
                    server.port, "read", "1", "0", "1", flags=("--test-key2", "00" * 24)
                )
                expect(
                    wrong_key.returncode != 0,
                    f"{label}: another session key fails: {wrong_key.stderr.strip()!r}",
                )
            # A renewal: the emulator serves the challenge at 303 only with a protection
            # level and a password, and accepts one renewal to the key it is given.
            options = {
                "protection_level": AccessLevel.FULL_ACCESS,
                "password": "secret",
                "renewal_session_keys": [SESSION_KEY],
                "max_response_pdu": max_response_pdu,
            }
            with emulator(fingerprint=fingerprint, **options) as server:
                renewed = cli(server.port, "renew", flags=key2)
                expect(
                    renewed.returncode == 0 and renewed.stdout.strip() == "renewed",
                    f"{label}: SessionKey renewal: {renewed.stdout!r} {renewed.stderr!r}",
                )
                refused = cli(server.port, "renew", flags=key2)
                expect(
                    refused.returncode != 0 and "refused the new key" in refused.stderr,
                    f"{label}: a renewal the PLC refuses fails: {refused.stderr.strip()!r}",
                )
                after = cli(server.port, "read", "1", "2", "4", flags=key2)
                expect(
                    after.returncode == 0 and after.stdout.strip() == "02030405",
                    f"{label}: a new session reads after the renewals: {after.stdout!r} {after.stderr!r}",
                )


def plcsim_checks() -> None:
    """S7-PLCSIM's key family 03: the P-256 blob is checked byte for byte against
    s7commplus in tests/session_key.rs; here the session runs against the emulator. The
    emulator does not lay out PLCSIM's write replies (s7commplus server.py says so), so
    multi-request writes are left out."""
    fingerprint = "03:09013727CCBFBF3C"
    key = ("--test-key2", KEY2.hex())
    for max_response_pdu in (None, 8):
        label = "PLCSIM family 03" + (", 8-byte fragments" if max_response_pdu else "")
        with emulator(
            fingerprint=fingerprint, max_response_pdu=max_response_pdu
        ) as server:
            info = cli(server.port, "info", flags=key)
            expect(
                info.returncode == 0 and f"session-key {fingerprint}" in info.stdout,
                f"{label}: info: {info.stdout!r} {info.stderr!r}",
            )
            write = cli(server.port, "write", "7", "0", "0a0b0c0d", flags=key)
            read = cli(server.port, "read", "7", "0", "4", flags=key)
            expect(
                write.returncode == 0 and read.stdout.strip() == "0a0b0c0d",
                f"{label}: write and read back: {write.stderr!r} {read.stdout!r} {read.stderr!r}",
            )
            legitimated = cli(
                server.port,
                "read",
                "1",
                "2",
                "4",
                flags=key + ("--password", "secret"),
            )
            expect(
                legitimated.returncode == 0
                and legitimated.stdout.strip() == "02030405",
                f"{label}: read after the 284-byte legitimation: {legitimated.stdout!r} {legitimated.stderr!r}",
            )
            renew = cli(server.port, "renew", flags=key)
            expect(
                renew.returncode != 0 and "renewal" in renew.stderr,
                f"{label}: no session key renewal: {renew.stderr.strip()!r}",
            )
            wrong_key = cli(
                server.port, "read", "1", "0", "1", flags=("--test-key2", "00" * 24)
            )
            expect(
                wrong_key.returncode != 0,
                f"{label}: another session key fails: {wrong_key.stderr.strip()!r}",
            )


def acceptance_checks() -> None:
    """The real-PLC acceptance report runs end to end. By default it creates nothing on
    the PLC; --subscriptions adds the subscription scenarios, and the emulator refuses
    alarm subscriptions, so that row fails here."""
    with emulator() as server:
        report = cli(server.port, "acceptance", "7:2")
        rows = [line for line in report.stdout.splitlines() if line.startswith("| ")]
        expect(
            report.returncode == 0
            and "| session | pass |" in report.stdout
            and "| subscription | skip | creates a subscription; pass --subscriptions |"
            in report.stdout
            and "| alarm subscription | skip |" in report.stdout
            and "| scratch write | pass | DB7.DBB2 written, read back and restored |"
            in report.stdout
            and len(rows) == 14
            and "127.0.0.1" not in report.stdout,
            f"acceptance: the read-only Markdown report: {report.stdout!r} {report.stderr!r}",
        )
        db = server.get_db(7)
        expect(
            db is not None and db.read(2, 1) == bytes(1),
            "acceptance: the scratch byte is restored",
        )
        opted_in = cli(server.port, "acceptance", "--subscriptions")
        expect(
            "| alarm subscription | FAIL |" in opted_in.stdout
            and "| scratch write | skip |" in opted_in.stdout,
            f"acceptance --subscriptions: runs the subscription scenarios: {opted_in.stdout!r}",
        )


def family_only_checks() -> None:
    """A PLC that names only its key family: the client tries the family's bundled keys,
    one session each, until the PLC accepts one (the third of family 01 here)."""
    key2 = ("--test-key2", KEY2.hex())
    with emulator(fingerprint="01:BD426B091F08731A", family_only=True) as server:
        info = cli(server.port, "info", flags=key2)
        expect(
            info.returncode == 0 and "session-key 01:BD426B091F08731A" in info.stdout,
            f"family-only key id: the client finds the accepted key: {info.stdout!r} {info.stderr!r}",
        )
        named = cli(
            server.port,
            "read",
            "1",
            "2",
            "4",
            flags=key2 + ("--session-key-fingerprint", "01:BD426B091F08731A"),
        )
        expect(
            named.returncode == 0 and named.stdout.strip() == "02030405",
            f"family-only key id: a named key connects at once: {named.stdout!r} {named.stderr!r}",
        )
        wrong = cli(
            server.port,
            "info",
            flags=key2 + ("--session-key-fingerprint", "01:A95850575DF7B3DE"),
        )
        expect(
            wrong.returncode != 0 and "refused the SecurityKey" in wrong.stderr,
            f"family-only key id: a named key the PLC refuses fails: {wrong.stderr.strip()!r}",
        )
        other_family = cli(
            server.port,
            "info",
            flags=key2 + ("--session-key-fingerprint", "00:0448ACCBD5A0BFD2"),
        )
        expect(
            other_family.returncode != 0 and "does not belong" in other_family.stderr,
            f"family-only key id: a key of another family is refused: {other_family.stderr.strip()!r}",
        )
    # An S7-1200 on FW V4.0: no key id, and the key inside the blob signs the frames.
    with emulator(fingerprint="01:BD426B091F08731A", blob_key_signs=True) as server:
        for flags in (
            key2,
            key2 + ("--session-key-fingerprint", "01:BD426B091F08731A"),
        ):
            read = cli(server.port, "read", "1", "2", "4", flags=flags)
            expect(
                read.returncode == 0 and read.stdout.strip() == "02030405",
                f"S7-1200 FW V4.0 without a key id: read: {read.stdout!r} {read.stderr!r}",
            )
    # An S7-1200 that reports SystemOMS 897: it takes a password only after a setup that echoed 704, and a
    # client without a password echoes 897.
    with emulator(fingerprint="01:BD426B091F08731A", high_oms=True) as server:
        for password in (("--password", "secret"), ()):
            read = cli(server.port, "read", "1", "2", "4", flags=key2 + password)
            expect(
                read.returncode == 0 and read.stdout.strip() == "02030405",
                f"SystemOMS 897, {'a' if password else 'no'} password: {read.stdout!r} {read.stderr!r}",
            )


def comment_checks(
    label: str, tls: tuple[str, str] | None, flags: tuple[str, ...], tls_ca: str | None
) -> None:
    """`comments` resolves what the Python client's get_comments() resolves."""
    docs = comment_documents
    with emulator(tls) as server:
        for number in (2, 3):
            server.register_raw_db(number, bytearray(16))
        for rid, class_id, name in docs.PROGRAM_OBJECTS:
            server.register_program_object(rid, class_id, name)
        for rid, documents in docs.DOCUMENTS.items():
            for dictionary, xml in documents:
                server.add_explore_document(
                    rid, docs.ATTRIBUTE[dictionary], dictionary, xml
                )
        lookups = [
            "DB1.level",
            "DB1.motor.speed",
            "DB3.speed",
            "DB1.limits[2]",
            "IArea.Drive.speed",
            "DB1.nothing",
        ]
        rust = cli(server.port, "comments", *lookups, flags=flags)
        client = python_client(server.port, tls_ca)
        try:
            comments = client.get_comments()
        finally:
            client.disconnect()
        expected = [f"languages {','.join(comments.languages_present)}"]
        expected += [f"{name}\t{comments[name]}" for name in comments]
        for name in lookups:
            languages = (
                ";".join(
                    f"{lang}={text}" for lang, text in comments.languages(name).items()
                )
                or "-"
            )
            expected.append(f"find {name}\t{comments.find(name) or '-'}\t{languages}")
        expect(
            rust.returncode == 0
            and rust.stdout.splitlines() == expected
            and len(comments) == 11,
            f"{label}: comments match Python get_comments(): {rust.stdout!r} {expected} {rust.stderr!r}",
        )


def session_checks(
    label: str, tls: tuple[str, str] | None, flags: tuple[str, ...], tls_ca: str | None
) -> None:
    """`session-info` reports what the Python client's session properties report."""
    with emulator(tls) as server:
        rust = cli(server.port, "--auto-reconnect", "session-info", flags=flags)
        client = python_client(server.port, tls_ca)
        try:
            info = client.device_info
            oms = client.session_oms_version
            roles = client.server_session_roles
            expected = [
                "device -"
                if info is None
                else f"device {info.order_number}|{info.firmware}|{info.name or '-'}|{info.family or '-'}",
                "oms -"
                if oms is None
                else f"oms {oms[0]} {'-' if oms[1] is None else oms[1]}",
                f"secured {str(client.secured_session).lower()}",
                # The emulator sends its per-connection session number as
                # ServerSession.Roles (305), so only its presence can be compared.
                "roles ?" if roles is None else "roles",
                "auto-reconnect true",
            ]
        finally:
            client.disconnect()
        lines = rust.stdout.splitlines()
        lines = [
            line.split(" ")[0]
            if line.startswith("roles ") and line[6:].isdigit()
            else line
            for line in lines
        ]
        expect(
            rust.returncode == 0 and lines == expected,
            f"{label}: session-info matches Python: {rust.stdout!r} {expected} {rust.stderr!r}",
        )


@contextmanager
def relay(port: int) -> Iterator[tuple[int, Callable[[], None]]]:
    """A TCP relay to `port` on a free port, and a function that cuts its connections."""
    listener = socket.create_server(("127.0.0.1", 0))
    sockets: list[socket.socket] = []
    lock = threading.Lock()

    def pump(source: socket.socket, sink: socket.socket) -> None:
        try:
            while data := source.recv(65536):
                sink.sendall(data)
        except OSError:
            pass
        finally:
            for s in (source, sink):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def accept() -> None:
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return
            upstream = socket.create_connection(("127.0.0.1", port))
            with lock:
                sockets.extend((client, upstream))
            threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
            threading.Thread(target=pump, args=(upstream, client), daemon=True).start()

    def cut() -> None:
        with lock:
            for s in sockets:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()
            sockets.clear()

    threading.Thread(target=accept, daemon=True).start()
    try:
        yield listener.getsockname()[1], cut
    finally:
        listener.close()
        cut()


def auto_reconnect_checks(
    label: str, tls: tuple[str, str] | None, flags: tuple[str, ...]
) -> None:
    """With --auto-reconnect a read that finds the connection cut reconnects and runs again;
    without it, the read fails."""
    for auto, expected_ok in ((True, True), (False, False)):
        with emulator(tls) as server, relay(server.port) as (port, cut):
            extra = ("--auto-reconnect",) if auto else ()
            process = subprocess.Popen(
                [
                    str(CLI),
                    *flags,
                    *extra,
                    "127.0.0.1",
                    str(port),
                    "read-after-reset",
                    "1",
                    "0",
                    "4",
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
            )
            assert process.stdin is not None and process.stdout is not None
            first = process.stdout.readline().strip()
            cut()
            time.sleep(0.2)
            process.stdin.write("go\n")
            process.stdin.flush()
            try:
                stdout, stderr = process.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                stdout, stderr = process.communicate()
            if expected_ok:
                ok = (
                    process.returncode == 0
                    and first == "00010203"
                    and stdout.split() == ["00010203", "generation", "1"]
                )
            else:
                ok = process.returncode != 0 and first == "00010203"
            expect(
                ok,
                f"{label}: a read after a cut connection {'reconnects' if auto else 'fails'} "
                f"(auto-reconnect {auto}): {first!r} {stdout!r} {stderr.strip()!r}",
            )


def callback_checks(
    label: str, tls: tuple[str, str] | None, flags: tuple[str, ...]
) -> None:
    """A subscription callback sees every notification the iterator delivers."""
    with emulator(tls) as server:
        db = server.register_symbolic_db(
            3, bytearray(16), 0x90000001, b"", {(2,): ("Int", 0, 0)}
        )
        db.write(0, b"\x00\x2a")
        process = subprocess.Popen(
            [
                str(CLI),
                *flags,
                "127.0.0.1",
                str(server.port),
                "subscribe-callbacks",
                "3",
                "8A0E0003.2",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        assert process.stdout is not None
        lines = [process.stdout.readline().strip()]
        for value in (b"\x04\xd2", b"\x00\x07"):
            db.write(0, value)
            lines.append(process.stdout.readline().strip())
        # read the rest through the same buffered reader: communicate() would skip
        # what readline() already buffered
        rest = process.stdout.read()
        assert process.stderr is not None
        stderr = process.stderr.read()
        process.wait(timeout=30)
        expect(
            process.returncode == 0
            and lines == ["callback 1=002a", "callback 1=04d2", "callback 1=0007"]
            and rest.strip() == "delivered 3 callbacks 3 removed true",
            f"{label}: subscription callbacks: {lines} {rest!r} {stderr.strip()!r}",
        )


def browse_checks(
    label: str, tls: tuple[str, str] | None, flags: tuple[str, ...], tls_ca: str | None
) -> None:
    """`tags` lists what the Python client's browse() lists, field for field."""
    with emulator(tls) as server:
        server.register_db(
            3,
            {
                "speed": ("Real", 0),
                "count": ("Int", 4),
                "running": ("Bool", 6, 3),
                "total": ("DInt", 8),
                "flags": ("Word", 12),
                "energy": ("LReal", 16),
            },
        )
        rust = cli(server.port, "tags", flags=flags)
        client = python_client(server.port, tls_ca)
        try:
            tags = client.browse()
        finally:
            client.disconnect()
        expected = [
            "\t".join(
                str(v)
                for v in (
                    t["name"],
                    t["access_sequence"],
                    t["data_type"],
                    t["opt_address"],
                    t["opt_bitoffset"],
                    t["nonopt_address"],
                    t["nonopt_bitoffset"],
                    t["symbol_crc"],
                    ",".join(f"{lo}:{n}" for lo, n in t["array_dimensions"]) or "-",
                    t["string_length"],
                )
            )
            for t in tags
        ]
        comments = '<CommentDictionary><Comment Path="1"><DictEntry Language="en-US">Speed ä</DictEntry></Comment></CommentDictionary>'
        server.add_explore_document(0x8A0E0003, 2546, 0x3C55436A, comments)
        xml = cli(server.port, "explore-xml", "3", "2546", flags=flags)
        expect(
            xml.returncode == 0 and xml.stdout.rstrip("\n") == comments,
            f"{label}: explore-xml decompresses a LineComm document: {xml.stdout!r} {xml.stderr!r}",
        )
        db3 = server.get_db(3)
        assert db3 is not None
        db3.titles = {1033: "Drive data", 1031: "Antriebsdaten"}
        db3.comments = {1033: "Speed and count"}
        db3.ident_es = db3.ident_es.replace(
            '<HeaderData Version="0.1" />',
            '<HeaderData Author="Gijs" Family="Drives" Name="ID7" Version="0.2" />',
        )
        server.register_program_object(0x8A12003C, 2578, "Motor", 60)
        properties = {
            ("DB", "3"): cli(server.port, "block-props", "DB", "3", flags=flags),
            ("DB", "DB3"): cli(server.port, "block-props", "DB", "DB3", flags=flags),
            ("FB", "Motor"): cli(
                server.port, "block-props", "FB", "Motor", flags=flags
            ),
        }
        client = python_client(server.port, tls_ca)
        try:
            for (kind, block), result in properties.items():
                p = client.block_properties(
                    int(block) if block.isdigit() else block, block_type=kind
                )

                def show(value: object) -> str:
                    if value is None:
                        return "-"
                    if isinstance(value, dict):
                        return ";".join(f"{k}={v}" for k, v in value.items()) or "-"
                    if isinstance(value, bool):
                        return str(value).lower()
                    return str(value)

                expected_props = [
                    f"{field} {show(getattr(p, field))}"
                    for field in (
                        "name", "number", "language", "load_memory", "work_memory", "block_modified_ns",
                        "interface_modified_ns", "data_modified_ns", "last_loaded_ns", "title", "comment",
                        "author", "family", "user_defined_id", "version", "block_type", "db_kind",
                        "db_type_name", "db_type_number", "is_failsafe", "datablock_type",
                    )
                ] + [f"type_info_rid {'-' if p.type_info_rid is None else f'{p.type_info_rid:#010x}'}"]  # fmt: skip
                expect(
                    result.returncode == 0
                    and result.stdout.splitlines() == expected_props,
                    f"{label}: block-props {kind} {block} matches Python: {result.stdout!r} {expected_props} {result.stderr!r}",
                )
        finally:
            client.disconnect()
        objects = cli(server.port, "objects", flags=flags)
        client = python_client(server.port, tls_ca)
        try:
            python_objects = [
                f"{o.rid:#010x} {o.class_id} {'-' if o.number is None else o.number} {o.language or '-'} {o.name}"
                for o in client.program_objects()
            ]
        finally:
            client.disconnect()
        expect(
            objects.returncode == 0 and objects.stdout.splitlines() == python_objects,
            f"{label}: objects match Python program_objects(): {objects.stdout!r} {python_objects} {objects.stderr!r}",
        )
        expect(
            rust.returncode == 0
            and rust.stdout.splitlines() == expected
            and len(expected) >= 6,
            f"{label}: tags match Python browse(): {rust.stdout.splitlines()} {expected} {rust.stderr!r}",
        )


TAG_VARIABLES = {
    "b": ("Bool", 0, 2),
    "by": ("Byte", 1),
    "c": ("Char", 2),
    "w": ("Word", 4),
    "i": ("Int", 6),
    "dw": ("DWord", 8),
    "di": ("DInt", 12),
    "r": ("Real", 16),
    "lr": ("LReal", 20),
    "us": ("USInt", 28),
    "ui": ("UInt", 30),
    "ud": ("UDInt", 32),
    "si": ("SInt", 36),
    "ul": ("ULInt", 40),
    "li": ("LInt", 48),
    "lw": ("LWord", 56),
    "s": ("String", 64),
    "ws": ("WString", 320),
}


def tag_checks(
    label: str, tls: tuple[str, str] | None, flags: tuple[str, ...], tls_ca: str | None
) -> None:
    """Typed reads and writes by name, crossed with the Python client's read_values/write_values."""
    written = {
        "DB3.b": True,
        "DB3.by": 200,
        "DB3.c": "x",
        "DB3.w": 0xBEEF,
        "DB3.i": -1234,
        "DB3.dw": 0xDEADBEEF,
        "DB3.di": -100000,
        "DB3.r": 1.5,
        "DB3.lr": -2.25,
        "DB3.us": 250,
        "DB3.ui": 65000,
        "DB3.ud": 4000000000,
        "DB3.si": -100,
        "DB3.ul": 2**63 + 5,
        "DB3.li": -(2**62),
        "DB3.lw": 0x0123456789ABCDEF,
        "DB3.s": "hello",
        "DB3.ws": "wörld €",
    }
    text = {True: "true", False: "false"}
    with emulator(tls) as server:
        server.register_db(3, TAG_VARIABLES, size=1024)
        client = python_client(server.port, tls_ca)
        try:
            client.write_values(written)
            got = cli(server.port, "get", *written, flags=flags)
            expected = [
                f"{n}={text.get(v, v) if isinstance(v, bool) else v}"
                for n, v in written.items()
            ]
            expect(
                got.returncode == 0 and got.stdout.splitlines() == expected,
                f"{label}: get reads what Python wrote: {got.stdout!r} {got.stderr!r}",
            )
            whole = cli(server.port, "get", "DB3", flags=flags)
            expect(
                whole.returncode == 0
                and whole.stdout.startswith("DB3={b: true, by: 200, c: x,")
                and whole.stdout.rstrip().endswith("s: hello, ws: wörld €}"),
                f"{label}: get of the whole DB as a struct: {whole.stdout!r} {whole.stderr!r}",
            )
            changes = {
                "DB3.b": ("false", False),
                "DB3.i": ("321", 321),
                "DB3.r": ("-0.5", -0.5),
                "DB3.c": ("Z", "Z"),
                "DB3.ul": ("18446744073709551615", 2**64 - 1),
                "DB3.s": ("bye", "bye"),
                "DB3.ws": ("日本", "日本"),
            }
            failures = [
                (name, result.stderr)
                for name, (value, _) in changes.items()
                if (
                    result := cli(server.port, "set", name, value, flags=flags)
                ).returncode
                != 0
            ]
            read_back = client.read_values(list(changes))
            expect(
                not failures and read_back == [v for _, v in changes.values()],
                f"{label}: set, read back by Python: {read_back} {failures}",
            )
            raw = cli(server.port, "read-tag", "DB3.di", flags=flags)
            expect(
                raw.stdout.strip() == "fffe7960",
                f"{label}: read-tag gives the raw bytes: {raw.stdout!r} {raw.stderr!r}",
            )
            refused = cli(server.port, "set", "DB3.us", "256", flags=flags)
            unknown = cli(server.port, "get", "DB3.nothing", flags=flags)
            expect(
                refused.returncode != 0
                and unknown.returncode != 0
                and client.read_value("DB3.us") == 250,
                f"{label}: out-of-range and unknown names are refused: {refused.stderr!r} {unknown.stderr!r}",
            )
        finally:
            client.disconnect()


def reconnect_checks(
    label: str, tls: tuple[str, str] | None, flags: tuple[str, ...]
) -> None:
    """A subscription survives reconnect() + resubscribe(), and a new data block is a program change.

    Without answers to the filtered EXPLORE for a type-info time, each block's first check
    after the change refreshes once and then stops being checked.
    """
    with emulator(tls) as server:
        db = server.register_symbolic_db(
            3, bytearray(16), 0x90000001, b"", {(2,): ("Int", 0, 0)}
        )
        db.write(0, b"\x00\x2a")
        process = subprocess.Popen(
            [
                str(CLI),
                *flags,
                "127.0.0.1",
                str(server.port),
                "resubscribe",
                "2",
                "8A0E0003.2",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        assert process.stdout is not None
        lines = [process.stdout.readline().strip() for _ in range(3)]
        db.write(0, b"\x04\xd2")
        lines.append(process.stdout.readline().strip())
        try:
            _, stderr = process.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            _, stderr = process.communicate()
        expect(
            process.returncode == 0
            and lines[0].startswith("before ")
            and lines[1] == "restored generation 1"
            and lines[2].endswith("1=002a")
            and lines[3].endswith("1=04d2"),
            f"{label}: a subscription restored on a new session: {lines} {stderr.strip()!r}",
        )

    for type_times, changes in ((False, "true true true false"), (True, "true false")):
        with emulator(tls, type_times=type_times) as server:
            server.register_db(3, {"speed": ("Real", 0), "count": ("Int", 4)})
            process = subprocess.Popen(
                [str(CLI), *flags, "127.0.0.1", str(server.port), "program-change"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
            )
            assert process.stdout is not None and process.stdin is not None
            ready = process.stdout.readline().strip()
            server.register_db(4, {"level": ("LReal", 0)})
            try:
                out, stderr = process.communicate("go\n", timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                out, stderr = process.communicate()
            expect(
                ready == "ready 2" and out.strip() == f"changed {changes} 3",
                f"{label}: a new data block is a program change, then no more: {ready!r} {out!r} {stderr.strip()!r}",
            )


def device_checks(
    label: str, tls: tuple[str, str] | None, flags: tuple[str, ...], tls_ca: str | None
) -> None:
    """Operating state, clock and identification, each checked against the emulator or the Python client."""
    with emulator(tls) as server:
        state = cli(server.port, "cpu-state", flags=flags)
        expect(
            state.stdout.strip() == "RUN",
            f"{label}: cpu-state in RUN: {state.stdout!r} {state.stderr!r}",
        )
        stop = cli(server.port, "stop", flags=flags)
        expect(
            stop.returncode == 0 and str(server.cpu_state.name) == "STOP",
            f"{label}: stop: {server.cpu_state!r} {stop.stderr!r}",
        )
        state = cli(server.port, "cpu-state", flags=flags)
        expect(
            state.stdout.strip() == "STOP",
            f"{label}: cpu-state in STOP: {state.stdout!r}",
        )
        run = cli(server.port, "run", flags=flags)
        expect(
            run.returncode == 0 and str(server.cpu_state.name) == "RUN",
            f"{label}: run: {server.cpu_state!r} {run.stderr!r}",
        )
        when = 1_765_000_000_123_456_000
        written = cli(server.port, "set-time", str(when), flags=flags)
        read = cli(server.port, "time", flags=flags)
        client = python_client(server.port, tls_ca)
        try:
            python_time = client.get_plc_time()
            identification = client.read_identification()
        finally:
            client.disconnect()
        expect(
            written.returncode == 0
            and int(read.stdout.strip()) // 1000 == when // 1000
            and int(python_time.timestamp() * 1_000_000) == when // 1000,
            f"{label}: set-time and time, read back by Python: {read.stdout!r} {python_time} {written.stderr!r}",
        )
        identify = cli(server.port, "identify", flags=flags)
        fields = dict(line.split(" ", 1) for line in identify.stdout.splitlines())
        expected = {
            "order-number": identification.order_number,
            "serial-number": identification.serial_number,
            "hardware-revision": str(identification.hardware_revision),
            "firmware": identification.firmware,
            "plant-designation": identification.plant_designation,
            "location": identification.location,
            "installation-date": identification.installation_date,
            "additional-information": identification.additional_information,
            "module-name": identification.module_name,
        }
        expect(
            identify.returncode == 0
            and {k: (None if v == "-" else v) for k, v in fields.items()} == expected,
            f"{label}: identify matches Python: {fields!r} {expected!r} {identify.stderr!r}",
        )


def program_command_checks(label: str, **options: object) -> None:
    """The program, CPU and job commands. The SessionKey checks compare with what the plain
    session's Python client read; they use an S7-1200 key, for which the emulator lays out
    the reply to a DeleteObject as PLCs do."""
    sessionkey = "fingerprint" in options
    key = ("--test-key2", KEY2.hex()) if sessionkey else ()
    with emulator(**options) as server:  # type: ignore[arg-type]
        program_checks.program_checks(
            lambda port, *args, flags=(): cli(port, *args, flags=(*key, *flags)),
            lambda condition, message: expect(condition, f"{label}: {message}"),
            server.port,
            sessionkey,
        )


def main() -> None:
    # The tag checks print non-Latin text; a Windows pipe defaults to the ANSI code page.
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")  # type: ignore[union-attr]
    if not CLI.exists():
        raise SystemExit(f"{CLI} is missing; run cargo build --release first")
    plain_checks()
    subscription_checks("plain V1", None, ())

    sessionkey_checks()
    plcsim_checks()
    acceptance_checks()
    family_only_checks()
    for fingerprint in ("01:BD426B091F08731A", "00:0448ACCBD5A0BFD2"):
        subscription_checks(
            f"SessionKey family {fingerprint[:2]}",
            None,
            ("--test-key2", KEY2.hex()),
            fingerprint,
        )
    device_checks("plain V1", None, (), None)
    browse_checks("plain V1", None, (), None)
    comment_checks("plain V1", None, (), None)
    session_checks("plain V1", None, (), None)
    auto_reconnect_checks("plain V1", None, ())
    callback_checks("plain V1", None, ())
    tag_checks("plain V1", None, (), None)
    reconnect_checks("plain V1", None, ())
    program_command_checks("plain V1")
    program_command_checks("SessionKey", fingerprint="01:BD426B091F08731A")
    with tempfile.TemporaryDirectory() as directory:
        tls_checks(directory)
        cert_path, key_path, pin = certificate(directory)
        subscription_checks("TLS V2", (cert_path, key_path), ("--tls-pin", pin))
        device_checks("TLS V2", (cert_path, key_path), ("--tls-pin", pin), cert_path)
        browse_checks("TLS V2", (cert_path, key_path), ("--tls-pin", pin), cert_path)
        comment_checks("TLS V2", (cert_path, key_path), ("--tls-pin", pin), cert_path)
        session_checks("TLS V2", (cert_path, key_path), ("--tls-pin", pin), cert_path)
        auto_reconnect_checks("TLS V2", (cert_path, key_path), ("--tls-pin", pin))
        callback_checks("TLS V2", (cert_path, key_path), ("--tls-pin", pin))
        tag_checks("TLS V2", (cert_path, key_path), ("--tls-pin", pin), cert_path)
        reconnect_checks("TLS V2", (cert_path, key_path), ("--tls-pin", pin))
    if failures:
        raise SystemExit(f"integration: {failures} checks failed")
    print("integration: all checks passed")


if __name__ == "__main__":
    sys.exit(main())
