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
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from s7commplus import Client
from s7commplus.protocol import AccessLevel, DataType, ProtocolVersion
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
    4-byte word as a real CPU 1214C writes it (lean-s7commplus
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
    **options: object,
) -> Iterator[S7CommPlusServer]:
    version = ProtocolVersion.V2 if tls else ProtocolVersion.V1
    if fingerprint is not None:
        server_class = FamilyOnlyServer if family_only else SessionKeyServer
        server: S7CommPlusServer = server_class(
            public_key_fingerprint=fingerprint,
            session_challenge=CHALLENGE,
            session_key=SESSION_KEY,
            **options,  # type: ignore[arg-type]
        )
    else:
        server = S7CommPlusServer(protocol_version=version, **options)  # type: ignore[arg-type]
    server.register_raw_db(1, bytearray(range(16)))
    server.register_raw_db(7, bytearray(4))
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
        wrong = cli(server.port, "info", flags=("--tls-pin", "00" * 32))
        expect(
            wrong.returncode != 0 and "pinned" in wrong.stderr,
            f"TLS: a wrong pin is refused: {wrong.stderr.strip()!r}",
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


def main() -> None:
    if not CLI.exists():
        raise SystemExit(f"{CLI} is missing; run cargo build --release first")
    plain_checks()
    subscription_checks("plain V1", None, ())

    sessionkey_checks()
    family_only_checks()
    for fingerprint in ("01:BD426B091F08731A", "00:0448ACCBD5A0BFD2"):
        subscription_checks(
            f"SessionKey family {fingerprint[:2]}",
            None,
            ("--test-key2", KEY2.hex()),
            fingerprint,
        )
    device_checks("plain V1", None, (), None)
    with tempfile.TemporaryDirectory() as directory:
        tls_checks(directory)
        cert_path, key_path, pin = certificate(directory)
        subscription_checks("TLS V2", (cert_path, key_path), ("--tls-pin", pin))
        device_checks("TLS V2", (cert_path, key_path), ("--tls-pin", pin), cert_path)
    if failures:
        raise SystemExit(f"integration: {failures} checks failed")
    print("integration: all checks passed")


if __name__ == "__main__":
    sys.exit(main())
