"""End-to-end test of the Rust client against the Python s7commplus emulator.

Starts S7CommPlusServer on a free port, runs the s7commplus CLI against it, and checks
each result against the emulator's data and against the Python client. The checks run
against whole replies and against replies split into small fragments.

usage: run.py [PATH TO THE s7commplus BINARY]
"""

import os
import subprocess
import sys
from pathlib import Path

from s7commplus import Client
from s7commplus.server import S7CommPlusServer

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CLI = ROOT / "target" / "release" / ("s7commplus.exe" if os.name == "nt" else "s7commplus")


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")
    print(f"ok: {message}")


def run_checks(cli: Path, max_response_pdu: int | None) -> None:
    print(f"emulator max_response_pdu={max_response_pdu}")
    server = S7CommPlusServer(max_response_pdu=max_response_pdu)
    db1 = bytearray(range(16))
    server.register_raw_db(1, db1)
    server.register_raw_db(7, bytearray(4))
    server.register_raw_db(300, bytearray(range(256)) * 8)
    server.start(port=0)
    port = server.port

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(cli), "--port", str(port), "127.0.0.1", *args], capture_output=True, text=True, timeout=60, check=False
        )

    def ok(*args: str) -> str:
        result = run(*args)
        if result.returncode != 0:
            raise SystemExit(f"FAIL: {' '.join(args)} exited {result.returncode}: {result.stderr.strip()}")
        return result.stdout

    try:
        info = ok("info")
        expect("protocol_version 1" in info, "the session negotiates V1")

        expect(ok("read", "1", "2", "4").strip() == "02030405", "read DB1 bytes 2..5")
        expect(ok("read", "300", "1000", "600").strip() == (bytes(range(256)) * 8)[1000:1600].hex(), "read 600 bytes of DB300")

        ok("write", "7", "0", "deadbeef")
        expect(ok("read", "7", "0", "4").strip() == "deadbeef", "write DB7 and read it back")
        python = Client()
        python.connect("127.0.0.1", port=port)
        expect(python.db_read(7, 0, 4) == bytes.fromhex("deadbeef"), "the Python client reads the Rust client's write")
        python.db_write(7, 0, bytes.fromhex("01020304"))
        python.disconnect()
        expect(ok("read", "7", "0", "4").strip() == "01020304", "the Rust client reads the Python client's write")

        lines = ok("read-multi", "1:0:2", "7:1:2", "1:14:2").split()
        expect(lines == ["0001", "0203", "0e0f"], "read three ranges in one request")
        lines = ok("read-multi", *[f"300:{i * 4}:4" for i in range(120)]).split()
        expect(
            lines == [(bytes(range(256)) * 8)[i * 4 : i * 4 + 4].hex() for i in range(120)],
            "read 120 ranges, split over several requests",
        )
        ok("write-multi", "7:0:aa", "7:3:bb")
        expect(ok("read", "7", "0", "4").strip() == "aa0203bb", "write two ranges in one request")

        missing = run("read", "99", "0", "4")
        expect(missing.returncode != 0, "a read of a missing DB fails")

        explore = ok("explore").strip()
        expect(explore.startswith("00"), "EXPLORE of the program answers return value 0")
    finally:
        server.stop()


def main() -> None:
    cli = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_CLI
    run_checks(cli, None)
    run_checks(cli, 64)
    print("all checks passed")


if __name__ == "__main__":
    main()
