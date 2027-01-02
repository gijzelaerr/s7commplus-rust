"""Run a stress client against the s7commplus emulator through a proxy that breaks the connection.

usage: stress.py [--seconds N] [--modes a,b] [--seed N] [--session KIND] CLIENT...

The proxy sits between the client under test and ``integration/stress_emulator.py``, whose sessions
are plain, sessionkey or tls (KIND). CLIENT is called as ``CLIENT HOST PORT SECONDS SEED``, with the
session in STRESS_SESSION (``tls:SHA256`` names the emulator's certificate). Each mode is one kind of
trouble:

clean      nothing; every operation must succeed
slow       replies come late and in small pieces, within the timeout; every operation must succeed
stall      some replies come after the client's timeout: a late reply must not answer the next request
drip       some replies come one byte at a time, slower than the timeout allows for the whole reply,
           or never end
silent     some connections stop answering without closing
drop       connections are closed or reset at random points, also in the middle of a frame
refuse     as drop, and the PLC refuses new connections part of the time
duplicate  replies are repeated, or sent again later
corrupt    bits, bytes and lengths of the replies are damaged
garbage    random frames and random bytes come between the replies
mixed      all of the above

The trouble stops for the last seconds of a run, in which the client must recover. The client
connects, reads back what it wrote, connects again when its connection is gone, and ends with
one line of JSON: ok, errors, connects, mismatches (data read back that differs from the data
written), wrong_size, unexpected (errors that are not the library's own), slowest_ms, and
recovered (whether its last operations succeeded). A run fails on a crash, a hang, a wrong
size, an unexpected error or no recovery, and on a mismatch, unless the mode damages replies and the
session is plain. A sessionkey or tls session detects damage; in a sessionkey session only repeated
frames, whose HMAC is right, may still give one.
The memory, threads and open files of the client are sampled during the run.
"""

import argparse
import asyncio
import json
import os
import random
import socket
import struct
import sys
import time
from pathlib import Path

TIMEOUT = 0.5  # the timeout every stress client sets
SLOWEST_MS = 12_000
MODES = (
    "clean",
    "slow",
    "stall",
    "drip",
    "silent",
    "drop",
    "refuse",
    "duplicate",
    "corrupt",
    "garbage",
    "mixed",
)
DAMAGING = {"duplicate", "corrupt", "garbage", "mixed"}
MAY_MISMATCH = {"plain": DAMAGING, "sessionkey": {"duplicate", "mixed"}, "tls": set()}
FAULTLESS = {"clean", "slow"}


class Proxy:
    def __init__(
        self, target: int, mode: str, rng: random.Random, quiet_after: float
    ) -> None:
        self.target, self.mode, self.rng, self.quiet_after = (
            target,
            mode,
            rng,
            quiet_after,
        )
        self.faults = 0
        self.connections = 0
        self.port = 0

    def pick(self) -> str:
        if time.monotonic() > self.quiet_after:
            return "clean"
        if self.mode == "mixed":
            return self.rng.choice(MODES[1:-1])
        return self.mode

    async def start(self) -> None:
        server = await asyncio.start_server(self.accept, "127.0.0.1", 0)
        self.port = server.sockets[0].getsockname()[1]

    @staticmethod
    def reset(writer: asyncio.StreamWriter) -> None:
        """Close with a TCP reset."""
        sock = writer.get_extra_info("socket")
        try:
            sock.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_LINGER,
                struct.pack("hh" if os.name == "nt" else "ii", 1, 0),
            )
        except OSError:
            pass
        writer.transport.abort()

    async def accept(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.connections += 1
        if self.pick() == "refuse" and self.rng.random() < 0.5:
            self.faults += 1
            self.reset(writer)
            return
        try:
            up_reader, up_writer = await asyncio.open_connection(
                "127.0.0.1", self.target
            )
        except OSError:
            self.reset(writer)
            return

        async def requests() -> None:
            while data := await reader.read(65536):
                up_writer.write(data)
                await up_writer.drain()

        pumps = [
            asyncio.create_task(requests()),
            asyncio.create_task(self.replies(up_reader, writer)),
        ]
        try:
            await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for pump in pumps:
                pump.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)
            for w in (writer, up_writer):
                w.close()

    async def pieces(
        self, writer: asyncio.StreamWriter, data: bytes, largest: int, delay: float
    ) -> None:
        while data:
            n = self.rng.randint(1, largest)
            writer.write(data[:n])
            await writer.drain()
            data = data[n:]
            await asyncio.sleep(self.rng.random() * delay)

    def damage(self, frame: bytes) -> bytes:
        rng, b = self.rng, bytearray(frame)
        for _ in range(rng.choice((1, 1, 2, 4))):
            kind, i = rng.randrange(8), rng.randrange(len(b))
            if kind <= 1:
                b[i] ^= 1 << rng.randrange(8)
            elif kind == 2:
                b[i] = rng.choice((0, 1, 0x7F, 0x80, 0xFF))
            elif kind == 3:  # a length that promises more or less than follows
                b[2:4] = rng.choice(
                    (0, 3, 4, 6, 7, len(b) - 1, len(b) + 1, len(b) + 40, 0xFFFF)
                ).to_bytes(2, "big")
            elif kind == 4 and len(b) > 8:  # a shorter frame with a matching length
                del b[rng.randrange(5, len(b)) :]
                b[2:4] = len(b).to_bytes(2, "big")
            elif kind == 5:  # a longer frame with a matching length
                b += rng.randbytes(rng.randrange(1, 60))
                b[2:4] = len(b).to_bytes(2, "big")
            elif kind == 6:
                b[i : i + 4] = b"\xff" * min(4, len(b) - i)
            else:
                b[i] = rng.randrange(256)
        return bytes(b)

    async def replies(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        rng = self.rng
        old: list[bytes] = []
        while True:
            try:
                head = await reader.readexactly(4)
                frame = head + await reader.readexactly(
                    max(int.from_bytes(head[2:], "big") - 4, 0)
                )
            except (asyncio.IncompleteReadError, OSError):
                return
            mode = self.pick()
            hit = mode not in FAULTLESS and rng.random() < 0.04
            if mode == "slow":
                self.faults += 1
                if rng.random() < 0.3:
                    await asyncio.sleep(rng.random() * TIMEOUT / 8)
                    await self.pieces(writer, frame, 60, 0.004)
                    continue
            if hit:
                self.faults += 1
                if mode == "stall":
                    await asyncio.sleep(TIMEOUT * rng.uniform(0.9, 2))
                elif (
                    mode == "drip" and rng.random() < 0.5
                ):  # empty data units that never end the reply
                    for _ in range(60):
                        writer.write(b"\x03\x00\x00\x07\x02\xf0\x00")
                        await writer.drain()
                        await asyncio.sleep(TIMEOUT * 0.7)
                    return
                elif mode == "drip":
                    for i in range(len(frame)):
                        writer.write(frame[i : i + 1])
                        await writer.drain()
                        await asyncio.sleep(TIMEOUT * 0.7)
                    continue
                elif mode == "silent":
                    await asyncio.sleep(3600)
                elif mode in ("drop", "refuse"):
                    writer.write(frame[: rng.randrange(len(frame) + 1)])
                    if rng.random() < 0.5:
                        self.reset(writer)
                    else:
                        await writer.drain()
                    return
                elif mode == "duplicate":
                    writer.write(
                        rng.choice(old + [frame]) + frame
                        if rng.random() < 0.7
                        else frame + frame
                    )
                    continue
                elif mode == "corrupt":
                    frame = self.damage(frame)
                elif mode == "garbage":
                    n = rng.choice((1, 3, 20, 200))
                    junk = rng.randbytes(n)
                    if rng.random() < 0.7:
                        junk = (
                            b"\x03\x00"
                            + (n + 7).to_bytes(2, "big")
                            + b"\x02\xf0\x80"
                            + junk
                        )
                    writer.write(junk)
            old = (old + [frame])[-8:]
            writer.write(frame)
            await writer.drain()


def resources(pid: int) -> tuple[int, int, int] | None:
    """Resident memory (KiB), threads and open files of a process (Linux)."""
    try:
        status = Path(f"/proc/{pid}/status").read_text()
        fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
        return (
            int(fields["VmRSS"].split()[0]),
            int(fields["Threads"]),
            len(os.listdir(f"/proc/{pid}/fd")),
        )
    except (OSError, KeyError):
        return None


async def run(mode: str, args: argparse.Namespace) -> bool:
    emulator = await asyncio.create_subprocess_exec(
        sys.executable, str(Path(__file__).with_name("stress_emulator.py")), args.session,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )  # fmt: skip
    assert emulator.stdout is not None and emulator.stdin is not None
    session, port = (await emulator.stdout.readline()).decode().split()
    target = int(port)
    quiet = min(5.0, args.seconds / 4)
    proxy = Proxy(
        target,
        mode,
        random.Random(f"{args.seed}/{mode}"),
        time.monotonic() + args.seconds - quiet,
    )
    await proxy.start()
    client = await asyncio.create_subprocess_exec(
        *args.client, "127.0.0.1", str(proxy.port), str(args.seconds), str(args.seed),
        env={**os.environ, "STRESS_SESSION": session}, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )  # fmt: skip
    samples: list[tuple[int, int, int]] = []

    async def sample() -> None:
        while True:
            await asyncio.sleep(max(args.seconds / 40, 0.5))
            if (now := resources(client.pid)) is not None:
                samples.append(now)

    sampler = asyncio.create_task(sample())
    problems: list[str] = []
    out = err = b""
    try:
        out, err = await asyncio.wait_for(client.communicate(), args.seconds + 40)
    except TimeoutError:
        problems.append("hangs")
        client.kill()
    sampler.cancel()
    emulator.stdin.close()
    try:
        await asyncio.wait_for(emulator.wait(), 5)
    except TimeoutError:
        emulator.kill()
    if client.returncode and not problems:
        problems.append(f"exit code {client.returncode}")
    try:
        result = json.loads(out.decode().strip().splitlines()[-1])
    except (IndexError, ValueError):
        result = {}
        problems.append("no result")
    if result:
        if not result["ok"]:
            problems.append("no operation succeeded")
        if not result["recovered"]:
            problems.append("did not recover")
        if result["wrong_size"]:
            problems.append(f"{result['wrong_size']} results of the wrong size")
        if result["unexpected"]:
            problems.append(f"unexpected errors {result['unexpected'][:5]}")
        if result["mismatches"] and mode not in MAY_MISMATCH[args.session]:
            problems.append(f"{result['mismatches']} mismatches")
        if result["errors"] and mode in FAULTLESS:
            problems.append(f"{result['errors']} errors without a fault")
        if result["slowest_ms"] > SLOWEST_MS:
            problems.append(f"an operation took {result['slowest_ms']} ms")
    use = ""
    if len(samples) >= 8:
        early, late = samples[len(samples) // 4], samples[-2]
        use = f" memory {early[0] // 1024}->{late[0] // 1024} MiB, threads {early[1]}->{late[1]}, files {early[2]}->{late[2]}"
        if late[1] > early[1] + 20 or late[2] > early[2] + 20:
            problems.append("leaks threads or files")
        if args.seconds >= 300 and late[0] > early[0] * 1.5 + 20 * 1024:
            problems.append("leaks memory")
    shown = {k: v for k, v in result.items() if k not in ("unexpected",)}
    print(
        f"{'FAIL' if problems else 'ok  '} {mode:9} {shown} faults {proxy.faults}{use}",
        flush=True,
    )
    for problem in problems:
        print(f"       {problem}")
    if problems and err:
        print(
            "       "
            + err.decode(errors="replace")[-args.show :].replace("\n", "\n       ")
        )
    return not problems


async def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--seconds", type=float, default=20, help="length of each mode's run (20)"
    )
    parser.add_argument("--modes", default=",".join(MODES))
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument(
        "--session", choices=("plain", "sessionkey", "tls"), default="plain"
    )
    parser.add_argument(
        "--parallel", type=int, default=3, help="modes to run at once (3)"
    )
    parser.add_argument("--show", type=int, default=2000)
    parser.add_argument("client", nargs="+")
    args = parser.parse_args()
    limit = asyncio.Semaphore(args.parallel)

    async def one(mode: str) -> bool:
        async with limit:
            return await run(mode, args)

    results = await asyncio.gather(*(one(mode) for mode in args.modes.split(",")))
    print(f"{sum(results)} of {len(results)} modes pass")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
