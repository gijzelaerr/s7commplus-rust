"""Write tests/data/session_key_vectors.json: known answers from the Python s7commplus.

Runs s7commplus's V1 SessionKey code (a port of HarpoS7, MIT) with fixed random draws and
records its blobs, session keys and primitives, so that `cargo test` can check the Rust
port against them without Python. Run with the s7commplus commit in S7COMMPLUS_PIN:

    python integration/session_key_vectors.py
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest import mock

from s7commplus.v1_session_key import handshake, key_derivation, legitimation
from s7commplus.v1_session_key.keys import KeyFamily, get_public_key
from s7commplus.v1_session_key.real_plc import checksum, curve, fingerprint, present
from s7commplus.v1_session_key.utils import derive_key_id

OUT = Path(__file__).resolve().parent.parent / "tests" / "data" / "session_key_vectors.json"


def stream(label: str) -> bytes:
    """A deterministic byte stream for a label."""
    out = b""
    counter = 0
    while len(out) < 4096:
        out += hashlib.sha256(f"{label}/{counter}".encode()).digest()
        counter += 1
    return out


class Draws:
    """Replace os.urandom with consecutive slices of a fixed stream, and record them."""

    def __init__(self, label: str) -> None:
        self.data = stream(label)
        self.offset = 0
        self.taken: list[bytes] = []

    def __call__(self, n: int) -> bytes:
        chunk = self.data[self.offset : self.offset + n]
        self.offset += n
        self.taken.append(chunk)
        return chunk


def main() -> None:
    vectors: dict[str, list[dict[str, object]]] = {
        "present": [],
        "curve": [],
        "checksum": [],
        "fingerprint": [],
        "session_key": [],
        "key_id": [],
        "legitimation_key": [],
        "blob": [],
        "legitimation_blob": [],
    }
    for i in range(8):
        s = stream(f"primitive/{i}")
        block = int.from_bytes(s[0:8], "little")
        key = int.from_bytes(s[8:18], "big")
        vectors["present"].append({"block": f"{block:016x}", "key": f"{key:020x}", "out": f"{present.encrypt(block, key):016x}"})
        scalar = s[20:40]
        x = s[40:60]
        out = curve.x_multiply(int.from_bytes(scalar, "little"), int.from_bytes(x, "little"))
        vectors["curve"].append({"scalar": scalar.hex(), "x": x.hex(), "out": out.to_bytes(20, "little").hex()})
        a = int.from_bytes(s[60:76], "little")
        b = int.from_bytes(s[76:92], "little")
        vectors["checksum"].append({"a": f"{a:032x}", "b": f"{b:032x}", "out": f"{checksum.multiply(a, b):032x}"})
        challenge = s[100:120]
        fp = bytearray(8)
        fingerprint.fingerprint_challenge(fp, challenge)
        vectors["fingerprint"].append({"challenge": challenge.hex(), "out": bytes(fp).hex()})
        key2 = s[120:144]
        vectors["session_key"].append(
            {"key2": key2.hex(), "challenge": challenge.hex(), "out": key_derivation.derive_session_key(key2, challenge).hex()}
        )
        vectors["key_id"].append({"key": key2.hex(), "out": derive_key_id(key2).hex()})
        vectors["legitimation_key"].append(
            {"session_key": key2.hex(), "out": key_derivation.derive_legitimation_challenge_key(key2).hex()}
        )

    cases = [("00:E69E7A996524AFAC", KeyFamily.S7_1500), ("01:A95850575DF7B3DE", KeyFamily.S7_1200)]
    for i in range(6):
        fp_name, family = cases[i % 2]
        public_key = get_public_key(fp_name)
        challenge = stream(f"challenge/{i}")[:20]
        draws = Draws(f"blob/{i}")
        with mock.patch("os.urandom", draws):
            blob, session_key = handshake.authenticate_real_plc(challenge, public_key, family)
        key2, key1, iv, blinding, prng2 = draws.taken
        vectors["blob"].append(
            {
                "fingerprint": fp_name,
                "challenge": challenge.hex(),
                "key1": key1.hex(),
                "key2": key2.hex(),
                "iv": iv.hex(),
                "blinding": blinding.hex(),
                "prng2": prng2.hex(),
                "blob": blob.hex(),
                "session_key": session_key.hex(),
            }
        )
        password = ["", "secret", "pässwörd"][i % 3]
        legit_challenge = stream(f"legitimation/{i}")[:20]
        draws = Draws(f"legitimation-draws/{i}")
        with mock.patch("os.urandom", draws):
            answer = legitimation.solve_legitimate_challenge_real_plc(legit_challenge, public_key, family, session_key, password)
        iv, blinding, prng2 = draws.taken
        vectors["legitimation_blob"].append(
            {
                "fingerprint": fp_name,
                "challenge": legit_challenge.hex(),
                "session_key": session_key.hex(),
                "password": password,
                "iv": iv.hex(),
                "blinding": blinding.hex(),
                "prng2": prng2.hex(),
                "blob": answer.hex(),
            }
        )
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(vectors, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
