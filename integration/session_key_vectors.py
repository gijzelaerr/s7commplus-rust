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

from s7commplus import _handshake
from s7commplus.v1_session_key import handshake, key_derivation, legitimation
from s7commplus.v1_session_key.keys import KeyFamily, get_public_key
from s7commplus.v1_session_key.plcsim import authenticator as plcsim_authenticator
from s7commplus.v1_session_key.plcsim import seed as plcsim_seed
from s7commplus.v1_session_key.real_plc import checksum, curve, fingerprint, present
from s7commplus.v1_session_key.utils import derive_key_id

OUT = (
    Path(__file__).resolve().parent.parent
    / "tests"
    / "data"
    / "session_key_vectors.json"
)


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
        "wire": [],
        "plcsim_blob": [],
        "plcsim_legitimation_blob": [],
    }
    for i in range(8):
        s = stream(f"primitive/{i}")
        block = int.from_bytes(s[0:8], "little")
        key = int.from_bytes(s[8:18], "big")
        vectors["present"].append(
            {
                "block": f"{block:016x}",
                "key": f"{key:020x}",
                "out": f"{present.encrypt(block, key):016x}",
            }
        )
        scalar = s[20:40]
        x = s[40:60]
        out = curve.x_multiply(
            int.from_bytes(scalar, "little"), int.from_bytes(x, "little")
        )
        vectors["curve"].append(
            {
                "scalar": scalar.hex(),
                "x": x.hex(),
                "out": out.to_bytes(20, "little").hex(),
            }
        )
        a = int.from_bytes(s[60:76], "little")
        b = int.from_bytes(s[76:92], "little")
        vectors["checksum"].append(
            {
                "a": f"{a:032x}",
                "b": f"{b:032x}",
                "out": f"{checksum.multiply(a, b):032x}",
            }
        )
        challenge = s[100:120]
        fp = bytearray(8)
        fingerprint.fingerprint_challenge(fp, challenge)
        vectors["fingerprint"].append(
            {"challenge": challenge.hex(), "out": bytes(fp).hex()}
        )
        key2 = s[120:144]
        vectors["session_key"].append(
            {
                "key2": key2.hex(),
                "challenge": challenge.hex(),
                "out": key_derivation.derive_session_key(key2, challenge).hex(),
            }
        )
        vectors["key_id"].append({"key": key2.hex(), "out": derive_key_id(key2).hex()})
        vectors["legitimation_key"].append(
            {
                "session_key": key2.hex(),
                "out": key_derivation.derive_legitimation_challenge_key(key2).hex(),
            }
        )

    cases = [
        ("00:E69E7A996524AFAC", KeyFamily.S7_1500),
        ("01:A95850575DF7B3DE", KeyFamily.S7_1200),
    ]
    for i in range(6):
        fp_name, family = cases[i % 2]
        public_key = get_public_key(fp_name)
        challenge = stream(f"challenge/{i}")[:20]
        draws = Draws(f"blob/{i}")
        with mock.patch("os.urandom", draws):
            blob, session_key = handshake.authenticate_real_plc(
                challenge, public_key, family
            )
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
            answer = legitimation.solve_legitimate_challenge_real_plc(
                legit_challenge, public_key, family, session_key, password
            )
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
    # PLCSIM (key family 03): P-256 ECIES seed and AES-GCM with a 24-bit counter.
    plcsim_keys = ["03:09013727CCBFBF3C", "03:5A9B6B015F48D284", "03:E90B455D3CC46013"]
    for i in range(6):
        fp_name = plcsim_keys[i % 3]
        public_key = get_public_key(fp_name)
        challenge = stream(f"plcsim-challenge/{i}")[:20]
        s = stream(f"plcsim-blob/{i}")
        key1, key2, iv = s[0:24], s[24:48], s[48:64]
        scalar = int.from_bytes(s[64:96], "big") % (plcsim_seed.ORDER - 1) + 1
        blob, session_key = plcsim_authenticator.authenticate(
            challenge, public_key, key1=key1, key2=key2, iv=iv, scalar=scalar
        )
        vectors["plcsim_blob"].append(
            {
                "fingerprint": fp_name,
                "challenge": challenge.hex(),
                "key1": key1.hex(),
                "key2": key2.hex(),
                "iv": iv.hex(),
                "scalar": scalar.to_bytes(32, "big").hex(),
                "blob": blob.hex(),
                "session_key": session_key.hex(),
            }
        )
        password = ["", "secret", "pässwörd"][i % 3]
        legit_challenge = stream(f"plcsim-legitimation/{i}")[:20]
        s = stream(f"plcsim-legitimation-draws/{i}")
        legit_iv = s[0:16]
        legit_scalar = int.from_bytes(s[16:48], "big") % (plcsim_seed.ORDER - 1) + 1
        challenge_key = key_derivation.derive_challenge_encryption_key(
            key_derivation.derive_legitimation_challenge_key(session_key)
        )
        seed = plcsim_seed.encrypt_seed(public_key, challenge_key, legit_scalar)
        answer = legitimation.solve_legitimate_challenge_plcsim(
            legit_challenge, public_key, session_key, password, seed=seed, iv=legit_iv
        )
        vectors["plcsim_legitimation_blob"].append(
            {
                "fingerprint": fp_name,
                "challenge": legit_challenge.hex(),
                "session_key": session_key.hex(),
                "password": password,
                "iv": legit_iv.hex(),
                "scalar": legit_scalar.to_bytes(32, "big").hex(),
                "blob": answer.hex(),
            }
        )
    # The request payloads around the SessionKey, byte for byte as s7commplus sends them.
    version = bytes.fromhex(
        "00170000013a823b00048101823f00151b313b36455337203231352d31414734302d305842302020203b56342e3200"
    )
    for i, (fp_name, family) in enumerate(cases):
        case = vectors["blob"][i]
        blob = bytes.fromhex(str(case["blob"]))
        session_key = bytes.fromhex(str(case["session_key"]))
        public_key = get_public_key(fp_name)
        security_key = _handshake._encode_security_key_struct(
            public_key, family, blob, session_key
        )
        session_id = 0x70000123 + i
        frame = _handshake._build_session_setup_frame(
            session_id, 2, version, 1, security_key
        )
        vectors["wire"].append(
            {
                "fingerprint": fp_name,
                "session_id": session_id,
                "blob": blob.hex(),
                "session_key": session_key.hex(),
                "server_session_version": version.hex(),
                "security_key": security_key.hex(),
                # The payload after the 14-byte request header, without the V2 frame.
                "setup_payload": frame[4 + 14 : -4].hex(),
                "activation_payload": _handshake._build_session_activate_payload(
                    session_id, 3
                ).hex(),
                "challenge_read_payload": _handshake._build_v1_get_var_substreamed_payload(
                    family, session_id, 303, 4
                ).hex(),
                "legitimation_payload": _handshake._build_v1_legitimation_payload(
                    session_id, 5, bytes(range(248)), family
                ).hex(),
                # The renewal: the new SecurityKey to 1830 in a plain SetVariable.
                "renewal_payload": _handshake._build_set_variable_payload(
                    session_id, 1830, security_key
                ).hex(),
            }
        )
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(
        json.dumps(vectors, indent=1, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
