# s7commplus-rust

An unofficial Rust implementation of the Siemens S7CommPlus protocol (S7-1200 and
S7-1500), with a `no_std` core and no dependencies. Its codecs are
checked against the [lean-s7commplus](https://github.com/gijzelaerr/lean-s7commplus)
conformance corpus, the language-neutral cases generated from the Lean model.

**Status:** early. The client opens plain (non-TLS) V1 sessions, reads and writes data
block and memory area bytes (one item or a batch, split over requests within the
PLC's limits), and sends EXPLORE requests. It is tested against the Python
[s7commplus](https://github.com/gijzelaerr/s7commplus) emulator, not yet against a
real PLC. TLS (V2/V3), password legitimation, the V1 SessionKey handshake, symbolic
access, subscriptions and alarms are not there yet. The codecs pass the corpus's
`u32`, `u64`, `i32`, `i64` and `pvalue` cases. Do not connect this to production
equipment: test only against an isolated, non-safety-critical controller.

```rust
use s7commplus::{Client, ConnectOptions};

let mut client = Client::connect("192.168.0.1", 102, ConnectOptions::default())?;
let data = client.db_read(1, 0, 4)?;
client.db_write(1, 0, &[1, 2, 3, 4])?;
client.disconnect();
```

The codecs (`vlq`, `pvalue`, `frame`, `message`, `session`) are `no_std` with `alloc`;
the client, transport and the `s7commplus` command-line tool need the default `std`
feature.

## Build

```console
cargo test
cargo build --release
```

## Emulator test

`integration/run.py` runs the command-line client against the Python emulator, with
whole and with fragmented replies, and checks its results against the emulator's data
and the Python client:

```console
python -m pip install "s7commplus @ git+https://github.com/gijzelaerr/s7commplus@<the commit ci.yml pins>"
cargo build --release
python integration/run.py
```

## Conformance

`CORPUS_PIN` is the lean-s7commplus commit whose `conformance/v1` corpus this library
must pass, and `CORPUS_KINDS` lists the decoder kinds it implements so far. CI runs:

```console
python lean-s7commplus/integration/conformance.py check-oracle --kinds "$(cat CORPUS_KINDS)" target/release/s7commplus-decode-oracle
```

A scheduled workflow opens a pull request when the corpus changes. A fix for a bug
starts as a corpus case in lean-s7commplus, so it fails here, in the other ports and in
s7commplus until each is fixed.

## Licence

MIT. Code derived from Python s7commplus keeps its attribution; the V1 SessionKey
code, when added, derives from HarpoS7 (MIT) and will carry its notice.
