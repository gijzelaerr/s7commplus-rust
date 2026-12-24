# Contributing

```console
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo build --release --features zlib-dicts
python integration/run.py   # the CLI against the s7commplus emulator
```

`integration/run.py` needs the Python [s7commplus](https://github.com/gijzelaerr/s7commplus-python)
package at the commit in `S7COMMPLUS_PIN`:

```console
pip install "s7commplus @ git+https://github.com/gijzelaerr/s7commplus-python@$(cat S7COMMPLUS_PIN)"
```

The codecs must also pass the s7commplus-lean conformance corpus at the commit in `CORPUS_PIN`, for
the decoder kinds listed in `CORPUS_KINDS`:

```console
git clone https://github.com/gijzelaerr/s7commplus-lean .corpus && git -C .corpus checkout "$(cat CORPUS_PIN)"
python .corpus/integration/conformance.py check-oracle --kinds "$(cat CORPUS_KINDS)" target/release/s7commplus-decode-oracle
```

A scheduled workflow opens a pull request when the corpus changes. A protocol bug is fixed first as a
corpus case in s7commplus-lean, so it fails here, in the other ports and in the Python package until each
of them is fixed.

## Stress test

`integration/stress.py` puts the client behind a proxy that delays, drops, repeats and damages the replies of the
s7commplus emulator, and checks that it never hangs, crashes or returns data of the wrong size, and that it recovers
(CI runs it once a week, not on pull requests). `--session` is `plain`, `sessionkey` or `tls`:

```console
cargo build --example stress
python integration/stress.py --session tls -- target/debug/examples/stress
```

## Releasing

1. Update the version in `Cargo.toml` and add its section to `CHANGELOG.md`.
2. Tag `vX.Y.Z` on `main` and publish a GitHub release. The release workflow checks that the tag matches
   the version, runs the tests and publishes to crates.io.
