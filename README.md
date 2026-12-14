# s7commplus-rust

An unofficial Rust implementation of the Siemens S7CommPlus protocol (S7-1200 and
S7-1500), with a `no_std` (`alloc`) codec core. Its codecs are
checked against the [lean-s7commplus](https://github.com/gijzelaerr/lean-s7commplus)
conformance corpus, the language-neutral cases generated from the Lean model.

**Status:** early. The decoders pass every kind of the corpus: VLQs, PValues, the
legitimation challenge, protection level and mode, vartype and varname lists,
subscription and alarm notifications. There is no client yet. Do not connect this to production equipment: test only
against an isolated, non-safety-critical controller.

## Build

```console
cargo test
cargo build --release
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
