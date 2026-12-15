# s7commplus-rust

An unofficial Rust implementation of the Siemens S7CommPlus protocol (S7-1200 and
S7-1500), with a `no_std` (`alloc`) codec core. Its codecs are
checked against the [lean-s7commplus](https://github.com/gijzelaerr/lean-s7commplus)
conformance corpus, the language-neutral cases generated from the Lean model.

**Status:** early. The decoders pass every kind of the corpus: VLQs, PValues, the
legitimation challenge, protection level and mode, vartype and varname lists,
subscription and alarm notifications. The blocking client (feature `std`, on by
default) connects over plain S7CommPlus V1 and over TLS (V2/V3 with TLS 1.3, feature
`tls`), legitimates with a password (legacy SHA-1 and the new AES/OMS exchange), and
reads and writes DBs, memory areas and symbolic LID paths in planned chunks, lists the
data blocks, reads type information and browses the symbolic tags (`browse()`, the flat
tag list s7commplus builds from the type-info container), and reads and writes those
tags by name as typed values (`read_value`/`write_value`, with structs, arrays and DTLs
assembled from their leaves, and the raw `read_tag`/`write_tag`), refreshing that
catalog when the program changed (`refresh_caches_if_program_changed`). `reconnect`
opens a new session with the same options and `resubscribe` restores the data
subscriptions lost with the old one. `program_objects` lists the program tree and
`explore_xml` decompresses the XML metadata of an EXPLORE; `block_properties` reads
what TIA Portal shows for a block (sizes, times, title, comment, IdentES header and
data-block kind), and `get_comments` the comments typed in TIA Portal, resolved onto
the names `browse` returns (with the UDT, FB and instance-DB inheritance s7commplus
applies). `device_info` names the module and family from the order number the PLC
reports, `session_oms_version`, `secured_session` and `server_session_roles` read the
session, `set_auto_reconnect` (or `ConnectOptions::auto_reconnect`) lets reads that find
the connection lost reconnect and run once more, and `add_subscription_callback` and
`subscription_notifications` deliver data notifications. The zlib preset dictionaries
most of it needs are LGPL-3.0 data from S7CommPlusDriver, embedded only with the
`zlib-dicts` feature (see `zlib_dicts/NOTICE-S7CommPlusDriver`), so the default build
is MIT only. Data subscriptions route notifications to
bounded per-subscription queues and replenish credits; alarm subscriptions, alarm
notifications (with texts and associated values), `read_alarms`, the CPU operating
state (read, STOP, RUN), the PLC clock and the I&M identification follow
s7commplus. Without TLS it runs the V1 SessionKey handshake that S7-1200 and S7-1500
controllers of key families 01 and 00 ask for: the SecurityKey blob in the session
setup, V3 frames sealed with HMAC-SHA256 under the session key (with the fragment
chains real firmware uses), the S7-1500 session activation and the V1 password
legitimation; its cryptography matches s7commplus's known answers and its requests
s7commplus's bytes. A PLC that names only its key family gets the family's bundled
public keys in turn, one session each, until it accepts one. It renews the session key
every 25 minutes, before the next request (`session_key_renewal`). It is tested against
the s7commplus emulator only, not yet on a real PLC; the emulator serves data
subscriptions but not alarms, whose requests are pinned byte for byte to what
s7commplus sends. Missing: family 03 (PLCSIM), the async client.
The TLS stack is rustls: it offers only TLS 1.3/1.2 AEAD suites with X25519 and always
sends Extended Master Secret, which no real PLC has been checked against yet.

Do not connect this to production equipment: test only against an isolated,
non-safety-critical controller.

## Use

```rust,no_run
use s7commplus::{Client, ConnectOptions};

let mut client = Client::connect("192.168.1.10", &ConnectOptions::default())?;
let data = client.db_read(1, 0, 4)?;
client.db_write(1, 0, &[1, 2, 3, 4])?;
# Ok::<(), s7commplus::Error>(())
```

`s7commplus-cli HOST PORT info|read|write|read-multi|write-multi|read-area|write-area|read-lids|browse|tags|read-tag|write-tag|get|set|program-change|objects|explore-xml|block-props|comments|session-info|read-after-reset|subscribe-callbacks|types|subscribe|resubscribe|alarms|cpu-state|stop|run|time|set-time|identify`
is a small command-line client over the same API (`--tls`, `--tls-ca`, `--tls-pin`,
`--password`).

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

`integration/run.py` runs the CLI against the Python
[s7commplus](https://github.com/gijzelaerr/s7commplus) emulator at the commit in
`S7COMMPLUS_PIN` (plain V1, fragmented replies, TLS with pin and CA, both legitimation
modes, data subscriptions past their credit limit) and reads every write back through
the Python client.

A scheduled workflow opens a pull request when the corpus changes. A fix for a bug
starts as a corpus case in lean-s7commplus, so it fails here, in the other ports and in
s7commplus until each is fixed.

## Licence

MIT. Code derived from Python s7commplus keeps its attribution; the V1 SessionKey
code in `src/session_key/` derives from HarpoS7 (MIT); its notice is in
[LICENSE-HarpoS7](LICENSE-HarpoS7).
