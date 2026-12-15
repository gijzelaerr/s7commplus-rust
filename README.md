# s7commplus-rust

[![CI](https://github.com/gijzelaerr/s7commplus-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/gijzelaerr/s7commplus-rust/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/s7commplus-rust.svg)](https://crates.io/crates/s7commplus-rust)
[![docs.rs](https://img.shields.io/docsrs/s7commplus-rust)](https://docs.rs/s7commplus-rust)

An unofficial Rust client for the Siemens S7CommPlus protocol that S7-1200 and S7-1500
PLCs speak. It is pure Rust and needs no native libraries:

- connects over plain V1, the V1 SessionKey handshake (S7-1200, S7-1500 and S7-PLCSIM keys), or TLS
  (V2/V3), with password legitimation
- reads and writes data blocks and the I/Q/M areas, and symbolic tags by name as typed values
- covers data subscriptions, alarms, CPU state, clock, identification, block properties and TIA comments

```toml
[dependencies]
s7commplus-rust = "0.1"
```

```rust
use s7commplus::{Client, ConnectOptions};

fn main() -> Result<(), s7commplus::Error> {
    let mut client = Client::connect("192.168.0.10", &ConnectOptions::default())?;
    let data = client.db_read(1, 0, 4)?;
    let speed = client.read_value("Motor.speed")?;
    println!("{data:02x?} {speed}");
    Ok(())
}
```

See the [documentation](https://docs.rs/s7commplus-rust) and the [examples](examples).
`cargo install s7commplus-rust` installs `s7commplus-cli`, a small command-line client.

> [!WARNING]
> This is not a Siemens product, and so far it has been tested against an emulator only.
> Use it only with an isolated PLC that is not safety-critical.

## Testing on a real PLC

Reports from real controllers are very welcome. On an isolated test PLC, run:

```sh
cargo install s7commplus-rust
s7commplus-cli 192.168.0.10 102 acceptance            # read-only
s7commplus-cli --tls 192.168.0.10 102 acceptance      # PLCs with secure communication
s7commplus-cli 192.168.0.10 102 acceptance --subscriptions   # also create and delete subscriptions
s7commplus-cli --password '…' 192.168.0.10 102 acceptance 2:0   # also invert, check and restore DB2.DBB0
```

It prints a Markdown table to paste into an issue: the PLC's model and firmware, without its address or
serial number. By default it only reads and creates nothing on the PLC. Give `DB:OFFSET` only for a byte
that is safe to change.

## Related projects

- [s7commplus](https://github.com/gijzelaerr/s7commplus-python), the Python reference
  implementation, which this client is checked against.
- [lean-s7commplus](https://github.com/gijzelaerr/lean-s7commplus), a Lean model whose
  conformance corpus the codecs pass.
- Clients in [C/C++](https://github.com/gijzelaerr/s7commplus-c),
  [Go](https://github.com/gijzelaerr/s7commplus-go) and
  [Java](https://github.com/gijzelaerr/s7commplus-java).

## Licence

MIT. The V1 SessionKey code derives from HarpoS7 ([MIT](LICENSE-HarpoS7)). The optional
`zlib-dicts` feature embeds LGPL-3.0 dictionary data
([notice](zlib_dicts/NOTICE-S7CommPlusDriver)).
