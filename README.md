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

This project is one of a family of open-source Siemens S7 libraries and tools:

**Classic S7 (S7-300/400, and PUT/GET on S7-1200/1500)**

- [python-snap7](https://github.com/gijzelaerr/python-snap7): pure Python client, server emulator and tools.
- [lean-s7](https://github.com/gijzelaerr/lean-s7): Lean 4 implementation with machine-checked codec properties and a language-neutral conformance corpus.

**S7CommPlus (S7-1200/1500)**

- [s7commplus](https://github.com/gijzelaerr/s7commplus-python): Python client and server emulator (`pip install s7commplus`); the behavioural reference for the other implementations.
- [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks the ports below.
- [s7commplus-c](https://github.com/gijzelaerr/s7commplus-c): C11 client with a header-only C++17 wrapper.
- [s7commplus-go](https://github.com/gijzelaerr/s7commplus-go): Go client.
- [s7commplus-java](https://github.com/gijzelaerr/s7commplus-java): Java client.

**Applications and test material**

- [ha-s7](https://github.com/gijzelaerr/ha-s7): Home Assistant integration built on python-snap7 and s7commplus.
- [s7-ground-truth](https://github.com/gijzelaerr/s7-ground-truth): TIA Portal test project with expected values, for checking S7 client libraries against real PLCs.

## Licence

MIT. The V1 SessionKey code derives from HarpoS7 ([MIT](LICENSE-HarpoS7)). The optional
`zlib-dicts` feature embeds LGPL-3.0 dictionary data
([notice](zlib_dicts/NOTICE-S7CommPlusDriver)).
