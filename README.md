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
- reads text lists, program folders, cycle time and memory, and data block snapshots, and handles trace jobs

> [!WARNING]
> This is an unofficial implementation, not a Siemens product. It has been tested against the
> s7commplus-python emulator and, for reads only, against real S7-1200 and S7-1500 CPUs. Use it only with an
> isolated, non-safety-critical controller.

## Install

```toml
[dependencies]
s7commplus-rust = "0.4"
```

The crate is imported as `s7commplus`.

## Quick start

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

A PLC with secure communication needs TLS, and a way to check its certificate:

```rust
let options = ConnectOptions::new()
    .tls(TlsOptions::new().certificate_sha256(pin)) // or .ca("plc-ca.pem")
    .password("secret");
let mut client = Client::connect("192.168.0.10", &options)?;
```

## Documentation

- [API documentation](https://docs.rs/s7commplus-rust) (docs.rs)
- [Examples](examples)
- `cargo install s7commplus-rust` installs `s7commplus-cli`, a small command-line client

## Testing on a real PLC

Reports from real controllers are very welcome. On an isolated test PLC, run:

```sh
cargo install s7commplus-rust
s7commplus-cli 192.168.0.10 102 acceptance            # read-only
s7commplus-cli --tls-insecure 192.168.0.10 102 acceptance    # PLCs with secure communication
s7commplus-cli 192.168.0.10 102 acceptance --subscriptions   # also create and delete subscriptions
s7commplus-cli --password '…' 192.168.0.10 102 acceptance 2:0   # also invert, check and restore DB2.DBB0
```

It prints a Markdown table to paste into an issue: the PLC's model and firmware, without its address or
serial number. `--tls-insecure` accepts any certificate; `--tls-pin SHA256HEX` or `--tls-ca FILE` checks it. By default it only reads and creates nothing on the PLC. Give `DB:OFFSET` only for a byte
that is safe to change.

## Feedback

Tried it on a real PLC? [Tell us how it went](https://github.com/gijzelaerr/s7commplus-rust/issues/new?template=plc-report.yml),
also when everything worked: it shows which CPUs and firmware versions the library works with. For anything that
fails, open a [bug report](https://github.com/gijzelaerr/s7commplus-rust/issues/new?template=bug.yml).

## Related projects

This project is one of a family of open-source Siemens S7 libraries and tools:

**Classic S7 (S7-300/400, and PUT/GET on S7-1200/1500)**

- [python-snap7](https://github.com/gijzelaerr/python-snap7): Python client, server emulator and tools (`pip install python-snap7`).
- [s7-lean](https://github.com/gijzelaerr/s7-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks the other implementations.
- [s7-c](https://github.com/gijzelaerr/s7-c): C11 client, server and tools with a header-only C++17 wrapper.
- [s7-go](https://github.com/gijzelaerr/s7-go): Go client, server and tools.
- [s7-rust](https://github.com/gijzelaerr/s7-rust): Rust client, server and tools.
- [s7-java](https://github.com/gijzelaerr/s7-java): Java client, server and tools.
- [s7-dotnet](https://github.com/gijzelaerr/s7-dotnet): C# client, server and tools for .NET.
- [s7-node](https://github.com/gijzelaerr/s7-node): TypeScript client, server and tools for Node.js.

**S7CommPlus (S7-1200/1500)**

- [s7commplus-python](https://github.com/gijzelaerr/s7commplus-python): Python client and server emulator (`pip install s7commplus`); the behavioural reference for the other implementations.
- [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks the other implementations.
- [s7commplus-c](https://github.com/gijzelaerr/s7commplus-c): C11 client with a header-only C++17 wrapper.
- [s7commplus-go](https://github.com/gijzelaerr/s7commplus-go): Go client.
- [s7commplus-java](https://github.com/gijzelaerr/s7commplus-java): Java client.
- [s7commplus-dotnet](https://github.com/gijzelaerr/s7commplus-dotnet): C# client for .NET.
- [s7commplus-node](https://github.com/gijzelaerr/s7commplus-node): TypeScript client for Node.js.

**Other S7CommPlus libraries**

- [S7CommPlusDriver](https://github.com/thomas-v2/S7CommPlusDriver) (C#, LGPL-3.0) by Thomas Wiens: much of the public knowledge of the protocol comes from it and from his Wireshark dissector, including ids and the zlib preset dictionaries that the libraries above use.
- [dotnetprojects/S7CommPlusDriver](https://github.com/dotnetprojects/S7CommPlusDriver) (C#, LGPL-3.0): a further developed version of it, with text lists, trace jobs and an online block view among its additions.
- [node-projects/s7commplus](https://github.com/node-projects/s7commplus) (TypeScript, LGPL-3.0): a port of that version to Node.js.
- [S7CommRust](https://github.com/sullibar/S7CommRust) (Rust, LGPL-3.0): a port of S7CommPlusDriver to Rust.
- [HarpoS7](https://github.com/bonk-dev/HarpoS7) (C#, MIT): the authentication of PLCs without TLS; the V1 SessionKey code of the libraries above derives from it.

**Applications, research and test material**

- [ha-s7](https://github.com/gijzelaerr/ha-s7): Home Assistant integration built on python-snap7 and s7commplus-python.
- [s7-ground-truth](https://github.com/gijzelaerr/s7-ground-truth): TIA Portal test project with expected values, for checking S7 client libraries against real PLCs.
- [s7commplus-research](https://github.com/gijzelaerr/s7commplus-research): Research behind the V1 SessionKey implementation of s7commplus-python.

## License

MIT; see [LICENSE](LICENSE). The V1 SessionKey code derives from HarpoS7 ([MIT](LICENSE-HarpoS7)). The optional
`zlib-dicts` feature embeds LGPL-3.0 dictionary data
([notice](zlib_dicts/NOTICE-S7CommPlusDriver)).
