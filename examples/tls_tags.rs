//! Connects over TLS with a pinned certificate and a password, then reads every
//! symbolic tag of the program by name.
//!
//! `cargo run --example tls_tags -- 192.168.0.10 <sha256 of the PLC certificate, hex> <password>`

use s7commplus::tls::TlsOptions;
use s7commplus::{Client, ConnectOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [host, pin, password] = args.as_slice() else {
        return Err("usage: tls_tags HOST CERT_SHA256_HEX PASSWORD".into());
    };
    let pin: Vec<u8> = (0..pin.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&pin[i..i + 2], 16))
        .collect::<Result<_, _>>()?;
    let options = ConnectOptions {
        tls: Some(TlsOptions {
            certificate_sha256: Some(pin.try_into().map_err(|_| "the pin is 32 bytes")?),
            ..TlsOptions::default()
        }),
        password: Some(password.clone()),
        ..ConnectOptions::default()
    };
    let mut client = Client::connect(host, &options)?;
    for tag in client.browse()? {
        match client.read_value(&tag.name) {
            Ok(value) => println!("{} = {value}", tag.name),
            Err(e) => println!("{}: {e}", tag.name),
        }
    }
    client.disconnect();
    Ok(())
}
