//! Reads bytes from a data block over a plain (V1) session.
//!
//! `cargo run --example read_db -- 192.168.0.10 1 0 16` reads 16 bytes of DB1 from offset 0.

use s7commplus::{Client, ConnectOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [host, db, start, size] = args.as_slice() else {
        return Err("usage: read_db HOST DB START SIZE".into());
    };
    let mut client = Client::connect(host, &ConnectOptions::default())?;
    let data = client.db_read(db.parse()?, start.parse()?, size.parse()?)?;
    println!("{data:02x?}");
    client.disconnect();
    Ok(())
}
