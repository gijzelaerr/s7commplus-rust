//! A command-line client, read-only unless a write command is given.
//!
//! usage: s7commplus-cli [OPTIONS] HOST PORT COMMAND [ARGS...]
//!
//! Options: --tls, --tls-ca FILE, --tls-pin SHA256HEX, --password P, --username U,
//! --max-items N, --max-request-bytes N, --timeout SECONDS.
//!
//! Commands:
//!   info                          session id, version, TLS, protection level, device
//!   read DB START SIZE            bytes as hex
//!   write DB START HEX
//!   read-multi DB:START:SIZE...   one line per item: hex, or `error CODE`
//!   write-multi DB:START:HEX...   one line per item: `ok`, or `error CODE`
//!   read-area I|Q|M START SIZE
//!   write-area I|Q|M START HEX
//!   read-lids AREA LID...         `0xDATATYPE HEX` of the value
//!   browse                        `NUMBER NAME` per data block
//!   types                         relation id and member names of each type object

use s7commplus::client::{Client, ConnectOptions, DbRange};
use s7commplus::message::ids;
use s7commplus::tree::Value;
use std::process::ExitCode;
use std::time::Duration;

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    if text.len() % 2 != 0 {
        return Err(format!("odd-length hex {text:?}"));
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn number<T: TryFrom<u64>>(text: &str) -> Result<T, String> {
    let value = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16),
        None => text.parse::<u64>(),
    }
    .map_err(|e| format!("{text:?}: {e}"))?;
    T::try_from(value).map_err(|_| format!("{text:?} out of range"))
}

fn area(text: &str) -> Result<u32, String> {
    match text {
        "I" | "i" => Ok(ids::NATIVE_THE_I_AREA),
        "Q" | "q" => Ok(ids::NATIVE_THE_Q_AREA),
        "M" | "m" => Ok(ids::NATIVE_THE_M_AREA),
        other => Err(format!("unknown area {other:?}, expected I, Q or M")),
    }
}

fn value_text(value: &Value) -> String {
    let datatype = match value {
        Value::Scalar(v) => v.datatype(),
        Value::Array { datatype, .. } | Value::Sparse { datatype, .. } => *datatype,
        Value::BlobArray(_) => 0x14,
    };
    format!("0x{datatype:02x} {}", hex(&value.raw_bytes()))
}

fn run(args: &[String]) -> Result<(), String> {
    let mut options = ConnectOptions::default();
    let mut tls = false;
    #[cfg(feature = "tls")]
    let mut tls_options = s7commplus::tls::TlsOptions::default();
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let mut value = || {
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg {
            "--tls" => tls = true,
            #[cfg(feature = "tls")]
            "--tls-ca" => {
                tls = true;
                tls_options.ca = Some(value()?.into());
            }
            #[cfg(feature = "tls")]
            "--tls-pin" => {
                tls = true;
                let pin = parse_hex(&value()?)?;
                tls_options.certificate_sha256 =
                    Some(pin.try_into().map_err(|_| "a pin is 32 bytes")?);
            }
            "--password" => options.password = Some(value()?),
            "--username" => options.username = Some(value()?),
            "--max-items" => options.max_items_per_request = number(&value()?)?,
            "--max-request-bytes" => options.max_request_bytes = number(&value()?)?,
            "--timeout" => {
                let seconds: u64 = number(&value()?)?;
                options.timeout = Duration::from_secs(seconds);
                options.request_timeout = Duration::from_secs(seconds);
            }
            _ => rest.push(args[i].clone()),
        }
        i += 1;
    }
    if tls {
        #[cfg(feature = "tls")]
        {
            options.tls = Some(tls_options);
        }
        #[cfg(not(feature = "tls"))]
        return Err("built without the tls feature".into());
    }
    let [host, port, command, operands @ ..] = rest.as_slice() else {
        return Err("usage: s7commplus-cli [OPTIONS] HOST PORT COMMAND [ARGS...]".into());
    };
    options.port = number(port)?;
    let mut client = Client::connect(host, &options).map_err(|e| e.to_string())?;
    let result = command_on(&mut client, command, operands);
    client.disconnect();
    result
}

fn command_on(client: &mut Client, command: &str, operands: &[String]) -> Result<(), String> {
    let e = |e: s7commplus::Error| e.to_string();
    match (command, operands) {
        ("info", []) => {
            println!("session 0x{:08x}", client.session_id());
            println!("version {}", client.protocol_version());
            println!("tls {}", client.tls_active());
            match client.protection_level() {
                Some(level) => println!("protection-level {level}"),
                None => println!("protection-level none"),
            }
            if let Some(device) = client.device_string() {
                println!("device {device}");
            }
        }
        ("read", [db, start, size]) => {
            println!(
                "{}",
                hex(&client
                    .db_read(number(db)?, number(start)?, number(size)?)
                    .map_err(e)?)
            );
        }
        ("write", [db, start, data]) => client
            .db_write(number(db)?, number(start)?, &parse_hex(data)?)
            .map_err(e)?,
        ("read-multi", items) if !items.is_empty() => {
            let ranges = items
                .iter()
                .map(
                    |item| match item.split(':').collect::<Vec<_>>().as_slice() {
                        [db, start, size] => Ok(DbRange {
                            db: number(db)?,
                            start: number(start)?,
                            size: number(size)?,
                        }),
                        _ => Err(format!("expected DB:START:SIZE, got {item:?}")),
                    },
                )
                .collect::<Result<Vec<_>, String>>()?;
            for result in client.db_read_multi(&ranges).map_err(e)? {
                match result {
                    Ok(data) => println!("{}", hex(&data)),
                    Err(code) => println!("error 0x{code:016x}"),
                }
            }
        }
        ("write-multi", items) if !items.is_empty() => {
            let writes = items
                .iter()
                .map(
                    |item| match item.split(':').collect::<Vec<_>>().as_slice() {
                        [db, start, data] => Ok((number(db)?, number(start)?, parse_hex(data)?)),
                        _ => Err(format!("expected DB:START:HEX, got {item:?}")),
                    },
                )
                .collect::<Result<Vec<_>, String>>()?;
            for result in client.db_write_multi(&writes).map_err(e)? {
                match result {
                    Ok(()) => println!("ok"),
                    Err(code) => println!("error 0x{code:016x}"),
                }
            }
        }
        ("read-area", [which, start, size]) => {
            println!(
                "{}",
                hex(&client
                    .area_read(area(which)?, number(start)?, number(size)?)
                    .map_err(e)?)
            );
        }
        ("write-area", [which, start, data]) => client
            .area_write(area(which)?, number(start)?, &parse_hex(data)?)
            .map_err(e)?,
        ("read-lids", [access_area, lids @ ..]) => {
            let lids = lids
                .iter()
                .map(|l| number(l))
                .collect::<Result<Vec<u32>, String>>()?;
            println!(
                "{}",
                value_text(
                    &client
                        .read_symbolic(number(access_area)?, &lids)
                        .map_err(e)?
                )
            );
        }
        ("browse", []) => {
            for block in client.list_datablocks().map_err(e)? {
                println!("{} {}", block.number, block.name);
            }
        }
        ("types", []) => {
            for object in client.type_information().map_err(e)? {
                println!("0x{:08x} {}", object.relation_id, object.names.join(","));
            }
        }
        _ => {
            return Err(format!(
                "unknown command or arguments: {command} {}",
                operands.join(" ")
            ))
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}
