//! Command-line client. Reads are the default; writes need an explicit command.
//!
//! usage: s7commplus [--port N] [--timeout SECONDS] HOST COMMAND [ARGS...]
//!
//! commands:
//!   info                          session id, protocol version and ServerSessionVersion
//!   read DB START SIZE            DB bytes as hex
//!   read-multi DB:START:SIZE...   one hex line per item, "error" for a refused item
//!   write DB START HEX            write DB bytes
//!   write-multi DB:START:HEX...   write several DB ranges in one batch
//!   mread START SIZE              merker bytes as hex
//!   mwrite START HEX              write merker bytes
//!   explore [ID] [ATTRIBUTE...]   EXPLORE reply payload as hex

use std::process::ExitCode;
use std::time::Duration;

use s7commplus::{Client, ConnectOptions};

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("not hex: {text}"));
    }
    Ok((0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect())
}

fn number<T: std::str::FromStr>(text: &str) -> Result<T, String> {
    let parsed = if let Some(h) = text.strip_prefix("0x") {
        u64::from_str_radix(h, 16)
            .ok()
            .and_then(|v| v.to_string().parse().ok())
    } else {
        text.parse().ok()
    };
    parsed.ok_or_else(|| format!("not a number: {text}"))
}

fn run(args: &[String]) -> Result<(), String> {
    let mut port = 102u16;
    let mut options = ConnectOptions::default();
    let mut rest = args;
    while let Some(flag) = rest.first() {
        match flag.as_str() {
            "--port" => {
                port = number(rest.get(1).ok_or("--port needs a value")?)?;
                rest = &rest[2..];
            }
            "--timeout" => {
                let seconds: u64 = number(rest.get(1).ok_or("--timeout needs a value")?)?;
                options.timeout = Duration::from_secs(seconds);
                options.request_timeout = Duration::from_secs(seconds);
                rest = &rest[2..];
            }
            _ => break,
        }
    }
    let (host, command, params) = match rest {
        [host, command, params @ ..] => (host, command.as_str(), params),
        _ => {
            return Err(
                "usage: s7commplus [--port N] [--timeout SECONDS] HOST COMMAND [ARGS...]".into(),
            )
        }
    };
    let mut client = Client::connect(host, port, options).map_err(|e| e.to_string())?;
    let result = match (command, params) {
        ("info", []) => {
            println!("session_id {}", client.session_id());
            println!("protocol_version {}", client.protocol_version());
            println!(
                "server_session_version {}",
                hex(client.server_session_version().unwrap_or(&[]))
            );
            Ok(())
        }
        ("read", [db, start, size]) => client
            .db_read(number(db)?, number(start)?, number(size)?)
            .map(|data| println!("{}", hex(&data))),
        ("read-multi", items) if !items.is_empty() => {
            let mut parsed = Vec::new();
            for item in items {
                let parts: Vec<&str> = item.split(':').collect();
                let [db, start, size] = parts[..] else {
                    return Err(format!("expected DB:START:SIZE, got {item}"));
                };
                parsed.push((number(db)?, number(start)?, number(size)?));
            }
            client.db_read_multi(&parsed).map(|values| {
                for value in values {
                    println!("{}", value.map_or_else(|| "error".to_string(), |v| hex(&v)));
                }
            })
        }
        ("write", [db, start, data]) => {
            client.db_write(number(db)?, number(start)?, &parse_hex(data)?)
        }
        ("write-multi", items) if !items.is_empty() => {
            let mut parsed = Vec::new();
            for item in items {
                let parts: Vec<&str> = item.split(':').collect();
                let [db, start, data] = parts[..] else {
                    return Err(format!("expected DB:START:HEX, got {item}"));
                };
                parsed.push((number(db)?, number(start)?, parse_hex(data)?));
            }
            client.db_write_multi(&parsed)
        }
        ("mread", [start, size]) => client
            .mb_read(number(start)?, number(size)?)
            .map(|data| println!("{}", hex(&data))),
        ("mwrite", [start, data]) => client.mb_write(number(start)?, &parse_hex(data)?),
        ("explore", ids) => {
            let mut parsed = Vec::new();
            for id in ids {
                parsed.push(number::<u32>(id)?);
            }
            let explore_id = parsed.first().copied().unwrap_or(0);
            let attributes = if parsed.is_empty() {
                &[][..]
            } else {
                &parsed[1..]
            };
            client
                .explore(explore_id, attributes)
                .map(|data| println!("{}", hex(&data)))
        }
        _ => return Err(format!("unknown command or wrong arguments: {command}")),
    };
    client.disconnect();
    result.map_err(|e| e.to_string())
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
