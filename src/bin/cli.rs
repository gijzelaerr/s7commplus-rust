//! A command-line client, read-only unless a write command is given.
//!
//! usage: `s7commplus-cli [OPTIONS] HOST PORT COMMAND [ARGS...]`
//!
//! Options: --tls-ca FILE, --tls-pin SHA256HEX, --tls-insecure (accept any
//! certificate; one of the three runs the session over TLS), --tls-key-log (TLS secrets to the
//! file SSLKEYLOGFILE names, for Wireshark), --password P, --username U,
//! --session-role N (1, TIA Portal's, to load a snapshot), --max-items N, --max-request-bytes N, --timeout SECONDS,
//! --session-key-fingerprint FF:HHHHHHHHHHHHHHHH (the public key of a V1 SessionKey PLC
//! that names only its key family), --test-key2 HEX (emulator tests only),
//! --auto-reconnect.
//!
//! Commands:
//!   acceptance \[--subscriptions\] \[DB:OFFSET\]   the read-only real-PLC checks, as a
//!                                 Markdown report; --subscriptions also creates and
//!                                 deletes a data and an alarm subscription, DB:OFFSET
//!                                 also inverts, reads back and restores that scratch byte
//!   info                          session id, version, TLS, protection level, device
//!   read DB START SIZE            bytes as hex
//!   write DB START HEX
//!   read-multi DB:START:SIZE...   one line per item: hex, or `error CODE`
//!   write-multi DB:START:HEX...   one line per item: `ok`, or `error CODE`
//!   read-area I|Q|M START SIZE
//!   write-area I|Q|M START HEX
//!   read-lids AREA LID...         `0xDATATYPE HEX` of the value
//!   browse                        `NUMBER NAME` per data block
//!   renew                         renew the V1 SessionKey now, then print `renewed`
//!   tags                          one tab-separated line per browsed tag: name, access
//!                                 sequence, datatype, offsets, symbol CRC, array
//!                                 dimensions (`LOWER:COUNT,...` or `-`), string length
//!   read-tag NAME                 the tag's raw bytes as hex
//!   write-tag NAME HEX
//!   get NAME...                   `NAME=VALUE` per tag, struct or array
//!   set NAME VALUE                writes a tag from its text form (bool, number,
//!                                 text, YYYY-MM-DD, or a time in its own unit)
//!   explore-xml RID [ATTRIBUTE...] the first XML document of an EXPLORE (preset
//!                                 dictionaries need the zlib-dicts feature)
//!   block-props DB|FB|FC|OB|SFB|SFC NAME|NUMBER
//!   session-info                device info, OMS versions, secured session, roles
//!   read-after-reset DB START SIZE   read, wait for a stdin line, read again
//!   subscribe-callbacks COUNT ACCESS...  notifications through a callback
//!   comments [NAME...]          TIA comments; each NAME through Comments::find
//!                                 one `field value` line per block property
//!   objects                       `RID CLASS NUMBER LANGUAGE NAME` per program object
//!   types                         relation id and member names of each type object
//!   subscribe COUNT SEQUENCE...   waits for COUNT data notifications of the access
//!                                 sequences (`8A0E0001.2`), one line each:
//!                                 `SEQ REF=HEX...` (`REF=error STATUS` for an error)
//!   resubscribe COUNT SEQUENCE... one notification, then reconnects, restores the
//!                                 subscription and waits for COUNT more
//!   program-change                browses, prints `ready N`, waits for a line on stdin,
//!                                 then prints `changed RESULT... N`: program-change
//!                                 checks up to the first `false` (at most 10) and
//!                                 the new tag count
//!   alarms                        the active alarms: `ID STATE NAME`
//!   cpu-state                     RUN, STOP or UNKNOWN
//!   stop | run                    puts the CPU in STOP or RUN and waits for it
//!   time                          the PLC clock, nanoseconds since 1970 UTC
//!   set-time NANOSECONDS|now
//!   tag-details, languages, text-lists \[LCID...\], alarm-texts \[LCID...\],
//!   alarm-classes, alarm-messages, program-structure, station-name, network-parameters,
//!   cycle-time, memory-usage, limits,
//!   snapshot DB, traces, stored-traces   as s7commplus-lean-cli prints them (its docs/CLI.md)
//!   load-snapshot DB TYPE-INFO STAMP CLASSIC RETAIN VOLATILE, reset-to-start-values DB,
//!   create-trace NAME REQUEST TRIGGER INTERPRETATION SIZE, enable-trace ID on|off,
//!   delete-trace ID, delete-stored-trace ID, watch-block COUNT NAME REQUEST TRIGGER
//!                                 these change the PLC and need --allow-control
//!   identify                      one `field value` line per I&M field and the module name

#[path = "cli/program.rs"]
mod program;

use s7commplus::client::{Client, ConnectOptions, DbRange};
use s7commplus::device::OperatingStateRequest;
use s7commplus::message::ids;
use s7commplus::subscription::{SubscriptionItem, SubscriptionSettings};
use s7commplus::tree::Value;
use s7commplus::values::{self, TagValue};
use std::process::ExitCode;
use std::time::Duration;

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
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

/// A command-line value for a tag of this software datatype.
fn tag_value(softdatatype: u8, text: &str) -> Result<TagValue, String> {
    use s7commplus::browse::softdatatype as sdt;
    let bad = |e: &dyn std::fmt::Display| format!("{text:?}: {e}");
    Ok(match softdatatype {
        sdt::BOOL | sdt::BBOOL => TagValue::Bool(match text {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => return Err(format!("{text:?} is not a bool")),
        }),
        sdt::REAL | sdt::LREAL => TagValue::Float(text.parse().map_err(|e| bad(&e))?),
        sdt::CHAR | sdt::WCHAR | sdt::STRING | sdt::WSTRING => TagValue::String(text.to_string()),
        sdt::DATE => {
            let parts: Vec<&str> = text.split('-').collect();
            let [year, month, day] = parts[..] else {
                return Err(format!("{text:?} is not YYYY-MM-DD"));
            };
            TagValue::Date(values::Date {
                year: year.parse().map_err(|e| bad(&e))?,
                month: month.parse().map_err(|e| bad(&e))?,
                day: day.parse().map_err(|e| bad(&e))?,
            })
        }
        _ => TagValue::Int(text.parse().map_err(|e| bad(&e))?),
    })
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
            #[cfg(not(feature = "tls"))]
            _ if arg.starts_with("--tls") => return Err("built without the tls feature".into()),
            #[cfg(feature = "tls")]
            "--tls" => {
                return Err(
                    "--tls needs a way to check the PLC: use --tls-pin SHA256HEX, \
                            --tls-ca FILE, or --tls-insecure to accept any certificate"
                        .into(),
                );
            }
            #[cfg(feature = "tls")]
            "--tls-ca" => {
                options.tls.get_or_insert_default().ca = Some(value()?.into());
            }
            #[cfg(feature = "tls")]
            "--tls-pin" => {
                let pin = parse_hex(&value()?)?;
                options.tls.get_or_insert_default().certificate_sha256 =
                    Some(pin.try_into().map_err(|_| "a pin is 32 bytes")?);
            }
            #[cfg(feature = "tls")]
            "--tls-insecure" => {
                options.tls.get_or_insert_default().accept_any_certificate = true;
            }
            #[cfg(feature = "tls")]
            "--tls-key-log" => {
                options.tls.get_or_insert_default().key_log = true;
            }
            "--password" => options.password = Some(value()?),
            "--username" => options.username = Some(value()?),
            "--session-role" => options.session_role = Some(number(&value()?)?),
            "--auto-reconnect" => options.auto_reconnect = true,
            "--session-key-fingerprint" => options.session_key_fingerprint = Some(value()?),
            "--test-key2" => {
                let key2 = parse_hex(&value()?)?;
                options.test_key2 = Some(key2.try_into().map_err(|_| "key2 is 24 bytes")?);
            }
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
    let [host, port, command, operands @ ..] = rest.as_slice() else {
        return Err("usage: s7commplus-cli [OPTIONS] HOST PORT COMMAND [ARGS...]".into());
    };
    options.port = number(port)?;
    if program::CONTROL.contains(&command.as_str())
        && !operands.iter().any(|o| o == "--allow-control")
    {
        return Err(format!(
            "{command} changes the PLC; add --allow-control to run it"
        ));
    }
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
            if let Some(fingerprint) = client.session_key_fingerprint() {
                println!("session-key {fingerprint}");
            }
            match client.protection_level() {
                Some(level) => println!("protection-level {level}"),
                None => println!("protection-level none"),
            }
            if let Some(device) = client.device_string() {
                println!("device {device}");
            }
        }
        ("session-info", []) => {
            let opt = |v: Option<String>| v.unwrap_or_else(|| "-".into());
            match client.device_info() {
                Some(d) => println!(
                    "device {}|{}|{}|{}",
                    d.order_number,
                    d.firmware,
                    d.name.unwrap_or("-"),
                    d.family.unwrap_or("-")
                ),
                None => println!("device -"),
            }
            println!(
                "oms {}",
                opt(client
                    .session_oms_version()
                    .map(|(system, project)| format!(
                        "{system} {}",
                        opt(project.map(|p| p.to_string()))
                    )))
            );
            println!("secured {}", client.secured_session());
            println!(
                "roles {}",
                opt(client.server_session_roles().map(|r| r.to_string()))
            );
            println!("auto-reconnect {}", client.auto_reconnect());
        }
        ("read-after-reset", [db, start, size]) => {
            // reads, waits for a line on stdin (the harness cuts the connection
            // meanwhile), and reads again
            let (db, start, size) = (number(db)?, number(start)?, number(size)?);
            println!("{}", hex(&client.db_read(db, start, size).map_err(e)?));
            use std::io::Write;
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .map_err(|e| e.to_string())?;
            println!("{}", hex(&client.db_read(db, start, size).map_err(e)?));
            println!("generation {}", client.connection_generation());
        }
        ("subscribe-callbacks", [count, sequences @ ..]) if !sequences.is_empty() => {
            let count: usize = number(count)?;
            let items = sequences
                .iter()
                .map(|s| SubscriptionItem::from_access_sequence(s).map_err(|e| e.0.to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            let settings = SubscriptionSettings::new().cycle_ms(50);
            let id = client.create_subscription(&items, settings).map_err(e)?;
            let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counter = seen.clone();
            let callback = client
                .add_subscription_callback(id, move |n| {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let values: Vec<String> = n
                        .values
                        .iter()
                        .map(|(r, v)| format!("{r}={}", hex(v)))
                        .collect();
                    println!("callback {}", values.join(" "));
                    use std::io::Write;
                    let _ = std::io::stdout().flush();
                })
                .map_err(e)?;
            let mut delivered = 0;
            for n in client.subscription_notifications(id, Duration::from_secs(10), Some(count)) {
                n.map_err(e)?;
                delivered += 1;
            }
            let removed = client.remove_subscription_callback(id, callback);
            println!(
                "delivered {delivered} callbacks {} removed {removed}",
                seen.load(std::sync::atomic::Ordering::SeqCst)
            );
            client.delete_subscription(id).map_err(e)?;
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
        ("renew", []) => {
            client.renew_session_key().map_err(e)?;
            println!("renewed");
        }
        ("acceptance", rest) => {
            let mut write = None;
            let mut subscriptions = false;
            for operand in rest {
                if operand == "--subscriptions" {
                    subscriptions = true;
                    continue;
                }
                let (db, offset) = operand
                    .split_once(':')
                    .ok_or("usage: acceptance [--subscriptions] [DB:OFFSET]")?;
                write = Some((number(db)?, number(offset)?));
            }
            acceptance(client, write, subscriptions)?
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
        ("subscribe", [count, sequences @ ..]) if !sequences.is_empty() => {
            let count: usize = number(count)?;
            let items = sequences
                .iter()
                .map(|s| SubscriptionItem::from_access_sequence(s).map_err(|e| e.0.to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            let settings = SubscriptionSettings::new().cycle_ms(50);
            let id = client.create_subscription(&items, settings).map_err(e)?;
            for _ in 0..count {
                let n = client
                    .receive_subscription_notification(Some(id), Duration::from_secs(10))
                    .map_err(e)?;
                let mut fields = vec![n.sequence_number.to_string()];
                fields.extend(n.values.iter().map(|(r, v)| format!("{r}={}", hex(v))));
                fields.extend(n.errors.iter().map(|(r, s)| format!("{r}=error {s:#04x}")));
                println!("{}", fields.join(" "));
                use std::io::Write;
                let _ = std::io::stdout().flush();
            }
            client.delete_subscription(id).map_err(e)?;
        }
        ("resubscribe", [count, sequences @ ..]) if !sequences.is_empty() => {
            let count: usize = number(count)?;
            let items = sequences
                .iter()
                .map(|s| SubscriptionItem::from_access_sequence(s).map_err(|e| e.0.to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            let settings = SubscriptionSettings::new().cycle_ms(50);
            let old = client.create_subscription(&items, settings).map_err(e)?;
            let wait = Duration::from_secs(10);
            let first = client
                .receive_subscription_notification(Some(old), wait)
                .map_err(e)?;
            println!("before {}", first.sequence_number);
            client.reconnect().map_err(e)?;
            let restored = client.resubscribe();
            let new = match restored.as_slice() {
                [(id, Ok(new))] if *id == old => *new,
                other => return Err(format!("resubscribe: {other:?}")),
            };
            println!("restored generation {}", client.connection_generation());
            use std::io::Write;
            let _ = std::io::stdout().flush();
            for _ in 0..count {
                let n = client
                    .receive_subscription_notification(Some(new), wait)
                    .map_err(e)?;
                let mut fields = vec![n.sequence_number.to_string()];
                fields.extend(n.values.iter().map(|(r, v)| format!("{r}={}", hex(v))));
                println!("{}", fields.join(" "));
                let _ = std::io::stdout().flush();
            }
            client.delete_subscription(new).map_err(e)?;
        }
        ("program-change", []) => {
            use std::io::{BufRead, Write};
            let tags = client.refresh_tag_catalog().map_err(e)?.len();
            println!("ready {tags}");
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            std::io::stdin()
                .lock()
                .read_line(&mut line)
                .map_err(|e| e.to_string())?;
            let mut checks = Vec::new();
            while checks.len() < 10 {
                let changed = client.refresh_caches_if_program_changed().map_err(e)?;
                checks.push(changed.to_string());
                if !changed {
                    break;
                }
            }
            let tags = client.refresh_tag_catalog().map_err(e)?.len();
            println!("changed {} {tags}", checks.join(" "));
        }
        ("explore-xml", [rid, attributes @ ..]) => {
            let attributes = attributes
                .iter()
                .map(|a| number(a))
                .collect::<Result<Vec<u32>, _>>()?;
            match client.explore_xml(number(rid)?, &attributes).map_err(e)? {
                Some(text) => println!("{text}"),
                None => return Err("no zlib stream in the reply".into()),
            }
        }
        ("comments", names) => {
            let comments = client.get_comments(1_000_000, 64).map_err(e)?;
            println!("languages {}", comments.languages_present.join(","));
            for (name, _) in comments.iter() {
                println!("{name}\t{}", comments.get(name).unwrap_or_default());
            }
            for name in names {
                let languages = comments.languages(name);
                let languages: Vec<String> =
                    languages.iter().map(|(l, t)| format!("{l}={t}")).collect();
                println!(
                    "find {name}\t{}\t{}",
                    comments.find(name, None).unwrap_or_else(|| "-".into()),
                    if languages.is_empty() {
                        "-".into()
                    } else {
                        languages.join(";")
                    }
                );
            }
        }
        ("block-props", [kind, block]) => {
            use s7commplus::block_properties::DataBlockKind;
            use s7commplus::client::BlockRef;
            use s7commplus::program::BlockType;
            let block_type = match kind.as_str() {
                "DB" => BlockType::Db,
                "FB" => BlockType::Fb,
                "FC" => BlockType::Fc,
                "OB" => BlockType::Ob,
                "SFB" => BlockType::Sfb,
                "SFC" => BlockType::Sfc,
                other => {
                    return Err(format!(
                        "block type {other:?} is not DB, FB, FC, OB, SFB or SFC"
                    ));
                }
            };
            let block = match block.parse::<u16>() {
                Ok(n) => BlockRef::Number(n),
                Err(_) => BlockRef::Name(block),
            };
            let p = client.block_properties(block, block_type).map_err(e)?;
            let opt = |v: Option<String>| v.unwrap_or_else(|| "-".into());
            let num = |v: Option<u64>| opt(v.map(|n| n.to_string()));
            let texts = |t: &[(String, String)]| {
                if t.is_empty() {
                    "-".to_string()
                } else {
                    t.iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(";")
                }
            };
            let fields = [
                ("name", opt(p.name.clone())),
                ("number", num(p.number)),
                ("language", num(p.language)),
                ("load_memory", num(p.load_memory)),
                ("work_memory", num(p.work_memory)),
                ("block_modified_ns", num(p.block_modified_ns)),
                ("interface_modified_ns", num(p.interface_modified_ns)),
                ("data_modified_ns", num(p.data_modified_ns)),
                ("last_loaded_ns", num(p.last_loaded_ns)),
                ("title", texts(&p.title)),
                ("comment", texts(&p.comment)),
                ("author", opt(p.author.clone())),
                ("family", opt(p.family.clone())),
                ("user_defined_id", opt(p.user_defined_id.clone())),
                ("version", opt(p.version.clone())),
                (
                    "block_type",
                    opt(p.block_type.map(|t| t.name().to_string())),
                ),
                (
                    "db_kind",
                    opt(p.db_kind.map(|k| {
                        match k {
                            DataBlockKind::Global => "global",
                            DataBlockKind::Instance => "instance",
                            DataBlockKind::Udt => "udt",
                            DataBlockKind::TechnologyObject => "technology_object",
                            DataBlockKind::Unknown => "unknown",
                        }
                        .to_string()
                    })),
                ),
                ("db_type_name", opt(p.db_type_name.clone())),
                ("db_type_number", num(p.db_type_number)),
                ("is_failsafe", p.failsafe.to_string()),
                ("datablock_type", opt(p.datablock_type.clone())),
                (
                    "type_info_rid",
                    opt(p.type_info_rid.map(|r| format!("{r:#010x}"))),
                ),
            ];
            for (field, value) in fields {
                println!("{field} {value}");
            }
        }
        ("objects", []) => {
            for o in client.program_objects().map_err(e)? {
                println!(
                    "{:#010x} {} {} {} {}",
                    o.rid,
                    o.class_id,
                    o.number()
                        .map_or_else(|| "-".to_string(), |n| n.to_string()),
                    o.language.as_deref().unwrap_or("-"),
                    o.name
                );
            }
        }
        ("cpu-state", []) => {
            let state = client.get_cpu_state().map_err(e)?;
            println!("{}", format!("{state:?}").to_uppercase());
        }
        ("stop", []) | ("run", []) => {
            let state = if command == "stop" {
                OperatingStateRequest::Stop
            } else {
                OperatingStateRequest::Run
            };
            client
                .set_plc_operating_state(state, Some(Duration::from_secs(20)))
                .map_err(e)?;
        }
        ("time", []) => println!("{}", client.get_plc_time_ns().map_err(e)?),
        ("set-time", [value]) => {
            let ns = if value == "now" {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|e| e.to_string())?
                    .as_nanos() as u64
            } else {
                number(value)?
            };
            client.set_plc_time_ns(ns).map_err(e)?;
        }
        ("read-tag", [name]) => println!("{}", hex(&client.read_tag(name).map_err(e)?)),
        ("write-tag", [name, data]) => client.write_tag(name, &parse_hex(data)?).map_err(e)?,
        ("get", names) if !names.is_empty() => {
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            for (name, value) in names.iter().zip(client.read_values(&names).map_err(e)?) {
                println!("{name}={value}");
            }
        }
        ("set", [name, text]) => {
            let tag = client.resolve_tag(name).map_err(e)?;
            let value = tag_value(tag.softdatatype, text)?;
            client.write_value(name, &value).map_err(e)?;
        }
        ("identify", []) => {
            let id = client.read_identification().map_err(e)?;
            let fields = [
                ("order-number", id.order_number),
                ("serial-number", id.serial_number),
                (
                    "hardware-revision",
                    id.hardware_revision.map(|v| v.to_string()),
                ),
                ("firmware", id.firmware),
                ("plant-designation", id.plant_designation),
                ("location", id.location),
                ("installation-date", id.installation_date),
                ("additional-information", id.additional_information),
                ("module-name", id.module_name),
            ];
            for (name, value) in fields {
                println!("{name} {}", value.as_deref().unwrap_or("-"));
            }
        }
        ("tags", []) => {
            for tag in client.browse().map_err(e)? {
                let dims: Vec<String> = tag
                    .array_dimensions
                    .iter()
                    .map(|(lower, count)| format!("{lower}:{count}"))
                    .collect();
                let kind = s7commplus::browse::softdatatype_name(tag.softdatatype)
                    .map_or_else(|| tag.softdatatype.to_string(), str::to_string);
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    tag.name,
                    tag.access_sequence,
                    kind,
                    tag.opt_address,
                    tag.opt_bitoffset,
                    tag.nonopt_address,
                    tag.nonopt_bitoffset,
                    tag.symbol_crc,
                    if dims.is_empty() {
                        "-".to_string()
                    } else {
                        dims.join(",")
                    },
                    tag.string_length
                );
            }
        }
        ("alarms", []) => {
            for alarm in client.read_alarms(None).map_err(e)? {
                println!("{} {:?} {}", alarm.cpu_alarm_id, alarm.state, alarm.name);
            }
        }
        _ => {
            if let Some(result) = program::run(client, command, operands) {
                return result;
            }
            return Err(format!(
                "unknown command or arguments: {command} {}",
                operands.join(" ")
            ));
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

/// One scenario of the acceptance run: its outcome and a one-line detail.
struct Outcome {
    name: &'static str,
    status: &'static str,
    detail: String,
}

/// Runs the safe real-PLC acceptance scenarios and prints a Markdown report that a
/// tester can paste into an issue. Strictly read-only by default: it creates no objects
/// on the PLC. `subscriptions` adds a data and an alarm subscription, created and
/// deleted again; `write` names a scratch byte, which is inverted, read back and
/// restored. The report leaves out the PLC's address, serial
/// number, plant designation and location.
fn acceptance(
    client: &mut Client,
    write: Option<(u16, u32)>,
    subscriptions: bool,
) -> Result<(), String> {
    let mut outcomes: Vec<Outcome> = Vec::new();
    let mut tags: Vec<s7commplus::browse::VarInfo> = Vec::new();
    let mut run =
        |client: &mut Client,
         name: &'static str,
         scenario: &mut dyn FnMut(&mut Client) -> Result<String, String>| {
            let (status, detail) = match scenario(client) {
                Ok(detail) => ("pass", detail),
                Err(error) if error.starts_with("skip: ") => ("skip", error[6..].to_string()),
                Err(error) => ("FAIL", error),
            };
            outcomes.push(Outcome {
                name,
                status,
                detail: detail.replace('|', "/").replace('\n', " "),
            });
            if !client.is_connected() {
                let _ = client.reconnect();
            }
        };
    let e = |e: s7commplus::Error| e.to_string();

    run(client, "session", &mut |c| {
        Ok(format!(
            "V{} tls={} session-key={} protection-level={} oms={:?}",
            c.protocol_version(),
            c.tls_active(),
            c.session_key_fingerprint().unwrap_or("-"),
            c.protection_level().map_or("-".into(), |l| l.to_string()),
            c.session_oms_version(),
        ))
    });
    run(client, "identification", &mut |c| {
        let id = c.read_identification().map_err(e)?;
        Ok(format!(
            "{} FW {} hw {} module {}",
            id.order_number.unwrap_or_default(),
            id.firmware.unwrap_or_default(),
            id.hardware_revision.map_or("-".into(), |h| h.to_string()),
            id.module_name.unwrap_or_default(),
        ))
    });
    run(client, "cpu state", &mut |c| {
        Ok(format!("{:?}", c.get_cpu_state().map_err(e)?))
    });
    run(client, "clock", &mut |c| {
        let plc = c.get_plc_time().map_err(e)?;
        let now = std::time::SystemTime::now();
        let skew = match plc.duration_since(now) {
            Ok(ahead) => ahead.as_secs_f64(),
            Err(behind) => -behind.duration().as_secs_f64(),
        };
        Ok(format!("PLC clock {skew:+.1} s from this computer"))
    });
    let mut first_db: Option<u16> = None;
    run(client, "data blocks", &mut |c| {
        let blocks = c.list_datablocks().map_err(e)?;
        first_db = blocks
            .iter()
            .map(|b| b.number)
            .min()
            .and_then(|n| u16::try_from(n).ok());
        Ok(format!("{} data blocks", blocks.len()))
    });
    run(client, "program objects", &mut |c| {
        Ok(format!("{} objects", c.program_objects().map_err(e)?.len()))
    });
    run(client, "browse", &mut |c| {
        // an S7-1200 on FW V4.1 resets the connection after the first symbolic read
        let auto_reconnect = c.auto_reconnect();
        c.set_auto_reconnect(true);
        let browsed = c.browse();
        c.set_auto_reconnect(auto_reconnect);
        tags = browsed.map_err(e)?;
        Ok(format!("{} tags", tags.len()))
    });
    let names: Vec<String> = tags
        .iter()
        .filter(|t| t.array_dimensions.is_empty())
        .take(20)
        .map(|t| t.name.clone())
        .collect();
    run(client, "typed reads", &mut |c| {
        if names.is_empty() {
            return Err("skip: no scalar tags browsed".into());
        }
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let values = c.read_values(&refs).map_err(e)?;
        Ok(format!(
            "{} of {} tags read by name",
            values.len(),
            refs.len()
        ))
    });
    run(client, "byte read", &mut |c| {
        let db = first_db.ok_or("skip: no data block")?;
        let data = c.db_read(db, 0, 1).map_err(e)?;
        Ok(format!("DB{db}.DBB0 read, {} byte", data.len()))
    });
    let sequences: Vec<String> = tags
        .iter()
        .filter(|t| t.array_dimensions.is_empty())
        .take(3)
        .map(|t| t.access_sequence.clone())
        .collect();
    run(client, "subscription", &mut |c| {
        if !subscriptions {
            return Err("skip: creates a subscription; pass --subscriptions".into());
        }
        if sequences.is_empty() {
            return Err("skip: no scalar tags browsed".into());
        }
        let items = sequences
            .iter()
            .map(|s| SubscriptionItem::from_access_sequence(s).map_err(|e| e.0.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let settings = SubscriptionSettings::new().cycle_ms(100);
        let id = c.create_subscription(&items, settings).map_err(e)?;
        let first = c.receive_subscription_notification(Some(id), Duration::from_secs(10));
        let deleted = c.delete_subscription(id);
        let first = first.map_err(e)?;
        deleted.map_err(e)?;
        Ok(format!(
            "{} values, {} errors in the first notification",
            first.values.len(),
            first.errors.len()
        ))
    });
    run(client, "alarm subscription", &mut |c| {
        if !subscriptions {
            return Err("skip: creates a subscription; pass --subscriptions".into());
        }
        let id = c.create_alarm_subscription(None, None, 10).map_err(e)?;
        c.delete_alarm_subscription(id).map_err(e)?;
        Ok("created and deleted".into())
    });
    run(client, "active alarms", &mut |c| {
        Ok(format!("{} alarms", c.read_alarms(None).map_err(e)?.len()))
    });
    run(client, "scratch write", &mut |c| {
        let (db, offset) = write.ok_or("skip: no --write DB:OFFSET given")?;
        let before = c.db_read(db, offset, 1).map_err(e)?;
        let changed = [!before[0]];
        c.db_write(db, offset, &changed).map_err(e)?;
        let read_back = c.db_read(db, offset, 1).map_err(e);
        c.db_write(db, offset, &before).map_err(e)?;
        let restored = c.db_read(db, offset, 1).map_err(e)?;
        if read_back? != changed || restored != before {
            return Err("the byte did not read back as written".into());
        }
        Ok(format!(
            "DB{db}.DBB{offset} written, read back and restored"
        ))
    });

    println!(
        "### s7commplus-rust {} acceptance",
        env!("CARGO_PKG_VERSION")
    );
    println!();
    println!("- os: {} {}", std::env::consts::OS, std::env::consts::ARCH);
    if let Some(device) = client.device_info() {
        println!("- device: {} {}", device.order_number, device.firmware);
    }
    println!();
    println!("| scenario | result | detail |");
    println!("|---|---|---|");
    for o in &outcomes {
        println!("| {} | {} | {} |", o.name, o.status, o.detail);
    }
    let failed = outcomes.iter().filter(|o| o.status == "FAIL").count();
    if failed > 0 {
        return Err(format!("{failed} scenario(s) failed"));
    }
    Ok(())
}
