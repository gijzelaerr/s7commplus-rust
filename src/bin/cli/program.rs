//! The commands on the program, its texts, the CPU and its jobs, with the output of
//! s7commplus-lean-cli: the fields of a line separated by tabs, tabs, line ends and
//! backslashes in a text escaped, and `-` for an absent value or no bytes.

use super::{hex, number, parse_hex};
use s7commplus::client::Client;
use s7commplus::cpu_usage::MemoryArea;
use s7commplus::snapshot::DataBlockSnapshot;
use s7commplus::trace::TraceJob;
use std::fmt::Display;
use std::time::Duration;

/// The commands that change the PLC, which need `--allow-control`.
pub const CONTROL: [&str; 7] = [
    "load-snapshot",
    "reset-to-start-values",
    "create-trace",
    "enable-trace",
    "delete-trace",
    "delete-stored-trace",
    "watch-block",
];

fn row(fields: &[&dyn Display]) {
    let fields: Vec<String> = fields
        .iter()
        .map(|field| {
            field
                .to_string()
                .replace('\\', "\\\\")
                .replace('\t', "\\t")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
        })
        .collect();
    println!("{}", fields.join("\t"));
}

fn or_dash(value: Option<impl Display>) -> String {
    value.map_or_else(|| "-".into(), |v| v.to_string())
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn bytes(data: &[u8]) -> String {
    if data.is_empty() {
        "-".into()
    } else {
        hex(data)
    }
}

/// Hex, with `-` for no bytes.
fn parse_bytes(text: &str) -> Result<Vec<u8>, String> {
    if text == "-" {
        Ok(Vec::new())
    } else {
        parse_hex(text)
    }
}

fn nanoseconds(microseconds: Option<u64>) -> String {
    or_dash(microseconds.map(|t| u128::from(t) * 1000))
}

/// Runs a command of this module; `None` for another one.
pub fn run(client: &mut Client, command: &str, operands: &[String]) -> Option<Result<(), String>> {
    let operands: Vec<&str> = operands
        .iter()
        .map(String::as_str)
        .filter(|o| *o != "--allow-control")
        .collect();
    match (command, operands.as_slice()) {
        ("text-lists", languages) => Some(text_lists(client, languages)),
        ("alarm-texts", languages) => Some(alarm_texts(client, languages)),
        (_, []) => read(client, command),
        (_, operands) => with_operands(client, command, operands),
    }
}

/// The languages asked for, `None` for none.
fn languages(operands: &[&str]) -> Result<Option<Vec<u32>>, String> {
    let languages: Vec<u32> = operands
        .iter()
        .map(|l| number::<u16>(l).map(u32::from))
        .collect::<Result<_, _>>()?;
    Ok(Some(languages).filter(|l| !l.is_empty()))
}

fn text_lists(client: &mut Client, operands: &[&str]) -> Result<(), String> {
    let lists = client
        .text_lists(languages(operands)?.as_deref())
        .map_err(|e| e.to_string())?;
    for (name, number) in &lists.names {
        row(&[&"name", name, number]);
    }
    for list in &lists.lists {
        for (value, text) in &list.texts {
            row(&[&list.number, &list.language_id, value, text]);
        }
    }
    Ok(())
}

fn alarm_texts(client: &mut Client, operands: &[&str]) -> Result<(), String> {
    let alarms = client
        .alarm_texts(languages(operands)?.as_deref())
        .map_err(|e| e.to_string())?;
    for alarm in alarms {
        let show = |kind: &str, text: &str| {
            if !text.is_empty() {
                row(&[&alarm.cpu_alarm_id, &alarm.texts.language_id, &kind, &text]);
            }
        };
        show("info", &alarm.texts.info_text);
        show("alarm", &alarm.texts.alarm_text);
        for (i, text) in alarm.texts.additional_texts.iter().enumerate() {
            show(&format!("additional{}", i + 1), text);
        }
    }
    Ok(())
}

/// The commands that only read, and take no arguments.
fn read(client: &mut Client, command: &str) -> Option<Result<(), String>> {
    let shown = match command {
        "tag-details" => client.browse().map(|tags| {
            for tag in tags {
                let declared = tag.declared;
                row(&[
                    &tag.name,
                    &yes_no(declared.retain()),
                    &yes_no(declared.accessible()),
                    &yes_no(declared.writable()),
                    &yes_no(declared.visible()),
                ]);
            }
        }),
        "languages" => client.languages().map(|languages| {
            for language in languages {
                println!("{language}");
            }
        }),
        "alarm-classes" => client.alarm_classes().map(|classes| {
            for class in classes {
                row(&[
                    &"class",
                    &class.id,
                    &class.name,
                    &or_dash(class.priority),
                    &or_dash(class.acknowledge.map(yes_no)),
                ]);
                for (language, name) in &class.display_names {
                    row(&[&"display-name", &class.id, language, name]);
                }
                for (language, name) in &class.short_names {
                    row(&[&"short-name", &class.id, language, name]);
                }
            }
        }),
        "alarm-messages" => alarm_messages(client),
        "program-structure" => client.program_structure().map(|program| {
            for block in &program.blocks {
                row(&[
                    &"block",
                    &block.relation_id,
                    &block.block_type,
                    &block.number,
                    &block.name,
                    &block.subtype,
                    &block.language,
                    &block.modified,
                    &block.folder.join("/"),
                ]);
            }
            for table in &program.tag_tables {
                let folder = table.folder.join("/");
                row(&[&"tag-table", &table.name, &table.modified, &folder]);
            }
        }),
        "station-name" => client
            .station_name()
            .map(|name| row(&[&name.unwrap_or_default()])),
        "network-parameters" => client.network_parameters().map(|p| {
            println!("address {}", p.address);
            println!("mask {}", p.subnet_mask);
            println!("router {}", p.router);
            if let Some(name) = p.device_name {
                println!("device-name {name}");
            }
        }),
        "cycle-time" => client.cycle_time().map(|time| {
            let show = |name: &str, time: Option<Duration>| {
                if let Some(time) = time {
                    println!("{name} {}", time.as_nanos());
                }
            };
            show("current", time.current);
            show("shortest", time.shortest);
            show("longest", time.longest);
            show("minimum", time.minimum);
            show("monitoring", time.monitoring);
        }),
        "memory-usage" => client.memory_usage().map(|usage| {
            let show = |name: &str, area: Option<MemoryArea>| {
                if let Some(area) = area {
                    println!("{name} {} {}", area.total, area.used);
                }
            };
            show("load", usage.load);
            show("work", usage.work);
            show("code", usage.code);
            show("data", usage.data);
            show("retain", usage.retain);
        }),
        "limits" => client.communication_limits().map(|limits| {
            let show = |name: &str, limit: Option<u64>| {
                if let Some(limit) = limit {
                    println!("{name} {limit}");
                }
            };
            show("tags-per-read", limits.tags_per_read);
            show("tags-per-write", limits.tags_per_write);
            show("subscriptions", limits.subscriptions);
            show("subscriptions-free", limits.subscriptions_free);
            show("subscribed-tags", limits.subscribed_tags);
            show("subscribed-tags-free", limits.subscribed_tags_free);
            show("subscription-memory", limits.subscription_memory);
            show("subscription-memory-free", limits.subscription_memory_free);
        }),
        "traces" => client.traces(true).map(|traces| {
            for trace in traces {
                row(&[
                    &format!("0x{:X}", trace.object_id),
                    &trace.name,
                    &or_dash(trace.enabled.map(yes_no)),
                    &or_dash(trace.permanent.map(yes_no)),
                    &nanoseconds(trace.created),
                    &or_dash(trace.buffer_size),
                    &yes_no(trace.completed()),
                    &bytes(&trace.request),
                    &bytes(&trace.trigger),
                    &bytes(&trace.interpretation),
                    &bytes(&trace.samples),
                ]);
            }
        }),
        "stored-traces" => client.stored_traces(true).map(|traces| {
            for trace in traces {
                row(&[
                    &format!("0x{:X}", trace.object_id),
                    &trace.name,
                    &nanoseconds(trace.activated),
                    &nanoseconds(trace.saved),
                    &or_dash(trace.sequence_number),
                    &or_dash(trace.buffer_size),
                    &bytes(&trace.request),
                    &bytes(&trace.trigger),
                    &bytes(&trace.interpretation),
                    &bytes(&trace.samples),
                ]);
            }
        }),
        _ => return None,
    };
    Some(shown.map_err(|e| e.to_string()))
}

fn alarm_messages(client: &mut Client) -> s7commplus::error::Result<()> {
    let lists = client.text_lists(None)?;
    for alarm in client.read_alarms_with(None, Some(&lists))? {
        let id = alarm.cpu_alarm_id;
        let hmi = alarm.hmi();
        row(&[
            &"alarm",
            &id,
            &format!("{:?}", alarm.state).to_lowercase(),
            &or_dash(hmi.and_then(|h| h.alarm_class)),
            &or_dash(hmi.and_then(|h| h.producer)),
            &or_dash(hmi.map(|h| h.priority)),
        ]);
        for (language, texts) in &alarm.texts {
            for (kind, text) in [("info", &texts.info_text), ("alarm", &texts.alarm_text)] {
                if !text.is_empty() {
                    row(&[&kind, &id, language, text]);
                }
            }
        }
    }
    Ok(())
}

fn with_operands(
    client: &mut Client,
    command: &str,
    operands: &[&str],
) -> Option<Result<(), String>> {
    let e = |e: s7commplus::Error| e.to_string();
    let result = (|| {
        match (command, operands) {
            ("snapshot", [db]) => {
                let snapshot = client.take_snapshot(number(db)?).map_err(e)?;
                println!("type-info 0x{:X}", snapshot.type_info_rid);
                println!("layout-stamp 0x{:X}", snapshot.layout_stamp);
                println!("classic {}", bytes(&snapshot.classic));
                println!("retain {}", bytes(&snapshot.retain));
                println!("volatile {}", bytes(&snapshot.volatile));
            }
            ("load-snapshot", [db, type_info, stamp, classic, retain, volatile]) => client
                .load_snapshot(&DataBlockSnapshot {
                    number: number(db)?,
                    type_info_rid: number(type_info)?,
                    layout_stamp: number(stamp)?,
                    classic: parse_bytes(classic)?,
                    retain: parse_bytes(retain)?,
                    volatile: parse_bytes(volatile)?,
                })
                .map_err(e)?,
            ("reset-to-start-values", [db]) => {
                client.reset_to_start_values(number(db)?).map_err(e)?;
            }
            ("create-trace", [name, request, trigger, interpretation, size]) => {
                let job = TraceJob {
                    name: name.to_string(),
                    request: parse_bytes(request)?,
                    trigger: parse_bytes(trigger)?,
                    interpretation: parse_bytes(interpretation)?,
                    buffer_size: number(size)?,
                    ..TraceJob::default()
                };
                println!("0x{:X}", client.create_trace(&job).map_err(e)?);
            }
            ("enable-trace", [id, enabled @ ("on" | "off")]) => client
                .set_trace_enabled(number(id)?, *enabled == "on")
                .map_err(e)?,
            ("delete-trace", [id]) => client.delete_trace(number(id)?).map_err(e)?,
            ("delete-stored-trace", [id]) => {
                client.delete_stored_trace(number(id)?).map_err(e)?;
            }
            ("watch-block", [count, name, request, trigger]) => {
                let count: u16 = number(count)?;
                let (request, trigger) = (parse_bytes(request)?, parse_bytes(trigger)?);
                let id = client
                    .create_block_watch(name, &request, &trigger)
                    .map_err(e)?;
                let mut received = Ok(());
                for _ in 0..count {
                    match client.receive_block_watch_result(id, Duration::from_secs(5)) {
                        Ok(report) => println!(
                            "{} {} {}",
                            report.sequence_number,
                            or_dash(report.enabled.map(yes_no)),
                            bytes(&report.data)
                        ),
                        Err(error) => {
                            received = Err(error);
                            break;
                        }
                    }
                }
                let deleted = client.delete_block_watch(id);
                received.and(deleted).map_err(e)?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    })();
    match result {
        Ok(false) => None,
        Ok(true) => Some(Ok(())),
        Err(message) => Some(Err(message)),
    }
}
