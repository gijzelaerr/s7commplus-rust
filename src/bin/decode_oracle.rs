//! Decoder oracle for the lean-s7commplus conformance corpus: `KIND HEX` lines in,
//! `ok RESULT CONSUMED` or `err` out, as `DecodeMain.lean` answers.

use s7commplus::alarm::{self, attr};
use s7commplus::cursor::Cursor;
use s7commplus::notification::{self, Notification, NotificationItem};
use s7commplus::tree::{Item, Value};
use s7commplus::{legitimation, pvalue, typeinfo, DecodeError};
use std::fmt::Write as _;
use std::io::{self, BufRead, BufWriter, Write};

fn parse_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn render<T: std::fmt::Display>(result: Result<(T, usize), DecodeError>) -> String {
    match result {
        Ok((value, read)) => format!("ok {value} {read}"),
        Err(_) => "err".to_string(),
    }
}

/// `entries` sorted by reference, keeping the last value of each reference.
fn dictionary(entries: Vec<(u32, String)>) -> String {
    let mut map = std::collections::BTreeMap::new();
    for (k, v) in entries {
        map.insert(k, v);
    }
    map.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn timestamp_text(t: Option<u64>) -> String {
    t.map_or("-".to_string(), |t| t.to_string())
}

fn notification_text(n: &Notification) -> String {
    let mut values = Vec::new();
    let mut errors = Vec::new();
    for item in &n.items {
        match item {
            NotificationItem::Value(r, v) | NotificationItem::ValueVlq(r, v) => {
                values.push((*r, hex(&v.raw_bytes())))
            }
            NotificationItem::Error(status, r) => errors.push((*r, status.to_string())),
        }
    }
    format!(
        "{}:{}:{}:{}:{}:{}:{}",
        n.subscription_id,
        n.credit_tick,
        n.sequence_number,
        timestamp_text(n.timestamp),
        n.change_counter,
        dictionary(values),
        dictionary(errors)
    )
}

/// The attributes of the outermost object of an item list, in order.
fn top_attributes(items: &[Item]) -> Vec<(u32, Option<&Value>)> {
    let mut stack = Vec::new();
    let mut out = Vec::new();
    for item in items {
        if stack.len() == 1 && stack[0] == s7commplus::tree::Frame::Object {
            match item {
                Item::Attribute(id, v) => out.push((*id, Some(v))),
                Item::AttributeStruct(id, _) => out.push((*id, None)),
                _ => {}
            }
        }
        if !s7commplus::tree::step(&mut stack, item) {
            break;
        }
    }
    out
}

fn alarm_view(items: &[Item]) -> Option<String> {
    let attributes = top_attributes(items);
    let mut fields = Vec::new();
    for id in [
        attr::CPU_ALARM_ID,
        attr::ALL_STATES_INFO,
        attr::ALARM_DOMAIN,
        attr::MESSAGE_TYPE,
        attr::SEQUENCE_COUNTER,
    ] {
        fields.push(match attributes.iter().rev().find(|(i, _)| *i == id) {
            None => "0".to_string(),
            Some((_, Some(Value::Scalar(v)))) => v.as_i128()?.to_string(),
            Some(_) => return None,
        });
    }
    Some(fields.join("/"))
}

fn alarm_text(n: &alarm::AlarmNotification) -> Option<String> {
    let mut views = Vec::new();
    if let Some(section) = &n.alarms {
        for object in &section.objects {
            if let Some(Item::ObjectStart { class_id, .. }) = object.first() {
                if *class_id == alarm::ALARM_CLASS_ID {
                    views.push(alarm_view(object)?);
                }
            }
        }
    }
    Some(format!(
        "{}:{}:{}:{}:{}:{}",
        n.subscription_id(),
        n.head.credit_tick,
        n.head.sequence_number,
        timestamp_text(n.head.timestamp),
        n.head.change_counter,
        views.join(",")
    ))
}

fn with_cursor<T>(
    data: &[u8],
    decode: impl FnOnce(&mut Cursor) -> Result<T, DecodeError>,
    show: impl FnOnce(T) -> String,
) -> String {
    let mut cursor = Cursor::new(data);
    match decode(&mut cursor) {
        Ok(value) => format!("ok {} {}", show(value), cursor.offset()),
        Err(_) => "err".to_string(),
    }
}

fn decode_line(kind: &str, data: &[u8]) -> String {
    match kind {
        "u32" => render(s7commplus::vlq::decode_u32(data)),
        "u64" => render(s7commplus::vlq::decode_u64(data)),
        "i32" => render(s7commplus::vlq::decode_i32(data)),
        "i64" => render(s7commplus::vlq::decode_i64(data)),
        "pvalue" => with_cursor(data, pvalue::decode, |v| hex(&v.raw_bytes())),
        "challenge" => match legitimation::decode_challenge(data) {
            Ok(c) => format!("ok {} 0", hex(&c)),
            Err(_) => "err".to_string(),
        },
        "level" => match legitimation::decode_protection_level(data) {
            Ok(l) => format!("ok {l} 0"),
            Err(_) => "err".to_string(),
        },
        "mode" => format!(
            "ok {} 0",
            legitimation::mode_of_session_version(data).map_or("none", |m| m.name())
        ),
        "vartypes" => with_cursor(data, typeinfo::decode_vartype_list, |list| {
            list.elements()
                .map(|e| {
                    format!(
                        "{}:{}:{}:{}:{}",
                        e.lid(),
                        e.symbol_crc(),
                        e.softdatatype(),
                        e.attribute_flags(),
                        e.bit_offset_flags()
                    )
                })
                .collect::<Vec<_>>()
                .join(";")
        }),
        "varnames" => with_cursor(data, typeinfo::decode_varname_list, |list| {
            list.elements()
                .map(|n| hex(n))
                .collect::<Vec<_>>()
                .join(",")
        }),
        "notification" => with_cursor(data, notification::decode, |n| notification_text(&n)),
        "alarm" => {
            let mut cursor = Cursor::new(data);
            match alarm::decode(&mut cursor) {
                Ok(n) if cursor.is_empty() => match alarm_text(&n) {
                    Some(text) => format!("ok {text} {}", cursor.offset()),
                    None => "err".to_string(),
                },
                _ => "err".to_string(),
            }
        }
        _ => "err".to_string(),
    }
}

fn answer(line: &str) -> String {
    let line = line.trim_end_matches(['\r', '\n', ' ', '\t']);
    let parts: Vec<&str> = line.split(' ').collect();
    match parts.as_slice() {
        [kind] => decode_line(kind, &[]),
        [kind, hexed] => match parse_hex(hexed) {
            Some(data) => decode_line(kind, &data),
            None => "err".to_string(),
        },
        _ => "err".to_string(),
    }
}

fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let mut out = BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        writeln!(out, "{}", answer(&line?))?;
    }
    out.flush()
}
