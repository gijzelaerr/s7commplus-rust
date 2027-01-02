//! Decoder oracle for the s7commplus-lean conformance corpus: `KIND HEX` lines in,
//! `ok RESULT CONSUMED` or `err` out, as `DecodeMain.lean` answers.

#[path = "decode_oracle/program.rs"]
mod program_kinds;

use s7commplus::alarm::{self, attr};
use s7commplus::cursor::Cursor;
use s7commplus::notification::{self, Notification, NotificationItem};
use s7commplus::tree::{Item, Object, Value};
use s7commplus::{
    DecodeError, blob, block_properties, comments, device, devices, legitimation, message, program,
    pvalue, session, subscription, typeinfo,
};
use std::fmt::Write as _;
use std::io::{self, BufRead, BufWriter, Write};

fn parse_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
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
            if let Some(Item::ObjectStart { class_id, .. }) = object.first()
                && *class_id == alarm::ALARM_CLASS_ID
            {
                views.push(alarm_view(object)?);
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
        "reflist" => reference_list(data),
        "alarmrecords" => alarm_records(data),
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
        other => match more_kinds(other, data) {
            Some(result) => format!("ok {result} 0"),
            None => "err".to_string(),
        },
    }
}

fn hex_or_dash(text: &str) -> String {
    if text.is_empty() {
        "-".to_string()
    } else {
        hex(text.as_bytes())
    }
}

fn opt<T: std::fmt::Display>(value: Option<T>) -> String {
    value.map_or("-".to_string(), |v| v.to_string())
}

fn session_info(data: &[u8]) -> String {
    let oms = match session::oms_version(data) {
        Some((system, project)) => format!("{system}/{}", opt(project)),
        None => "-".to_string(),
    };
    let device = legitimation::session_version_string(data)
        .filter(|text| !text.contains('\0'))
        .and_then(|text| devices::parse_device_string(&text));
    let device = match device {
        Some(d) => format!(
            "{}/{}/{}/{}",
            hex_or_dash(&d.order_number),
            hex_or_dash(&d.firmware),
            hex_or_dash(d.name.unwrap_or("")),
            d.family.unwrap_or("-")
        ),
        None => "-".to_string(),
    };
    format!("{oms}|{device}")
}

fn im_record(which: usize, record: &[u8]) -> Option<String> {
    use device::device_ids::{IM0_DATA, IM1_DATA, IM2_DATA, IM3_DATA};
    let key = [IM0_DATA, IM1_DATA, IM2_DATA, IM3_DATA][which];
    let mut id = device::PlcIdentification::default();
    device::add_identification_record(&mut id, key, record).ok()?;
    if which == 0 {
        return Some(format!(
            "{}/{}/{}/{}",
            hex(&record[8..28]),
            hex(&record[28..44]),
            id.hardware_revision?,
            id.firmware?
        ));
    }
    let widths: &[usize] = [&[][..], &[32, 22], &[16], &[54]][which];
    let mut offset = 6;
    let mut fields = Vec::new();
    for width in widths {
        fields.push(hex(record.get(offset..offset + width)?));
        offset += width;
    }
    Some(fields.join("/"))
}

fn read_reply(data: &[u8]) -> Option<String> {
    let (&count, payload) = data.split_first()?;
    if count == 0 {
        return None;
    }
    let reply = message::decode_read_reply(payload).ok()?;
    if reply.refused() {
        return Some("refused".to_string());
    }
    let results = reply.results(count as usize).ok()?;
    Some(
        results
            .iter()
            .map(|r| match r {
                Ok(v) => format!("v{}", hex(&v.raw_bytes())),
                Err(_) => "-".to_string(),
            })
            .collect::<Vec<_>>()
            .join(","),
    )
}

/// Whether a SetMultiVariables reply payload ends its error list with item 0, as
/// s7commplus-lean `decodeWriteReply` requires; the client also takes a list cut short.
fn write_list_ends(payload: &[u8]) -> bool {
    let mut cursor = Cursor::new(payload);
    if cursor.vlq_u64().is_err() {
        return false;
    }
    loop {
        match cursor.vlq_u32() {
            Ok(0) => return true,
            Ok(_) if cursor.vlq_u64().is_ok() => {}
            _ => return false,
        }
    }
}

fn write_reply(data: &[u8]) -> Option<String> {
    let (&count, payload) = data.split_first()?;
    if count == 0 || !write_list_ends(payload) {
        return None;
    }
    let reply = message::decode_write_reply(payload).ok()?;
    if !reply.per_item() {
        return Some("refused".to_string());
    }
    let errors = reply.item_errors(count as usize).ok()?;
    Some(
        errors
            .iter()
            .map(|e| e.map_or("-".to_string(), |e| e.to_string()))
            .collect::<Vec<_>>()
            .join(","),
    )
}

fn create_object(data: &[u8]) -> Option<String> {
    let reply = message::decode_create_object_reply(data).ok()?;
    Some(format!(
        "{}/{}/{}/{}/{}",
        hex(reply.server_session_version.as_deref()?),
        reply
            .fingerprint
            .as_deref()
            .map_or("-".to_string(), hex_or_dash),
        reply.challenge.as_deref().map_or("-".to_string(), hex),
        opt(reply.role),
        opt(reply.roles)
    ))
}

fn inflate(data: &[u8]) -> Option<String> {
    use s7commplus::inflate::Inflate;
    let length = u16::from_be_bytes([*data.first()?, *data.get(1)?]) as usize;
    let dictionary = data.get(2..2 + length)?;
    match s7commplus::inflate::inflate(&data[2 + length..], dictionary, 1 << 30) {
        (Inflate::Done, out, _) => Some(hex(&out)),
        (Inflate::Truncated, _, _) => Some("truncated".to_string()),
        _ => None,
    }
}

fn presets(data: &[u8]) -> String {
    let found: Vec<String> = blob::preset_headers(data)
        .iter()
        .map(|(offset, p)| format!("{offset}:{}:{:08x}", p.kind.replace(' ', "_"), p.version))
        .collect();
    if found.is_empty() {
        "none".to_string()
    } else {
        found.join(";")
    }
}

fn plcsim(kind: &str, data: &[u8]) -> Option<String> {
    use s7commplus::session_key::plcsim;
    match kind {
        "gcm24" => {
            if data.len() < 32 {
                return None;
            }
            let (sealed, tag) = plcsim::gcm24_encrypt(
                data[..16].try_into().ok()?,
                data[16..32].try_into().ok()?,
                &data[32..],
            );
            Some(format!("{}/{}", hex(&sealed), hex(&tag)))
        }
        "plcsimecho" => {
            let patched = session::patch_plcsim_server_session_version(data);
            Some(if patched.is_empty() {
                "-".to_string()
            } else {
                hex(&patched)
            })
        }
        "legacyoms" => {
            let echo = session::legacy_system_oms_echo(data);
            Some(if echo.is_empty() {
                "-".to_string()
            } else {
                hex(&echo)
            })
        }
        "plcsimblob" => {
            if data.len() != 20 + 24 + 24 + 16 + 32 + 64 {
                return None;
            }
            let draws = plcsim::PlcsimDraws {
                key1: data[20..44].try_into().ok()?,
                key2: data[44..68].try_into().ok()?,
                iv: data[68..84].try_into().ok()?,
                scalar: data[84..116].try_into().ok()?,
            };
            if !plcsim::valid_scalar(&draws.scalar) {
                return None;
            }
            let (blob, key) = plcsim::build_blob(&data[116..], &data[..20], &draws).ok()?;
            Some(format!("{}/{}", hex(&blob), hex(&key)))
        }
        _ => {
            if data.len() < 156 {
                return None;
            }
            let password = std::str::from_utf8(&data[156..]).ok()?;
            let draws = plcsim::PlcsimLegitimationDraws {
                iv: data[44..60].try_into().ok()?,
                scalar: data[60..92].try_into().ok()?,
            };
            if !plcsim::valid_scalar(&draws.scalar) {
                return None;
            }
            let blob = plcsim::legitimation_blob(
                &data[92..156],
                &data[..20],
                &data[20..44],
                password,
                &draws,
            )
            .ok()?;
            Some(hex(&blob))
        }
    }
}

fn all_zero(data: &[u8]) -> bool {
    data.iter().all(|b| *b == 0)
}

/// The object trees of an EXPLORE reply in the strict form s7commplus-lean `exploreItems`
/// reads: a zero return value, the ExploreId, the IntegrityId, the objects, then zero
/// bytes or a VLQ and zero bytes.
fn strict_explore(payload: &[u8]) -> Option<Vec<Vec<Item>>> {
    let mut cursor = Cursor::new(payload);
    if cursor.vlq_u64().ok()? != 0 {
        return None;
    }
    cursor.u32be().ok()?;
    cursor.vlq_u32().ok()?;
    let mut trees = Vec::new();
    while cursor.peek() == Some(0xa1) {
        trees.push(s7commplus::tree::decode_tree(&mut cursor).ok()?);
    }
    let rest = cursor.rest();
    if all_zero(rest) {
        return Some(trees);
    }
    let mut tail = Cursor::new(rest);
    (tail.vlq_u32().is_ok() && all_zero(tail.rest())).then_some(trees)
}

fn cpu_state(data: &[u8]) -> Option<String> {
    let trees = strict_explore(data)?;
    let exec_unit = device::device_ids::NATIVE_THE_CPU_EXEC_UNIT_RID;
    let found = trees.iter().flatten().any(
        |item| matches!(item, Item::ObjectStart { relation_id, .. } if *relation_id == exec_unit),
    );
    if !found {
        return None;
    }
    Some(
        match device::cpu_state_from_explore(data).ok()? {
            device::CpuState::Run => "RUN",
            device::CpuState::Stop => "STOP",
            device::CpuState::Unknown => "UNKNOWN",
        }
        .to_string(),
    )
}

fn texts(texts: &[(u32, Vec<u8>)]) -> String {
    texts
        .iter()
        .map(|(lcid, raw)| format!("{lcid}={}", hex(raw)))
        .collect::<Vec<_>>()
        .join(",")
}

fn block_properties(data: &[u8]) -> Option<String> {
    let rid = u32::from_be_bytes(data.get(..4)?.try_into().ok()?);
    let trees = strict_explore(&data[4..])?;
    let p = block_properties::parse(&trees, rid).ok()?;
    let block_type = p.block_type.map(|t| t.name());
    Some(format!(
        "{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}/{}",
        block_type.unwrap_or("-"),
        p.name
            .as_deref()
            .map_or("-".to_string(), |n| hex(n.as_bytes())),
        opt(p.number),
        opt(p.language),
        opt(p.load_memory),
        opt(p.work_memory),
        opt(p.block_modified_ns),
        opt(p.interface_modified_ns),
        opt(p.data_modified_ns),
        opt(p.last_loaded_ns),
        texts(&p.title_raw),
        texts(&p.comment_raw),
        opt(p.type_info_rid),
        // A data block's kind comes from its IdentES document, which the reply lacks.
        if block_type == Some("DB") { "?" } else { "-" }
    ))
}

fn program_objects(data: &[u8]) -> Option<String> {
    let mut cursor = Cursor::new(data);
    cursor.vlq_u64().ok()?;
    let mut trees = Vec::new();
    while cursor.peek() == Some(0xa1) {
        trees.push(s7commplus::tree::decode_tree(&mut cursor).ok()?);
    }
    // s7commplus steps over relations and tag lists byte by byte: those are refused.
    let scanned = trees.iter().flatten().any(|item| {
        matches!(
            item,
            Item::Relation(..) | Item::Vartypes(_) | Item::Varnames(_)
        )
    });
    if !all_zero(cursor.rest()) || scanned {
        return None;
    }
    let objects = program::program_objects(&trees);
    if objects.is_empty() {
        return Some("none".to_string());
    }
    Some(
        objects
            .iter()
            .map(|o| {
                format!(
                    "{}:{}:{}:{}:{}:{}:{}",
                    o.rid,
                    o.class_id,
                    hex(o.name.as_bytes()),
                    opt(o.language_code),
                    u8::from(o.knowhow_protected),
                    u8::from(o.unlinked),
                    opt(o.block_number)
                )
            })
            .collect::<Vec<_>>()
            .join(";"),
    )
}

fn incoming(data: &[u8]) -> Option<String> {
    let expected = u16::from_be_bytes([*data.first()?, *data.get(1)?]);
    let frame = &data[2..];
    if let [0x72, message::version::SYSTEM_EVENT, b2, b3, ..] = *frame {
        let length = usize::from(u16::from_be_bytes([b2, b3]));
        let payload = &frame[4..frame.len().min(4 + length)];
        return message::system_event_skippable(payload).then(|| "skip".to_string());
    }
    let body = message::incoming_message(frame).ok()?;
    Some(match message::sort_incoming(body, expected).ok()? {
        message::Incoming::Reply => "reply".to_string(),
        message::Incoming::Stale => "stale".to_string(),
        message::Incoming::Notification => format!("note:{}", hex(body)),
    })
}

fn reassemble(data: &[u8]) -> Option<String> {
    let (version, payload) = message::reassemble(data).ok()?;
    Some(format!("{version}:{}", hex(&payload)))
}

fn reference_list(data: &[u8]) -> String {
    let mut cursor = Cursor::new(data);
    match subscription::decode_reference_list(&mut cursor) {
        Ok((counter, items)) if cursor.is_empty() => {
            let items: Vec<String> = items
                .iter()
                .map(|item| {
                    let lids: Vec<String> = item.lids.iter().map(u32::to_string).collect();
                    format!(
                        "{}/{}/{}",
                        item.reference_id,
                        item.access_area,
                        lids.join(".")
                    )
                })
                .collect();
            format!("ok {counter}|{} {}", items.join(","), cursor.offset())
        }
        _ => "err".to_string(),
    }
}

fn str_hex(text: &str) -> String {
    hex(text.as_bytes())
}

fn optional_text(text: Option<String>) -> String {
    text.map_or("-".to_string(), |t| format!("t{}", str_hex(&t)))
}

/// The text nodes after `node` up to the next element, joined (ElementTree drops
/// comments and processing instructions and joins the text around them).
fn texts_from(mut node: Option<roxmltree::Node>) -> Option<String> {
    let mut text: Option<String> = None;
    while let Some(n) = node {
        if n.is_element() {
            break;
        }
        if let Some(t) = n.text().filter(|_| n.is_text()) {
            text.get_or_insert_with(String::new).push_str(t);
        }
        node = n.next_sibling();
    }
    text
}

fn xml_element(node: roxmltree::Node, out: &mut String, tail: bool) {
    let name = |n: roxmltree::ExpandedName| match n.namespace() {
        Some(uri) => format!("{{{uri}}}{}", n.name()),
        None => n.name().to_string(),
    };
    out.push('(');
    out.push_str(&str_hex(&name(node.tag_name())));
    for a in node.attributes() {
        let attr = match a.namespace() {
            Some(uri) => format!("{{{uri}}}{}", a.name()),
            None => a.name().to_string(),
        };
        let _ = write!(out, ",{}={}", str_hex(&attr), str_hex(a.value()));
    }
    out.push(',');
    out.push_str(&optional_text(texts_from(node.first_child())));
    for child in node.children().filter(|c| c.is_element()) {
        out.push(',');
        xml_element(child, out, true);
    }
    out.push(',');
    out.push_str(&optional_text(if tail {
        texts_from(node.next_sibling())
    } else {
        None
    }));
    out.push(')');
}

fn xml(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    let document = roxmltree::Document::parse(text).ok()?;
    let mut out = String::new();
    xml_element(document.root_element(), &mut out, false);
    Some(out)
}

fn comment_objects(data: &[u8]) -> Option<String> {
    let mut cursor = Cursor::new(data);
    cursor.vlq_u64().ok()?;
    // s7commplus scans for the first object: only replies where it follows are taken.
    let rest = cursor.rest();
    if rest.first().is_some_and(|b| *b != 0xa1) && rest.contains(&0xa1) {
        return None;
    }
    let mut trees = Vec::new();
    while cursor.peek() == Some(0xa1) {
        trees.push(s7commplus::tree::decode_tree(&mut cursor).ok()?);
    }
    let found: Vec<String> = comments::candidates(&trees)
        .iter()
        .map(|c| {
            let documents: Vec<String> = c.documents.iter().map(|d| hex(d)).collect();
            format!(
                "{}:{}:{}:{}:{}:{}",
                c.relation_id,
                c.class_id,
                str_hex(&c.name),
                u8::from(c.area),
                u8::from(c.root),
                documents.join(":")
            )
        })
        .collect();
    Some(if found.is_empty() {
        "none".to_string()
    } else {
        found.join(";")
    })
}

fn texts_text(texts: &[(String, String)]) -> String {
    texts
        .iter()
        .map(|(language, text)| format!("{}:{}", str_hex(language), str_hex(text)))
        .collect::<Vec<_>>()
        .join(",")
}

fn line_comments(data: &[u8]) -> Option<String> {
    let n = usize::from(*data.first()?);
    let key = std::str::from_utf8(data.get(1..1 + n)?).ok()?;
    let text = std::str::from_utf8(&data[1 + n..]).ok()?;
    let found = comments::line_comments(text, key).ok()?;
    if found.is_empty() {
        return Some("none".to_string());
    }
    Some(
        found
            .iter()
            .map(|(value, texts)| format!("{}={}", str_hex(value), texts_text(texts)))
            .collect::<Vec<_>>()
            .join(";"),
    )
}

fn member_text(m: &comments::Member, out: &mut String) {
    let _ = write!(
        out,
        "({}:{}:{}:{}:{}:{}:{}:{}",
        str_hex(&m.name),
        str_hex(&m.data_type),
        m.lid,
        m.offset,
        m.rid,
        str_hex(&m.section),
        m.id,
        m.referenced_type
            .as_deref()
            .map_or("-".to_string(), str_hex)
    );
    for field in &m.fields {
        out.push(',');
        member_text(field, out);
    }
    out.push(')');
}

fn interface_text(i: &comments::BlockInterface) -> String {
    let mut out = String::from("[");
    for m in &i.members {
        member_text(m, &mut out);
    }
    let references: Vec<String> = i.references.iter().map(|r| str_hex(r)).collect();
    let _ = write!(
        out,
        "];{};{};{}",
        i.source.as_deref().map_or("-".to_string(), str_hex),
        i.kind.as_deref().map_or("-".to_string(), str_hex),
        references.join(",")
    );
    out
}

fn interface(data: &[u8]) -> Option<String> {
    let max_members = usize::from(u16::from_be_bytes([*data.first()?, *data.get(1)?]));
    let max_depth = usize::from(*data.get(2)?);
    let text = std::str::from_utf8(&data[3..]).ok()?;
    let i = comments::BlockInterface::from_xml(text, max_members, max_depth).ok()?;
    Some(interface_text(&i))
}

fn tag_xml(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    Some(interface_text(
        &comments::BlockInterface::from_tag_xml([text]).ok()?,
    ))
}

fn id_path(data: &[u8]) -> Option<String> {
    let n = usize::from(*data.first()?);
    let path = std::str::from_utf8(data.get(1..1 + n)?).ok()?;
    let m = usize::from(u16::from_be_bytes([*data.get(1 + n)?, *data.get(2 + n)?]));
    let start = 3 + n;
    let main = std::str::from_utf8(data.get(start..start + m)?).ok()?;
    let types_text = std::str::from_utf8(&data[start + m..]).ok()?;
    let i = comments::BlockInterface::from_xml(main, 250_000, 64).ok()?;
    let mut types = std::collections::BTreeMap::new();
    if !types_text.is_empty() {
        let t = comments::BlockInterface::from_xml(types_text, 250_000, 64).ok()?;
        for reference in &i.references {
            types.insert(reference.clone(), t.members.clone());
        }
    }
    Some(
        comments::resolve_id_path(&i.members, path, &types)
            .map_or("none".to_string(), |name| str_hex(&name)),
    )
}

/// A UInt16 length and that many bytes of UTF-8.
fn read_str16<'a>(data: &'a [u8], at: &mut usize) -> Option<&'a str> {
    let n = usize::from(u16::from_be_bytes([*data.get(*at)?, *data.get(*at + 1)?]));
    let text = std::str::from_utf8(data.get(*at + 2..*at + 2 + n)?).ok()?;
    *at += 2 + n;
    Some(text)
}

fn resolve(data: &[u8]) -> Option<String> {
    use s7commplus::blob::{Preset, PresetStream};
    const AREAS: [(&str, u32); 5] = [
        ("IArea", 80),
        ("QArea", 81),
        ("MArea", 82),
        ("S7Timers", 84),
        ("S7Counters", 83),
    ];
    let max_comments = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let max_depth = usize::from(*data.get(4)?);
    let count = *data.get(5)?;
    let mut at = 6;
    let stream = |kind: &'static str, text: &str| PresetStream {
        preset: Preset {
            adler: 0,
            kind,
            version: 0,
        },
        offset: 0,
        text: text.to_string(),
    };
    let mut collector = comments::CommentCollector::new();
    for _ in 0..count {
        let kind = *data.get(at)?;
        at += 1;
        let candidate = |name: &str, rid: u32, area: bool, root: bool| comments::Candidate {
            relation_id: rid,
            class_id: 0,
            name: name.to_string(),
            area,
            root,
            documents: Vec::new(),
        };
        let (candidate, documents) = match kind {
            0 | 1 => {
                let name = read_str16(data, &mut at)?;
                let interface = read_str16(data, &mut at)?;
                let line_comments = read_str16(data, &mut at)?;
                if name.is_empty() {
                    continue;
                }
                (
                    candidate(name, 0, false, kind == 0),
                    [("IntfDesc", interface), ("LineComm", line_comments)],
                )
            }
            2 => {
                let index = usize::from(*data.get(at)?);
                at += 1;
                let tags = read_str16(data, &mut at)?;
                let tag_line_comments = read_str16(data, &mut at)?;
                let (name, rid) = *AREAS.get(index)?;
                (
                    candidate(name, rid, true, false),
                    [("IntfDescTag", tags), ("TagLineComm", tag_line_comments)],
                )
            }
            _ => return None,
        };
        let streams: Vec<PresetStream> = documents
            .iter()
            .filter(|(_, text)| !text.is_empty())
            .map(|(kind, text)| stream(kind, text))
            .collect();
        collector.add_streams(&candidate, &streams);
    }
    let query_count = *data.get(at)?;
    at += 1;
    let mut queries = Vec::new();
    for _ in 0..query_count {
        let name = read_str16(data, &mut at)?;
        let language = read_str16(data, &mut at)?;
        queries.push((name, (!language.is_empty()).then_some(language)));
    }
    let resolved = collector.resolve(max_comments, max_depth).ok()?;
    let entries: Vec<String> = resolved
        .iter()
        .map(|(name, texts)| format!("{}={}", str_hex(name), texts_text(texts)))
        .collect();
    let languages: Vec<String> = resolved
        .languages_present
        .iter()
        .map(|l| str_hex(l))
        .collect();
    let answers: Vec<String> = queries
        .iter()
        .map(|(name, language)| {
            format!(
                "{}/{}",
                resolved
                    .find(name, *language)
                    .map_or("-".to_string(), |t| str_hex(&t)),
                texts_text(&resolved.languages(name))
            )
        })
        .collect();
    let text = format!(
        "{}|{}|{}",
        entries.join(";"),
        languages.join(","),
        answers.join(",")
    );
    Some(if text.is_empty() {
        "none".to_string()
    } else {
        text
    })
}

fn alarm_records(data: &[u8]) -> String {
    let mut cursor = Cursor::new(data);
    let mut trees = Vec::new();
    while cursor.peek() == Some(0xa1) {
        match s7commplus::tree::decode_tree(&mut cursor) {
            Ok(tree) => trees.push(tree),
            Err(_) => return "err".to_string(),
        }
    }
    let mut records = Vec::new();
    for tree in &trees {
        if !matches!(tree.first(), Some(Item::ObjectStart { class_id, .. }) if *class_id == alarm::ALARM_CLASS_ID)
        {
            continue;
        }
        let Some(record) = Object::from_items(tree)
            .as_ref()
            .and_then(alarm::alarm_record)
        else {
            return "err".to_string();
        };
        let opt = |v: Option<i128>| v.map_or("-".to_string(), |v| v.to_string());
        let texts: Vec<String> = record
            .texts
            .iter()
            .map(|(language, texts)| {
                let texts: Vec<String> = texts.iter().map(|t| hex(t)).collect();
                format!("{language}={}", texts.join("/"))
            })
            .collect();
        let values: Vec<String> = record.associated_values.iter().map(|v| hex(v)).collect();
        records.push(
            [
                record.cpu_alarm_id.to_string(),
                record.all_states_info.to_string(),
                record.domain.to_string(),
                record.message_type.to_string(),
                record.sequence_counter.to_string(),
                record.name.as_deref().map_or("?".to_string(), hex),
                match record.state {
                    alarm::AlarmState::Coming => "coming",
                    alarm::AlarmState::Going => "going",
                    alarm::AlarmState::Unknown => "unknown",
                }
                .to_string(),
                opt(record.timestamp),
                opt(record.acknowledge_timestamp),
                hex(&record.hmi_info),
                values.join(","),
                texts.join(","),
            ]
            .join("|"),
        );
    }
    format!("ok {} {}", records.join(";"), cursor.offset())
}

fn explore_xml(data: &[u8]) -> Option<String> {
    let n = usize::from(u16::from_be_bytes([*data.first()?, *data.get(1)?]));
    let dictionary = data.get(2..2 + n)?;
    let dictionaries: &[&[u8]] = if n == 0 { &[] } else { &[dictionary] };
    match blob::find_and_decompress_with(&data[2 + n..], dictionaries) {
        Ok(None) => Some("none".to_string()),
        Ok(Some(text)) => Some(format!("t{}", hex(text.as_bytes()))),
        Err(_) => None,
    }
}

fn ident_es(data: &[u8]) -> Option<String> {
    if data.len() < 9 {
        return None;
    }
    let flags = data[0];
    let word = |i: usize| u32::from_be_bytes(data[i..i + 4].try_into().unwrap());
    let text = core::str::from_utf8(&data[9..]).ok()?;
    let mut p = block_properties::BlockProperties {
        block_type: Some(if flags & 1 != 0 {
            program::BlockType::Db
        } else {
            program::BlockType::Fb
        }),
        number: (flags & 4 != 0).then(|| u64::from(word(5))),
        type_info_rid: (flags & 2 != 0).then(|| word(1)),
        ..Default::default()
    };
    block_properties::apply_ident_es(&mut p, (!text.is_empty()).then_some(text));
    let s = |o: &Option<String>| o.as_deref().map_or("-".to_string(), str_hex);
    Some(
        [
            s(&p.author),
            s(&p.family),
            s(&p.user_defined_id),
            s(&p.version),
            s(&p.datablock_type),
            p.db_kind
                .map_or("-", |k| match k {
                    block_properties::DataBlockKind::Global => "global",
                    block_properties::DataBlockKind::Instance => "instance",
                    block_properties::DataBlockKind::Udt => "udt",
                    block_properties::DataBlockKind::TechnologyObject => "technology_object",
                    block_properties::DataBlockKind::Unknown => "unknown",
                })
                .to_string(),
            s(&p.db_type_name),
            opt(p.db_type_number),
        ]
        .join("/"),
    )
}

/// The kinds whose CONSUMED is always 0.
fn more_kinds(kind: &str, data: &[u8]) -> Option<String> {
    match kind {
        "sessioninfo" => Some(session_info(data)),
        "varreply" => device::variable_reply(data)
            .ok()
            .map(|v| format!("{}/{}", v.datatype(), hex(&v.raw_bytes()))),
        "clock" => device::clock_from_reply(data)
            .ok()
            .map(|ns| (ns / 1000).to_string()),
        "im0" => im_record(0, data),
        "im1" => im_record(1, data),
        "im2" => im_record(2, data),
        "im3" => im_record(3, data),
        "readreply" => read_reply(data),
        "writereply" => write_reply(data),
        "createobj" => create_object(data),
        "inflate" => inflate(data),
        "presets" => Some(presets(data)),
        "gcm24" | "legacyoms" | "plcsimecho" | "plcsimblob" | "plcsimlegit" => plcsim(kind, data),
        "cpustate" => cpu_state(data),
        "blockprops" => block_properties(data),
        "programobjects" => program_objects(data),
        "incoming" => incoming(data),
        "reassemble" => reassemble(data),
        "xml" => xml(data),
        "commentobjects" => comment_objects(data),
        "linecomments" => line_comments(data),
        "interface" => interface(data),
        "tagxml" => tag_xml(data),
        "idpath" => id_path(data),
        "resolve" => resolve(data),
        "explorexml" => explore_xml(data),
        "identes" => ident_es(data),
        _ => program_kinds::answer(kind, data),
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
