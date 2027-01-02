//! The conformance corpus's kinds of a program's texts, alarm classes, folders, tag flags,
//! limits, snapshots, traces and block watches; s7commplus-lean's `DecodeMain.lean` describes
//! what each answer holds.

use super::{hex, strict_explore};
use s7commplus::alarm::{AlarmHmiInfo, interpolate_with};
use s7commplus::browse::{self, TypeObject};
use s7commplus::cpu_usage::{self, MemoryArea, MemoryUsage};
use s7commplus::cursor::Cursor;
use s7commplus::message::{self, QualifierForm};
use s7commplus::program::{BlockRef, BlockType, ProgramObject, find_block};
use s7commplus::program_structure::parse_program_structure;
use s7commplus::pvalue::datatype;
use s7commplus::text_library::{self, TextList, TextLists};
use s7commplus::trace::{self, BlockWatchResult, TraceJob};
use s7commplus::tree::{Item, Object, Value};
use s7commplus::{network, notification, snapshot, typeinfo};
use std::fmt::Display;

/// The result of a case of these kinds, `None` when it is refused.
pub fn answer(kind: &str, data: &[u8]) -> Option<String> {
    match kind {
        "textlists" => text_lists(data),
        "alarmtexts" => alarm_texts(data),
        "languages" => languages(data),
        "station" => {
            let name = network::parse_station_name(&strict_explore(data)?).ok()?;
            Some(name.map_or("-".into(), |name| hex(name.as_bytes())))
        }
        "network" => {
            let p = network::parse_network_parameters(&strict_explore(data)?).ok()?;
            let device = p
                .device_name
                .map_or("-".into(), |name| hex(name.as_bytes()));
            Some(format!(
                "{}/{}/{}/{device}",
                p.address, p.subnet_mask, p.router
            ))
        }
        "listnames" => list_names(data),
        "alarmclasses" => alarm_classes(data),
        "hmiinfo" => hmi_info(data),
        "listtext" => list_text(data),
        "program" => program(data),
        "cpuvars" => cpu_variables(data),
        "snapvalue" => snapshot_value(data),
        "traces" => traces(data),
        "measurements" => measurements(data),
        "watch" => watch(data),
        "jobrequest" => job_request(data),
        "blocktype" => block_type(data),
        "tagflags" => tag_flags(data),
        "findblock" => find(data),
        _ => None,
    }
}

fn join<T>(
    items: impl IntoIterator<Item = T>,
    separator: &str,
    show: impl Fn(T) -> String,
) -> String {
    let shown: Vec<String> = items.into_iter().map(show).collect();
    shown.join(separator)
}

fn or_dash(value: Option<impl Display>) -> String {
    value.map_or_else(|| "-".into(), |v| v.to_string())
}

fn bit(value: bool) -> u8 {
    value.into()
}

fn text_hex(text: impl AsRef<str>) -> String {
    hex(text.as_ref().as_bytes())
}

/// Bytes or text behind a 16-bit length.
fn raw<'a>(cursor: &mut Cursor<'a>) -> Option<&'a [u8]> {
    let length = cursor.u16be().ok()?;
    cursor.bytes(length.into()).ok()
}

fn text(cursor: &mut Cursor) -> Option<String> {
    String::from_utf8(raw(cursor)?.to_vec()).ok()
}

fn language_reply(data: &[u8]) -> Option<(u32, Vec<Vec<Item>>)> {
    let (language, reply) = data.split_first_chunk::<2>()?;
    Some((u16::from_be_bytes(*language).into(), strict_explore(reply)?))
}

fn text_lists(data: &[u8]) -> Option<String> {
    let (language, trees) = language_reply(data)?;
    let lists = text_library::parse_text_lists(&trees, language).ok()?;
    Some(join(lists, ";", |mut list| {
        list.texts.sort();
        let texts = join(&list.texts, ",", |(v, t)| format!("{v}={}", text_hex(t)));
        format!("{}/{}/{texts}", list.number, list.language_id)
    }))
}

fn alarm_texts(data: &[u8]) -> Option<String> {
    let (language, trees) = language_reply(data)?;
    let mut alarms = text_library::parse_alarm_texts(&trees, language).ok()?;
    alarms.sort_by_key(|a| a.cpu_alarm_id);
    Some(join(alarms, ";", |alarm| {
        let texts = [&alarm.texts.info_text, &alarm.texts.alarm_text];
        let texts = texts.into_iter().chain(&alarm.texts.additional_texts);
        format!("{}/{}", alarm.cpu_alarm_id, join(texts, "/", text_hex))
    }))
}

fn languages(data: &[u8]) -> Option<String> {
    let trees = strict_explore(data)?;
    let languages = text_library::parse_languages(&trees).ok()?;
    // s7commplus-lean reads only an array of UInt, as PLCs send it.
    let roots: Vec<Object> = trees.iter().filter_map(|t| Object::from_items(t)).collect();
    let mut objects = Vec::new();
    roots.iter().for_each(|root| root.walk(&mut objects));
    let container = objects
        .into_iter()
        .find(|o| o.relation_id == text_library::NATIVE_THE_TEXT_CONTAINER_RID)?;
    if let Some(attribute) = container.attribute(text_library::TEXT_CONTAINER_LANGUAGES)
        && !matches!(
            attribute.value(),
            Some(Value::Array {
                datatype: datatype::UINT,
                ..
            })
        )
    {
        return None;
    }
    Some(join(languages, ",", |l| l.to_string()))
}

fn list_names(data: &[u8]) -> Option<String> {
    let names = text_library::parse_text_list_names(&strict_explore(data)?).ok()?;
    Some(join(names, ",", |(name, number)| {
        format!("{}={number}", text_hex(name))
    }))
}

fn alarm_classes(data: &[u8]) -> Option<String> {
    let classes = text_library::parse_alarm_classes(&strict_explore(data)?).ok()?;
    let names = |names: &[(u32, String)]| {
        join(names, ",", |(language, name)| {
            format!("{language}={}", text_hex(name))
        })
    };
    Some(join(classes, ";", |class| {
        format!(
            "{}/{}/{}/{}/{}/{}",
            class.id,
            text_hex(&class.name),
            or_dash(class.priority),
            or_dash(class.acknowledge.map(bit)),
            names(&class.display_names),
            names(&class.short_names)
        )
    }))
}

fn hmi_info(data: &[u8]) -> Option<String> {
    let info = AlarmHmiInfo::parse(data)?;
    Some(format!(
        "{}/{}/{}/{}/{}/{}/{}/{}",
        info.syntax_id,
        info.version,
        info.client_alarm_id,
        info.priority,
        or_dash(info.alarm_class),
        or_dash(info.producer),
        or_dash(info.group_id),
        or_dash(info.flags)
    ))
}

fn list_text(data: &[u8]) -> Option<String> {
    let cursor = &mut Cursor::new(data);
    let language = cursor.u16be().ok()?.into();
    let mut lists = TextLists {
        names: text_library::PRODIAG_TEXT_LISTS
            .iter()
            .map(|(name, number)| (name.to_string(), *number))
            .collect(),
        ..TextLists::default()
    };
    for _ in 0..cursor.u8().ok()? {
        let named = (text(cursor)?, cursor.u16be().ok()?);
        lists.names.retain(|(name, _)| *name != named.0);
        lists.names.push(named);
    }
    for _ in 0..cursor.u8().ok()? {
        let (number, language) = (cursor.u16be().ok()?, cursor.u16be().ok()?);
        let value = cursor.u16be().ok()?;
        lists.lists.push(TextList {
            number,
            language_id: language.into(),
            texts: vec![(value, String::from_utf8_lossy(raw(cursor)?).into_owned())],
        });
    }
    let mut values = Vec::new();
    for _ in 0..cursor.u8().ok()? {
        values.push((cursor.u32be().ok()?, raw(cursor)?.to_vec()));
    }
    let shown = String::from_utf8_lossy(cursor.rest());
    Some(text_hex(interpolate_with(
        &shown,
        &values,
        Some(&lists),
        language,
    )))
}

fn program(data: &[u8]) -> Option<String> {
    let structure = parse_program_structure(&strict_explore(data)?).ok()?;
    if structure.xml.contains(char::REPLACEMENT_CHARACTER) {
        return None; // s7commplus-lean refuses a document that is not UTF-8
    }
    let folder = |names: &[String]| join(names, ">", text_hex);
    let blocks = join(&structure.blocks, ";", |b| {
        let texts = [&b.name, &b.block_type, &b.subtype, &b.language, &b.modified];
        let texts = join(texts, "/", text_hex);
        let folder = folder(&b.folder);
        format!("{}/{}/{texts}/{folder}", b.relation_id, b.number)
    });
    let tables = join(&structure.tag_tables, ";", |t| {
        let (name, modified) = (text_hex(&t.name), text_hex(&t.modified));
        format!("{name}/{modified}/{}", folder(&t.folder))
    });
    Some(format!("{blocks}|{tables}"))
}

/// The values of a reply, whatever its return value.
fn variables(data: &[u8], count: usize) -> Option<Vec<Option<i128>>> {
    Some(cpu_usage::variables_from_reply(data, count).ok()?.1)
}

/// The values of a reply that was not refused.
fn accepted_variables(data: &[u8], count: usize) -> Option<Vec<Option<i128>>> {
    let (return_value, values) = cpu_usage::variables_from_reply(data, count).ok()?;
    (return_value == 0 || values.iter().any(Option::is_some)).then_some(values)
}

fn cpu_variables(data: &[u8]) -> Option<String> {
    let (what, reply) = data.split_first()?;
    match what {
        0 => {
            let values = accepted_variables(reply, cpu_usage::CYCLE_TIME_VARIABLES.len())?;
            Some(join(values.into_iter().rev(), "/", or_dash))
        }
        1 => Some(join(
            accepted_variables(reply, cpu_usage::LIMIT_COUNT)?,
            "/",
            or_dash,
        )),
        2 => {
            let cursor = &mut Cursor::new(reply);
            let values = accepted_variables(raw(cursor)?, cpu_usage::MEMORY_VARIABLES.len())?;
            let card = variables(cursor.rest(), cpu_usage::MEMORY_CARD_VARIABLES.len())?;
            let usage = MemoryUsage::from_values(&values, &card);
            let areas = [usage.load, usage.work, usage.code, usage.data, usage.retain];
            Some(join(areas, "/", |area| {
                or_dash(area.map(|MemoryArea { total, used }| format!("{total}:{used}")))
            }))
        }
        _ => None,
    }
}

fn snapshot_value(data: &[u8]) -> Option<String> {
    let (what, reply) = data.split_first()?;
    let expected = *[
        datatype::RID,
        datatype::ULINT,
        datatype::BLOB,
        datatype::UDINT,
    ]
    .get(usize::from(*what))?;
    let value = snapshot::value_from_reply(reply, expected).ok()?;
    Some(match expected {
        datatype::BLOB => hex(&value.raw_bytes()),
        datatype::RID => value
            .raw_bytes()
            .iter()
            .fold(0, |n, b| n << 8 | u32::from(*b))
            .to_string(),
        _ => value.as_i128()?.to_string(),
    })
}

fn blobs(blobs: &[&Vec<u8>]) -> String {
    join(blobs, "/", |b| hex(b))
}

fn traces(data: &[u8]) -> Option<String> {
    let traces = trace::parse_traces(&strict_explore(data)?).ok()?;
    Some(join(traces, ";", |t| {
        format!(
            "{}/{}/{}/{}/{}/{}/{}/{}",
            t.object_id,
            text_hex(&t.name),
            or_dash(t.enabled.map(bit)),
            or_dash(t.permanent.map(bit)),
            or_dash(t.created),
            or_dash(t.buffer_size),
            blobs(&[
                &t.request,
                &t.trigger,
                &t.interpretation,
                &t.client_data,
                &t.result,
                &t.samples
            ]),
            bit(t.completed())
        )
    }))
}

fn measurements(data: &[u8]) -> Option<String> {
    let traces = trace::parse_stored_traces(&strict_explore(data)?).ok()?;
    Some(join(traces, ";", |t| {
        format!(
            "{}/{}/{}/{}/{}/{}/{}",
            t.object_id,
            text_hex(&t.name),
            or_dash(t.activated),
            or_dash(t.saved),
            or_dash(t.sequence_number),
            or_dash(t.buffer_size),
            blobs(&[
                &t.request,
                &t.trigger,
                &t.interpretation,
                &t.result,
                &t.samples
            ])
        )
    }))
}

fn watch(data: &[u8]) -> Option<String> {
    let cursor = &mut Cursor::new(data);
    let offset = cursor.u16be().ok()?.into();
    let message = notification::decode(&mut Cursor::new(cursor.rest())).ok()?;
    let result = BlockWatchResult::from_notification(&message);
    let (rlo, count) = match result.watch_point(offset) {
        Ok(point) => (or_dash(point.rlo.map(bit)), point.executions.to_string()),
        Err(_) => ("end".into(), "end".into()),
    };
    Some(format!(
        "{}/{}/{}/{rlo}/{count}",
        result.sequence_number,
        or_dash(result.enabled.map(bit)),
        hex(&result.data)
    ))
}

fn job_request(data: &[u8]) -> Option<String> {
    let cursor = &mut Cursor::new(data);
    let form = |cursor: &mut Cursor| match cursor.u8() {
        Ok(0) => Some(QualifierForm::Fixed),
        Ok(1) => Some(QualifierForm::Vlq),
        _ => None,
    };
    let path = |cursor: &mut Cursor| {
        let object = cursor.u32be().ok()?;
        let count = cursor.u8().ok()?;
        let address: Result<Vec<u32>, _> = (0..count).map(|_| cursor.u32be()).collect();
        Some((object, address.ok()?))
    };
    let bytes = |cursor: &mut Cursor| Some(raw(cursor)?.to_vec());
    let payload = match cursor.u8().ok()? {
        0 => {
            let form = form(cursor)?;
            let (object, variables) = path(cursor)?;
            cpu_usage::variables_read_payload(object, &variables, form)
        }
        1 => {
            let (object, address) = path(cursor)?;
            message::get_var_substreamed_path(object, &address)
        }
        2 => {
            let (object, address) = path(cursor)?;
            return Some(hex(&message::set_var_substreamed_path(
                object,
                &address,
                cursor.rest(),
            )));
        }
        3 => cpu_usage::limits_read_payload(form(cursor)?),
        4 => {
            let mut job = TraceJob {
                name: text(cursor)?,
                request: bytes(cursor)?,
                trigger: bytes(cursor)?,
                interpretation: bytes(cursor)?,
                buffer_size: cursor.u32be().ok()?,
                ..TraceJob::default()
            };
            let flags = cursor.u8().ok().filter(|flags| *flags <= 3)?;
            if flags & 1 != 0 {
                job.client_data = Some(bytes(cursor)?);
            }
            job.temporary = flags & 2 == 0;
            job.payload().ok()?
        }
        5 => {
            let (session, name) = (cursor.u32be().ok()?, text(cursor)?);
            let (request, trigger) = (raw(cursor)?, raw(cursor)?);
            trace::watch_job_payload(session, &name, request, trigger).ok()?
        }
        6 => {
            let (container, session) = (cursor.u32be().ok()?, cursor.u32be().ok()?);
            let job = cursor.u32be().ok()?;
            trace::watch_subscription_payload(container, session, job, &text(cursor)?)
        }
        _ => return None,
    };
    cursor.is_empty().then(|| hex(&payload))
}

fn object(rid: u32, class_id: u32, class_flags: u32, name: String, number: u32) -> ProgramObject {
    ProgramObject {
        rid,
        class_id,
        class_flags,
        name,
        block_number: Some(number).filter(|n| *n != 0),
        ..ProgramObject::default()
    }
}

fn block_type(data: &[u8]) -> Option<String> {
    let cursor = &mut Cursor::new(data);
    let (class_id, rid) = (cursor.u32be().ok()?, cursor.u32be().ok()?);
    let object = object(rid, class_id, cursor.u32be().ok()?, String::new(), 0);
    let name = or_dash(object.block_type().map(|t| t.name()));
    cursor
        .is_empty()
        .then(|| format!("{name}/{}", bit(object.is_failsafe())))
}

fn find(data: &[u8]) -> Option<String> {
    let cursor = &mut Cursor::new(data);
    let mut objects = Vec::new();
    for _ in 0..cursor.u8().ok()? {
        let (rid, class_id) = (cursor.u32be().ok()?, cursor.u32be().ok()?);
        let name = text(cursor)?;
        objects.push(object(rid, class_id, 0, name, cursor.u32be().ok()?));
    }
    let wanted = match cursor.u8().ok()? {
        0 => BlockType::Db,
        1 => BlockType::Fb,
        2 => BlockType::Fc,
        4 => BlockType::Sfb,
        5 => BlockType::Sfc,
        _ => BlockType::Ob,
    };
    let name;
    let block = if cursor.u8().ok()? == 0 {
        name = text(cursor)?;
        BlockRef::Name(&name)
    } else {
        BlockRef::Number(cursor.u32be().ok()?.try_into().ok()?)
    };
    if !cursor.is_empty() {
        return None;
    }
    find_block(&objects, block, wanted).map(|rid| rid.to_string())
}

/// Retain, accessible, writable and visible of every tag of a small program.
fn tag_flags(data: &[u8]) -> Option<String> {
    let cursor = &mut Cursor::new(data);
    let mut types = Vec::new();
    for _ in 0..cursor.u8().ok()? {
        let relation_id = cursor.u32be().ok()?;
        let tcom_size = cursor.u32be().ok()?;
        let vartypes = typeinfo::decode_vartype_list(cursor).ok()?;
        let names = typeinfo::decode_varname_list(cursor).ok()?;
        types.push(TypeObject {
            relation_id,
            vartypes: vartypes.elements().cloned().collect(),
            names: names
                .elements()
                .map(|name| String::from_utf8_lossy(name).into_owned())
                .collect(),
            tcom_size,
            modification_time: None,
        });
    }
    types.retain(|t| !t.vartypes.is_empty()); // as collect_type_objects
    let mut roots = Vec::new();
    for _ in 0..cursor.u8().ok()? {
        roots.push(browse::Root {
            name: text(cursor)?,
            access_id: cursor.u32be().ok()?,
            type_info_rid: cursor.u32be().ok()?,
        });
    }
    for _ in 0..cursor.u8().ok()? {
        text(cursor)?; // a name to find
    }
    let large = |element| browse::OffsetInfo::of(element).array_element_count > 1000;
    if types.iter().flat_map(|t| &t.vartypes).any(large) {
        return None;
    }
    let tags = browse::build(&roots, &types);
    if tags.len() > 1000 {
        return None;
    }
    Some(join(tags, ";", |tag| {
        let d = tag.declared;
        let flags = [d.retain(), d.accessible(), d.writable(), d.visible()];
        format!(
            "{}/{}",
            text_hex(&tag.name),
            join(flags, "", |f| bit(f).to_string())
        )
    }))
}
