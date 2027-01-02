//! Alarm notifications, following s7commplus-lean `Alarm.lean`
//! (s7commplus `alarm.parse_alarm_notification`).

use crate::DecodeError;
use crate::cursor::Cursor;
use crate::notification::{self, Notification};
use crate::text_library::TextLists;
use crate::tree::{Item, Object, decode_tree};
use alloc::string::String;
use alloc::vec::Vec;

/// The class of an alarm object (s7commplus `Ids.ALARM_DAI_CLASS_RID`).
pub const ALARM_CLASS_ID: u32 = 2681;
const RETURN_VALUE: u8 = 0x81;
/// The language id of alarm texts that hold for every language.
const INVARIANT_LANGUAGE: u32 = 127;

/// Attribute ids of an alarm object.
pub mod attr {
    pub const CPU_ALARM_ID: u32 = 2670;
    pub const ALL_STATES_INFO: u32 = 2671;
    pub const ALARM_DOMAIN: u32 = 2672;
    pub const MESSAGE_TYPE: u32 = 4079;
    pub const SEQUENCE_COUNTER: u32 = 7917;
}

/// The alarm part of a notification.
#[derive(Debug, Clone, PartialEq)]
pub struct AlarmSection {
    pub subscription_id: u32,
    pub reserved: u16,
    /// Each alarm object as its tree items.
    pub objects: Vec<Vec<Item>>,
}

/// A decoded alarm notification.
#[derive(Debug, Clone, PartialEq)]
pub struct AlarmNotification {
    /// The head; its item list is empty.
    pub head: Notification,
    pub alarms: Option<AlarmSection>,
}

impl AlarmNotification {
    /// The subscription id s7commplus reports: the alarm part's when the head's is 0.
    pub fn subscription_id(&self) -> u32 {
        match &self.alarms {
            Some(s) if self.head.subscription_id == 0 => s.subscription_id,
            _ => self.head.subscription_id,
        }
    }

    /// The alarm objects, built from their items.
    pub fn alarm_objects(&self) -> Vec<Object> {
        let Some(section) = &self.alarms else {
            return Vec::new();
        };
        section
            .objects
            .iter()
            .filter_map(|items| Object::from_items(items))
            .filter(|o| o.class_id == ALARM_CLASS_ID)
            .collect()
    }
}

/// Decodes an alarm notification from its opcode.
pub fn decode(cursor: &mut Cursor) -> Result<AlarmNotification, DecodeError> {
    let head = notification::decode(cursor)?;
    if !head.items.is_empty() {
        return Err(cursor.invalid("alarm notification with data-change values"));
    }
    match cursor.peek() {
        None | Some(0) => Ok(AlarmNotification { head, alarms: None }),
        Some(_) => {
            let subscription_id = cursor.u32be()?;
            let reserved = cursor.u16be()?;
            if cursor.u8()? != RETURN_VALUE {
                return Err(cursor.invalid("unsupported alarm return value"));
            }
            let mut objects = Vec::new();
            while cursor.peek() == Some(0xa1) {
                objects.push(decode_tree(cursor)?);
            }
            Ok(AlarmNotification {
                head,
                alarms: Some(AlarmSection {
                    subscription_id,
                    reserved,
                    objects,
                }),
            })
        }
    }
}

/// Alarm subsystem ids (s7commplus `protocol.Ids`).
pub mod alarm_ids {
    pub const NATIVE_THE_ALARM_SUBSYSTEM_RID: u32 = 8;
    pub const SUBSYSTEM_UPDATE_RELEVANT_DAI: u32 = 2667;
    pub const REF_ALARM_DOMAIN: u32 = 2659;
    pub const REF_ITS_ALARM_SUBSYSTEM: u32 = 2660;
    pub const REF_CLASS_RID: u32 = 2662;
    pub const COMING: u32 = 2673;
    pub const GOING: u32 = 2677;
    pub const TEXTS: u32 = 2715;
    pub const HMI_INFO: u32 = 7813;
    pub const REF_ALARM_DOMAIN_FILTER: u32 = 7731;
    pub const REF_SEND_TEXTS: u32 = 8173;
    pub const REF_TEXT_LANGUAGES: u32 = 8181;
    /// Members of the coming and going state structs.
    pub const STATE_TIMESTAMP: u32 = 3475;
    pub const STATE_ASSOCIATED_VALUES: u32 = 3476;
    pub const STATE_ACK_TIMESTAMP: u32 = 3646;
}

const ALARM_SUBSCRIPTION_RELATION_ID: u32 = 0x7fff_c001;
const ALARM_REFERENCE_RELATION_ID: u32 = 0x5101_0001;

/// The CreateObject payload of an alarm subscription. `texts_and_domain_filter`
/// false leaves out the domain filter and the text attributes, which an S7-1200
/// refuses; `languages` and `domains` must then be `None`.
pub fn alarm_subscription_request(
    container_id: u32,
    languages: Option<&[u32]>,
    domains: Option<&[u16]>,
    credit_limit: i16,
    texts_and_domain_filter: bool,
) -> Result<Vec<u8>, crate::subscription::InvalidArgument> {
    use crate::message::ids;
    use crate::pvalue::datatype;
    use crate::subscription::{InvalidArgument, attribute, element, scalar, sub_ids, wstring};
    use crate::vlq;
    if !(-1..=255).contains(&credit_limit) {
        return Err(InvalidArgument(
            "credit_limit must be -1 or between 0 and 255",
        ));
    }
    if !texts_and_domain_filter && (languages.is_some() || domains.is_some()) {
        return Err(InvalidArgument(
            "this PLC refuses the alarm domain filter and text languages; pass None for both",
        ));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&container_id.to_be_bytes());
    out.extend_from_slice(&[0x00, datatype::UDINT, 0x00]);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.push(element::START_OF_OBJECT);
    out.extend_from_slice(&ALARM_SUBSCRIPTION_RELATION_ID.to_be_bytes());
    vlq::put_u32(&mut out, sub_ids::CLASS_SUBSCRIPTION);
    vlq::put_u32(&mut out, 0);
    vlq::put_u32(&mut out, 0);
    wstring(
        &mut out,
        ids::OBJECT_VARIABLE_TYPE_NAME,
        &alloc::format!("Subscription_{ALARM_SUBSCRIPTION_RELATION_ID}"),
    );
    scalar(&mut out, sub_ids::FUNCTION_CLASS_ID, datatype::USINT, &[2]);
    scalar(&mut out, sub_ids::MISSED_SENDINGS, datatype::UINT, &[0, 0]);
    scalar(&mut out, sub_ids::SUBSYSTEM_ERROR, datatype::LINT, &[0]);
    scalar(&mut out, sub_ids::ROUTE_MODE, datatype::USINT, &[2]);
    scalar(&mut out, sub_ids::ACTIVE, datatype::BOOL, &[1]);
    attribute(&mut out, sub_ids::REFERENCE_LIST);
    crate::message::put_udint_array(&mut out, &[0x8001_0000, 0, 0]);
    scalar(&mut out, sub_ids::CYCLE_TIME, datatype::UDINT, &[0]);
    scalar(&mut out, sub_ids::DELAY_TIME, datatype::UDINT, &[0]);
    scalar(&mut out, sub_ids::DISABLED, datatype::USINT, &[0]);
    scalar(&mut out, sub_ids::COUNT, datatype::USINT, &[0]);
    scalar(
        &mut out,
        sub_ids::CREDIT_LIMIT,
        datatype::INT,
        &credit_limit.to_be_bytes(),
    );
    scalar(&mut out, sub_ids::TICKS, datatype::UINT, &[0xff, 0xff]);

    out.push(element::START_OF_OBJECT);
    out.extend_from_slice(&ALARM_REFERENCE_RELATION_ID.to_be_bytes());
    vlq::put_u32(&mut out, alarm_ids::REF_CLASS_RID);
    vlq::put_u32(&mut out, 0);
    vlq::put_u32(&mut out, 0);
    wstring(
        &mut out,
        ids::OBJECT_VARIABLE_TYPE_NAME,
        "S7pDriver_Alarming",
    );
    scalar(
        &mut out,
        sub_ids::REFERENCE_TRIGGER_MODE,
        datatype::USINT,
        &[3],
    );
    attribute(&mut out, alarm_ids::REF_ALARM_DOMAIN);
    uint_array(&mut out, &[0; 10], 0x10);
    if texts_and_domain_filter {
        attribute(&mut out, alarm_ids::REF_ALARM_DOMAIN_FILTER);
        uint_array(&mut out, domains.unwrap_or(&[0xffff]), 0x20);
        attribute(&mut out, alarm_ids::REF_TEXT_LANGUAGES);
        crate::message::put_udint_array(&mut out, languages.unwrap_or(&[]));
        scalar(&mut out, alarm_ids::REF_SEND_TEXTS, datatype::BOOL, &[1]);
    }
    out.push(element::RELATION);
    vlq::put_u32(&mut out, alarm_ids::REF_ITS_ALARM_SUBSYSTEM);
    out.extend_from_slice(&alarm_ids::NATIVE_THE_ALARM_SUBSYSTEM_RID.to_be_bytes());
    out.extend_from_slice(&[element::TERMINATING_OBJECT, element::TERMINATING_OBJECT]);
    out.extend_from_slice(&0u32.to_be_bytes());
    Ok(out)
}

fn uint_array(out: &mut Vec<u8>, values: &[u16], flags: u8) {
    out.extend_from_slice(&[flags, crate::pvalue::datatype::UINT]);
    crate::vlq::put_u32(out, values.len() as u32);
    for v in values {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// The EXPLORE payload that reads the current alarm state (five fill bytes).
pub fn alarm_explore_payload() -> Vec<u8> {
    use crate::message::ids;
    let attributes = [
        attr::CPU_ALARM_ID,
        attr::ALL_STATES_INFO,
        attr::ALARM_DOMAIN,
        alarm_ids::COMING,
        alarm_ids::GOING,
        attr::MESSAGE_TYPE,
        alarm_ids::HMI_INFO,
        ids::OBJECT_VARIABLE_TYPE_NAME,
        attr::SEQUENCE_COUNTER,
        alarm_ids::TEXTS,
    ];
    let mut out = Vec::new();
    out.extend_from_slice(&alarm_ids::NATIVE_THE_ALARM_SUBSYSTEM_RID.to_be_bytes());
    crate::vlq::put_u32(&mut out, alarm_ids::SUBSYSTEM_UPDATE_RELEVANT_DAI);
    out.extend_from_slice(&[1, 1, 0, 0]);
    crate::vlq::put_u32(&mut out, attributes.len() as u32);
    for a in attributes {
        crate::vlq::put_u32(&mut out, a);
    }
    out.extend_from_slice(&[0, 0, 0, 0, 0]);
    out
}

/// Whether an alarm is coming or going.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmState {
    Coming,
    Going,
    Unknown,
}

/// An alarm's texts in one language.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AlarmText {
    pub language_id: u32,
    pub info_text: String,
    pub alarm_text: String,
    /// Additional texts 1 to 9.
    pub additional_texts: Vec<String>,
}

/// The state of one PLC alarm (s7commplus `alarm.Alarm`).
#[derive(Debug, Clone, PartialEq)]
pub struct Alarm {
    pub cpu_alarm_id: u64,
    pub all_states_info: u64,
    pub domain: u64,
    pub message_type: u64,
    pub sequence_counter: u64,
    pub name: String,
    pub state: AlarmState,
    pub timestamp: Option<u64>,
    pub acknowledge_timestamp: Option<u64>,
    pub hmi_info: Vec<u8>,
    /// Each associated value's softdatatype and bytes.
    pub associated_values: Vec<(u32, Vec<u8>)>,
    /// Texts by language id.
    pub texts: alloc::collections::BTreeMap<u32, AlarmText>,
}

fn int_of(object: &Object, id: u32) -> u64 {
    object
        .scalar(id)
        .and_then(|v| v.as_i128())
        .map(|v| v as u64)
        .unwrap_or(0)
}

fn blob_of(value: &crate::pvalue::PValue) -> Option<(u32, Vec<u8>)> {
    use crate::pvalue::PValue;
    match value {
        PValue::Blob { root, data } | PValue::TypedBlob { root, data, .. } => {
            Some((*root, data.clone()))
        }
        _ => None,
    }
}

/// The state attribute of an alarm object: Coming when the object has one, else Going;
/// a NULL value, or neither, is no state (s7commplus `_alarm_from_object`).
fn state_of(object: &Object) -> (Option<&crate::tree::Attr>, AlarmState) {
    use crate::tree::{Attr, Value};
    let (attr, state) = match object.attribute(alarm_ids::COMING) {
        Some(a) => (Some(a), AlarmState::Coming),
        None => (object.attribute(alarm_ids::GOING), AlarmState::Going),
    };
    match attr {
        None | Some(Attr::Value(Value::Scalar(crate::pvalue::PValue::Null))) => {
            (None, AlarmState::Unknown)
        }
        Some(a) => (Some(a), state),
    }
}

/// The value of the last member `key` of a struct attribute.
fn member(members: &[(u32, crate::tree::Attr)], key: u32) -> Option<&crate::tree::Attr> {
    members
        .iter()
        .rev()
        .find(|(k, _)| *k == key)
        .map(|(_, a)| a)
}

/// A language and its texts by text id.
type LanguageTexts = (u32, Vec<(u32, Vec<u8>)>);

/// The BLOB texts of an alarm, keyed by `language << 16 | text id` in a sparse array or a
/// struct: per language (in the order the languages first appear) its texts by id, a key
/// sent twice keeping its first place and its last value, as Python's `dict` does.
fn text_entries(object: &Object) -> Vec<LanguageTexts> {
    use crate::tree::{Attr, Value};
    let entries: Vec<(u32, Option<&crate::pvalue::PValue>)> =
        match object.attribute(alarm_ids::TEXTS) {
            Some(Attr::Value(Value::Sparse { entries, .. })) => {
                entries.iter().map(|(k, v)| (*k, Some(v))).collect()
            }
            Some(Attr::Struct(_, members)) => members
                .iter()
                .map(|(k, v)| (*k, v.value().and_then(Value::scalar)))
                .collect(),
            _ => Vec::new(),
        };
    let mut unique: Vec<(u32, Option<&crate::pvalue::PValue>)> = Vec::new();
    for (key, value) in entries {
        match unique.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 = value,
            None => unique.push((key, value)),
        }
    }
    let mut languages: Vec<LanguageTexts> = Vec::new();
    for (key, value) in unique {
        let Some((_, data)) = value.and_then(blob_of) else {
            continue;
        };
        let (language, text_id) = (key >> 16, key & 0xffff);
        match languages.iter_mut().find(|(l, _)| *l == language) {
            Some((_, texts)) => texts.push((text_id, data)),
            None => languages.push((language, alloc::vec![(text_id, data)])),
        }
    }
    languages
}

/// An alarm object as s7commplus `_alarm_from_object` reads it, with the name and the
/// texts as the bytes the PLC sent and the integers unconverted (s7commplus-lean
/// `alarmRecord`): `None` when one of the five integer fields is not an integer, which
/// `int()` refuses. `name` is `None` when attribute 233 holds a value that is not a
/// string.
#[derive(Debug, Clone, PartialEq)]
pub struct AlarmRecord {
    pub cpu_alarm_id: i128,
    pub all_states_info: i128,
    pub domain: i128,
    pub message_type: i128,
    pub sequence_counter: i128,
    pub name: Option<Vec<u8>>,
    pub state: AlarmState,
    pub timestamp: Option<i128>,
    pub acknowledge_timestamp: Option<i128>,
    pub hmi_info: Vec<u8>,
    pub associated_values: Vec<Vec<u8>>,
    /// Per language, in the order they first appear: texts 1 (info) to 11, each empty
    /// when absent.
    pub texts: Vec<(u32, Vec<Vec<u8>>)>,
}

/// See [`AlarmRecord`].
pub fn alarm_record(object: &Object) -> Option<AlarmRecord> {
    use crate::pvalue::PValue;
    use crate::tree::{Attr, Value};
    let int = |value: &Value| value.scalar().and_then(PValue::as_i128);
    let field = |id: u32| match object.attribute(id) {
        None => Some(0),
        Some(Attr::Value(value)) => int(value),
        Some(Attr::Struct(..)) => None,
    };
    let (state_attr, state) = state_of(object);
    let members: &[(u32, Attr)] = match state_attr {
        Some(Attr::Struct(_, members)) => members,
        _ => &[],
    };
    let member_int = |key: u32| member(members, key).and_then(Attr::value).and_then(int);
    let associated_values = match member(members, alarm_ids::STATE_ASSOCIATED_VALUES) {
        Some(Attr::Value(Value::BlobArray(values))) => {
            values.iter().filter_map(blob_of).map(|(_, d)| d).collect()
        }
        _ => Vec::new(),
    };
    let name = match object.attribute(crate::message::ids::OBJECT_VARIABLE_TYPE_NAME) {
        None => Some(Vec::new()),
        Some(Attr::Value(Value::Scalar(PValue::WString(text)))) => Some(text.clone()),
        Some(_) => None,
    };
    Some(AlarmRecord {
        cpu_alarm_id: field(attr::CPU_ALARM_ID)?,
        all_states_info: field(attr::ALL_STATES_INFO)?,
        domain: field(attr::ALARM_DOMAIN)?,
        message_type: field(attr::MESSAGE_TYPE)?,
        sequence_counter: field(attr::SEQUENCE_COUNTER)?,
        name,
        state,
        timestamp: member_int(alarm_ids::STATE_TIMESTAMP),
        acknowledge_timestamp: member_int(alarm_ids::STATE_ACK_TIMESTAMP),
        hmi_info: object
            .scalar(alarm_ids::HMI_INFO)
            .and_then(blob_of)
            .map(|(_, d)| d)
            .unwrap_or_default(),
        associated_values,
        texts: text_entries(object)
            .into_iter()
            .map(|(language, texts)| {
                let text = |id: u32| {
                    texts
                        .iter()
                        .find(|(i, _)| *i == id)
                        .map_or_else(Vec::new, |(_, t)| t.clone())
                };
                (language, (1..12).map(text).collect())
            })
            .collect(),
    })
}

impl Alarm {
    /// Builds an alarm from its object; `languages` keeps only those texts.
    pub fn from_object(object: &Object, languages: Option<&[u32]>) -> Alarm {
        Alarm::from_object_with(object, languages, None)
    }

    /// [`from_object`](Self::from_object) that also fills in the texts of text lists.
    pub fn from_object_with(
        object: &Object,
        languages: Option<&[u32]>,
        lists: Option<&TextLists>,
    ) -> Alarm {
        use crate::tree::{Attr, Value};
        let (state_attr, state) = state_of(object);
        let mut timestamp = None;
        let mut acknowledge_timestamp = None;
        let mut associated_values = Vec::new();
        if let Some(Attr::Struct(_, members)) = state_attr {
            let int = |key| {
                member(members, key)
                    .and_then(Attr::value)
                    .and_then(Value::scalar)
                    .and_then(|v| v.as_i128())
                    .map(|v| v as u64)
            };
            timestamp = int(alarm_ids::STATE_TIMESTAMP);
            acknowledge_timestamp = int(alarm_ids::STATE_ACK_TIMESTAMP);
            if let Some(Attr::Value(Value::BlobArray(values))) =
                member(members, alarm_ids::STATE_ASSOCIATED_VALUES)
            {
                associated_values = values.iter().filter_map(blob_of).collect();
            }
        }
        let hmi_info = object
            .scalar(alarm_ids::HMI_INFO)
            .and_then(blob_of)
            .map(|(_, d)| d)
            .unwrap_or_default();
        let name = match object.scalar(crate::message::ids::OBJECT_VARIABLE_TYPE_NAME) {
            Some(crate::pvalue::PValue::WString(text)) => {
                String::from_utf8_lossy(text).into_owned()
            }
            _ => String::new(),
        };
        let mut texts = text_entries(object);
        if let Some(lists) = lists {
            translate_invariant(&mut texts, &lists.languages);
        }
        let texts = texts
            .into_iter()
            .filter(|(language, _)| languages.is_none_or(|l| l.contains(language)))
            .map(|(language, by_id)| {
                let take = |id: u32| {
                    by_id
                        .iter()
                        .find(|(i, _)| *i == id)
                        .map_or_else(String::new, |(_, data)| {
                            crate::alarm_text::fill(
                                &String::from_utf8_lossy(data),
                                &associated_values,
                                lists,
                                language,
                            )
                        })
                };
                let text = AlarmText {
                    language_id: language,
                    info_text: take(1),
                    alarm_text: take(2),
                    additional_texts: (3..12).map(take).collect(),
                };
                (language, text)
            })
            .collect();
        Alarm {
            cpu_alarm_id: int_of(object, attr::CPU_ALARM_ID),
            all_states_info: int_of(object, attr::ALL_STATES_INFO),
            domain: int_of(object, attr::ALARM_DOMAIN),
            message_type: int_of(object, attr::MESSAGE_TYPE),
            sequence_counter: int_of(object, attr::SEQUENCE_COUNTER),
            name,
            state,
            timestamp,
            acknowledge_timestamp,
            hmi_info,
            associated_values,
            texts,
        }
    }
}

impl AlarmNotification {
    /// The notification's alarms.
    pub fn alarms(&self, languages: Option<&[u32]>) -> Vec<Alarm> {
        self.alarms_with(languages, None)
    }

    /// [`alarms`](Self::alarms) that also fills in the texts of text lists.
    pub fn alarms_with(&self, languages: Option<&[u32]>, lists: Option<&TextLists>) -> Vec<Alarm> {
        self.alarm_objects()
            .iter()
            .map(|o| Alarm::from_object_with(o, languages, lists))
            .collect()
    }
}

/// The alarms of an alarm-subsystem EXPLORE reply payload.
pub fn alarms_from_explore(
    payload: &[u8],
    languages: Option<&[u32]>,
) -> Result<Vec<Alarm>, DecodeError> {
    alarms_from_explore_with(payload, languages, None)
}

/// [`alarms_from_explore`] that also fills in the texts of text lists.
pub fn alarms_from_explore_with(
    payload: &[u8],
    languages: Option<&[u32]>,
    lists: Option<&TextLists>,
) -> Result<Vec<Alarm>, DecodeError> {
    let mut alarms = Vec::new();
    for items in crate::message::explore_trees(payload)? {
        let Some(object) = Object::from_items(&items) else {
            return Err(DecodeError::Invalid {
                offset: 0,
                what: "unterminated alarm object",
            });
        };
        let mut all = Vec::new();
        object.walk(&mut all);
        alarms.extend(
            all.into_iter()
                .filter(|o| o.class_id == ALARM_CLASS_ID)
                .map(|o| Alarm::from_object_with(o, languages, lists)),
        );
    }
    Ok(alarms)
}

/// Replaces the tokens of an alarm text, such as `@1%5.2f@`, by the associated values they
/// name (each with its softdatatype), leaving a token whose value is missing or does not fit
/// as it is. [`Client::read_alarms_with`](crate::client::Client::read_alarms_with) also fills
/// in the texts of text lists.
pub fn interpolate(text: &str, values: &[(u32, Vec<u8>)]) -> String {
    interpolate_with(text, values, None, 0)
}

/// [`interpolate`] that also replaces the tokens that name a text list, such as
/// `@1%t#280K@`, by its text in a language.
pub fn interpolate_with(
    text: &str,
    values: &[(u32, Vec<u8>)],
    lists: Option<&TextLists>,
    language_id: u32,
) -> String {
    crate::alarm_text::fill(text, values, lists, language_id)
}

/// What an alarm tells a display, decoded from [`Alarm::hmi_info`]. The fields after
/// `priority` are `None` when the PLC sends an older layout without them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlarmHmiInfo {
    /// The layout: 256 up to the priority, 258 and more with every field.
    pub syntax_id: u16,
    pub version: u16,
    /// The number TIA Portal gives the alarm.
    pub client_alarm_id: u32,
    pub priority: u8,
    /// The id of its [`AlarmClass`](crate::text_library::AlarmClass), e.g. 34 for "No
    /// Acknowledgement".
    pub alarm_class: Option<u16>,
    /// The kind of producer, e.g. 5 for a motion control alarm.
    pub producer: Option<u8>,
    /// Its acknowledgement group.
    pub group_id: Option<u8>,
    /// Of unknown meaning.
    pub flags: Option<u8>,
}

impl AlarmHmiInfo {
    /// `None` when the bytes are cut short or have an unknown layout.
    pub fn parse(data: &[u8]) -> Option<AlarmHmiInfo> {
        let mut cursor = Cursor::new(data);
        let info = AlarmHmiInfo {
            syntax_id: cursor.u16be().ok().filter(|syntax| *syntax >= 256)?,
            version: cursor.u16be().ok()?,
            client_alarm_id: cursor.u32be().ok()?,
            priority: cursor.u8().ok()?,
            alarm_class: None,
            producer: None,
            group_id: None,
            flags: None,
        };
        if info.syntax_id < 258 {
            return Some(info);
        }
        cursor.skip(3).ok()?;
        Some(AlarmHmiInfo {
            alarm_class: Some(cursor.u16be().ok()?),
            producer: Some(cursor.u8().ok()?),
            group_id: Some(cursor.u8().ok()?),
            flags: Some(cursor.u8().ok()?),
            ..info
        })
    }
}

impl Alarm {
    /// What the alarm tells a display; `None` when `hmi_info` has an unknown layout.
    pub fn hmi(&self) -> Option<AlarmHmiInfo> {
        AlarmHmiInfo::parse(&self.hmi_info)
    }
}

/// Adds the texts for every language, which only text lists translate, once for each project
/// language without texts of its own.
fn translate_invariant(texts: &mut Vec<LanguageTexts>, languages: &[u32]) {
    let Some((_, invariant)) = texts.iter().find(|(l, _)| *l == INVARIANT_LANGUAGE) else {
        return;
    };
    let invariant = invariant.clone();
    for language in languages {
        if !texts.iter().any(|(l, _)| l == language) {
            texts.push((*language, invariant.clone()));
        }
    }
}
