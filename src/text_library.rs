//! The text lists, project languages, configured alarm texts and alarm classes a PLC holds,
//! from EXPLORE replies. s7commplus `text_library.py` and `alarm.py` describe the layouts and
//! say on which CPUs they were seen.

use crate::DecodeError;
use crate::alarm::AlarmText;
use crate::explored::{self, element_text, invalid, python_int};
use crate::message::ids;
use crate::tree::{Item, Object, Value};
use alloc::string::String;
use alloc::vec::Vec;

/// The text container object, which has the project languages.
pub const NATIVE_THE_TEXT_CONTAINER_RID: u32 = 114;
/// TextContainer.Languages.
pub const TEXT_CONTAINER_LANGUAGES: u32 = 2717;
/// The configured alarm texts: this plus the LCID.
pub const ALARM_TEXTS_BASE: u32 = 0x8a36_0000;
/// The text lists: this plus the LCID, or 0 for the texts of no language.
pub const TEXT_LISTS_BASE: u32 = 0x8a37_0000;
/// The object of the system diagnostics, which names its text lists in [`TEXT_LIST_NAMES`].
pub const SYSTEM_DIAGNOSTICS_RID: u32 = 0x8a7e_0000;
pub const TEXT_LIST_NAMES: u32 = 3613;
/// A block's sparse array of XML documents, of which one lists alarm classes.
pub const BLOCK_ALARM_DESCRIPTION: u32 = 7853;

const LANGUAGE_TEXTS_BASE: u32 = 0x8a38_0000;
const LIBRARY_OFFSETS: u32 = 608;
const LIBRARY_STRINGS: u32 = 609;
const LIBRARY_VERSION: u32 = 2;
const TABLE_HEADER_SIZE: u32 = 16;
const LAST_ADDITIONAL_TEXT: u32 = 10;

/// The numbers TIA Portal gives the text lists of ProDiag supervisions. Source:
/// dotnetprojects/S7CommPlusDriver, S7CommPlusTextLists.cs.
pub const PRODIAG_TEXT_LISTS: [(&str, u16); 4] = [
    ("SYSTEM_Global_ProDiag_SupervisionCategories", 0x8200),
    ("SYSTEM_Global_ProDiag_SupervisionSubCategories1", 0x8201),
    ("SYSTEM_Global_ProDiag_SupervisionSubCategories2", 0x8202),
    ("SYSTEM_Global_ProDiag_SupervisionTypes", 0x8203),
];

/// A text list of the PLC in one language.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextList {
    /// The number alarm texts use as `%t#<number>K`.
    pub number: u16,
    /// The Windows LCID of the texts, 0 for texts of no language.
    pub language_id: u32,
    /// Each value and its text, in the PLC's order.
    pub texts: Vec<(u16, String)>,
}

/// The text lists of a PLC.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextLists {
    /// The LCIDs of the project languages.
    pub languages: Vec<u32>,
    pub lists: Vec<TextList>,
    /// The numbers of the lists with a known name. The PLC names only its system diagnostics
    /// lists; add the names of your own lists to have `%t#<name>` filled in.
    pub names: Vec<(String, u16)>,
}

impl TextLists {
    /// The text of `value` in the list with a number. A text missing in the language is looked
    /// up in the list of no language.
    pub fn find(&self, number: u16, value: u64, language_id: u32) -> Option<&str> {
        [language_id, 0].into_iter().find_map(|language| {
            self.lists
                .iter()
                .find(|l| l.number == number && l.language_id == language)?
                .texts
                .iter()
                .find(|(v, _)| u64::from(*v) == value)
                .map(|(_, text)| text.as_str())
        })
    }

    /// [`find`](Self::find) for a list with a name.
    pub fn find_named(&self, name: &str, value: u64, language_id: u32) -> Option<&str> {
        let (_, number) = self.names.iter().find(|(n, _)| n == name)?;
        self.find(*number, value, language_id)
    }
}

/// An alarm the PLC can raise, with its texts in one language.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfiguredAlarm {
    /// As [`Alarm::cpu_alarm_id`](crate::alarm::Alarm::cpu_alarm_id).
    pub cpu_alarm_id: u64,
    pub texts: AlarmText,
}

/// An alarm class of the TIA project.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AlarmClass {
    /// The id alarms use for it
    /// ([`AlarmHmiInfo::alarm_class`](crate::alarm::AlarmHmiInfo::alarm_class)).
    pub id: i64,
    pub name: String,
    /// `None` when the PLC does not say.
    pub priority: Option<i64>,
    /// Whether its alarms must be acknowledged; `None` when the PLC does not say.
    pub acknowledge: Option<bool>,
    /// The display name by LCID.
    pub display_names: Vec<(u32, String)>,
    /// The short name by LCID.
    pub short_names: Vec<(u32, String)>,
}

/// Sets the value of a key, which keeps its place when it has one.
fn set<K: PartialEq, V>(entries: &mut Vec<(K, V)>, key: K, value: V) {
    match entries.iter_mut().find(|(k, _)| *k == key) {
        Some(entry) => entry.1 = value,
        None => entries.push((key, value)),
    }
}

fn u32le(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// The index tables and texts of a text library object.
struct Library<'a> {
    /// Each table, and how many of its bytes indexes may still use. Indexes that do not
    /// overlap fit in their table, so a reply cannot ask for more work.
    tables: Vec<(&'a [u8], usize)>,
    texts: &'a [u8],
}

impl<'a> Library<'a> {
    fn of(object: &'a Object, tables: usize) -> Result<Library<'a>, DecodeError> {
        let found: Vec<(&[u8], usize)> =
            match object.attribute(LIBRARY_OFFSETS).and_then(|a| a.value()) {
                Some(Value::BlobArray(values)) => values
                    .iter()
                    .filter_map(explored::blob_data)
                    .map(|t| (t, t.len()))
                    .collect(),
                _ => Vec::new(),
            };
        let texts = explored::blob(object, LIBRARY_STRINGS)
            .filter(|_| found.len() == tables)
            .ok_or(invalid("the text library has no index tables and texts"))?;
        let sized = |data: &[u8], at: usize| {
            u32le(data, 0) == Some(LIBRARY_VERSION)
                && u32le(data, at).is_some_and(|size| size as usize == data.len())
        };
        if !sized(texts, 4) || !found.iter().all(|(table, _)| sized(table, 12)) {
            return Err(invalid("unknown text library layout"));
        }
        Ok(Library {
            tables: found,
            texts,
        })
    }

    /// The records of the index at `offset` of a table: a key of `key_size` bytes and an
    /// offset each.
    fn records(
        &mut self,
        table: usize,
        offset: u32,
        key_size: usize,
    ) -> Result<Vec<(u32, u32)>, DecodeError> {
        let misfit = invalid("a text library index does not fit in its table");
        let (data, left) = &mut self.tables[table];
        let start = offset as usize;
        let count = u32le(data, start).ok_or(misfit)? as usize;
        let size = count.checked_mul(key_size + 4).ok_or(misfit)?;
        let rest = data[start + 4..].get(..size).ok_or(misfit)?;
        *left = left.checked_sub(4 + size).ok_or(misfit)?;
        Ok(rest
            .chunks_exact(key_size + 4)
            .map(|record| {
                let key = record[..key_size]
                    .iter()
                    .rev()
                    .fold(0, |key, b| key << 8 | u32::from(*b));
                (key, u32le(record, key_size).unwrap_or(0))
            })
            .collect())
    }

    fn text(&self, offset: u32) -> Result<String, DecodeError> {
        let rest = self.texts.get(offset as usize..).unwrap_or_default();
        let length = match rest {
            [a, b, ..] => usize::from(u16::from_le_bytes([*a, *b])),
            _ => return Err(invalid("a text outside the text library")),
        };
        let text = rest
            .get(2..2 + length)
            .ok_or(invalid("a text outside the text library"))?;
        Ok(String::from_utf8_lossy(text).into_owned())
    }
}

/// The text lists of one language (0: no language) in a reply of [`TEXT_LISTS_BASE`].
pub fn parse_text_lists(
    trees: &[Vec<Item>],
    language_id: u32,
) -> Result<Vec<TextList>, DecodeError> {
    let object = explored::object(trees, TEXT_LISTS_BASE.wrapping_add(language_id))?;
    let mut library = Library::of(&object, 2)?;
    let mut lists = Vec::new();
    for (number, offset) in library.records(0, TABLE_HEADER_SIZE, 2)? {
        // By value: a list can hold 65536 texts.
        let mut places = alloc::collections::BTreeMap::new();
        let mut texts: Vec<(u16, String)> = Vec::new();
        for (value, offset) in library.records(1, offset, 2)? {
            let text = library.text(offset)?;
            match places.get(&value) {
                Some(&at) => texts[at] = (value as u16, text),
                None => {
                    places.insert(value, texts.len());
                    texts.push((value as u16, text));
                }
            }
        }
        lists.push(TextList {
            number: number as u16,
            language_id,
            texts,
        });
    }
    Ok(lists)
}

/// The configured alarms of one language in a reply of [`ALARM_TEXTS_BASE`].
pub fn parse_alarm_texts(
    trees: &[Vec<Item>],
    language_id: u32,
) -> Result<Vec<ConfiguredAlarm>, DecodeError> {
    let object = explored::object(trees, ALARM_TEXTS_BASE.wrapping_add(language_id))?;
    let mut library = Library::of(&object, 3)?;
    let mut places = alloc::collections::BTreeMap::new();
    let mut alarms: Vec<ConfiguredAlarm> = Vec::new();
    for (block, offset) in library.records(0, TABLE_HEADER_SIZE, 4)? {
        for (number, offset) in library.records(1, offset, 2)? {
            let mut texts = AlarmText {
                language_id,
                additional_texts: alloc::vec![String::new(); 9],
                ..AlarmText::default()
            };
            for (kind, offset) in library.records(2, offset, 1)? {
                if kind > LAST_ADDITIONAL_TEXT {
                    continue; // 255 is no text but a number of unknown meaning
                }
                let text = library.text(offset)?;
                match kind {
                    0 => texts.info_text = text,
                    1 => texts.alarm_text = text,
                    _ => texts.additional_texts[kind as usize - 2] = text,
                }
            }
            let cpu_alarm_id = u64::from(block) << 32 | u64::from(number) << 16;
            let alarm = ConfiguredAlarm {
                cpu_alarm_id,
                texts,
            };
            match places.get(&cpu_alarm_id) {
                Some(&at) => alarms[at] = alarm,
                None => {
                    places.insert(cpu_alarm_id, alarms.len());
                    alarms.push(alarm);
                }
            }
        }
    }
    Ok(alarms)
}

/// The LCIDs of the project languages in a reply of [`NATIVE_THE_TEXT_CONTAINER_RID`].
pub fn parse_languages(trees: &[Vec<Item>]) -> Result<Vec<u32>, DecodeError> {
    let container = explored::object(trees, NATIVE_THE_TEXT_CONTAINER_RID)?;
    let mut found = Vec::new();
    match container
        .attribute(TEXT_CONTAINER_LANGUAGES)
        .and_then(|a| a.value())
    {
        Some(Value::Scalar(value)) => found.extend(value.as_i128()),
        Some(Value::Array { datatype, elements }) => {
            let mut cursor = crate::cursor::Cursor::new(elements);
            while !cursor.is_empty() {
                found.extend(crate::pvalue::decode_body(*datatype, &mut cursor)?.as_i128());
            }
        }
        _ => {}
    }
    found.extend(
        container
            .children
            .iter()
            .filter(|c| c.relation_id & 0xffff_0000 == LANGUAGE_TEXTS_BASE)
            .map(|c| i128::from(c.relation_id & 0xffff)),
    );
    let mut languages = Vec::new();
    for language in found.into_iter().filter_map(|l| u32::try_from(l).ok()) {
        if language != 0 && !languages.contains(&language) {
            languages.push(language);
        }
    }
    Ok(languages)
}

/// The names and numbers of text lists in a reply of [`SYSTEM_DIAGNOSTICS_RID`].
pub fn parse_text_list_names(trees: &[Vec<Item>]) -> Result<Vec<(String, u16)>, DecodeError> {
    let object = explored::object(trees, SYSTEM_DIAGNOSTICS_RID)?;
    let data = explored::blob(&object, TEXT_LIST_NAMES).unwrap_or_default();
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let misfit = invalid("the text list names do not fit in their bytes");
    let (count, rest) = data.split_first_chunk::<4>().ok_or(misfit)?;
    let size = (u32::from_be_bytes(*count) as usize)
        .checked_mul(4)
        .ok_or(misfit)?;
    let (entries, names) = rest.split_at_checked(size).ok_or(misfit)?;
    let mut found = Vec::new();
    for entry in entries.as_chunks::<4>().0 {
        let offset = usize::from(u16::from_be_bytes([entry[2], entry[3]]));
        let name = names.get(offset..).ok_or(misfit)?;
        let end = name.iter().position(|b| *b == 0).ok_or(misfit)?;
        let name = String::from_utf8_lossy(&name[..end]).into_owned();
        set(&mut found, name, u16::from_be_bytes([entry[0], entry[1]]));
    }
    Ok(found)
}

#[cfg(feature = "std")]
impl TextLists {
    /// Lists of the languages, with the ProDiag names only.
    pub(crate) fn empty(languages: Vec<u32>) -> TextLists {
        TextLists {
            languages,
            lists: Vec::new(),
            names: PRODIAG_TEXT_LISTS
                .iter()
                .map(|(name, number)| (String::from(*name), *number))
                .collect(),
        }
    }

    pub(crate) fn add_names(&mut self, names: Vec<(String, u16)>) {
        for (name, number) in names {
            set(&mut self.names, name, number);
        }
    }
}

fn alarm_class(element: roxmltree::Node) -> Option<AlarmClass> {
    let mut class = AlarmClass {
        id: python_int(element.attribute("Id")?)?,
        name: String::from(element.attribute("Name").unwrap_or_default()),
        acknowledge: element
            .attribute("Ack")
            .map(|a| a.eq_ignore_ascii_case("true") || a == "1"),
        ..AlarmClass::default()
    };
    if let Some(priority) = element.attribute("Prio") {
        class.priority = Some(python_int(priority)?);
    }
    for child in element.children() {
        let names = if explored::named(&child, "DisplayName") {
            &mut class.display_names
        } else if explored::named(&child, "ShortName") {
            &mut class.short_names
        } else {
            continue;
        };
        let language = python_int(child.attribute("LCID").unwrap_or("0"))?;
        set(names, u32::try_from(language).ok()?, element_text(child));
    }
    Some(class)
}

/// The alarm classes, by id, in a reply of the PLC program: the two that every project has and
/// those the blocks use, which are all a PLC lists.
pub fn parse_alarm_classes(trees: &[Vec<Item>]) -> Result<Vec<AlarmClass>, DecodeError> {
    let program = explored::object(trees, ids::THE_PLC_PROGRAM)?;
    let standard = |id, name: &str, acknowledge| AlarmClass {
        id,
        name: String::from(name),
        priority: Some(0),
        acknowledge: Some(acknowledge),
        ..AlarmClass::default()
    };
    let mut classes = alloc::collections::BTreeMap::from([
        (33, standard(33, "Acknowledgement", true)),
        (34, standard(34, "No Acknowledgement", false)),
    ]);
    let mut objects = Vec::new();
    program.walk(&mut objects);
    for object in objects {
        for document in explored::sparse_blobs(object, BLOCK_ALARM_DESCRIPTION) {
            const LIST: &[u8] = b"<AlarmClassList";
            if !document.windows(LIST.len()).any(|w| w == LIST) {
                continue;
            }
            let not_xml = invalid("the alarm classes of a block are not XML");
            let text = core::str::from_utf8(document).map_err(|_| not_xml)?;
            let parsed = roxmltree::Document::parse(text).map_err(|_| not_xml)?;
            for element in parsed.root_element().children() {
                if !explored::named(&element, "AlarmClass") {
                    continue;
                }
                let mut class =
                    alarm_class(element).ok_or(invalid("malformed alarm class of a block"))?;
                // Of a class listed twice the last one counts, with the names of both.
                if let Some(seen) = classes.remove(&class.id) {
                    let (mut display, mut short) = (seen.display_names, seen.short_names);
                    for (language, name) in class.display_names {
                        set(&mut display, language, name);
                    }
                    for (language, name) in class.short_names {
                        set(&mut short, language, name);
                    }
                    (class.display_names, class.short_names) = (display, short);
                }
                classes.insert(class.id, class);
            }
        }
    }
    Ok(classes.into_values().collect())
}
