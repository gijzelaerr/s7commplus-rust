//! The properties TIA Portal shows for a block (sizes, times, title, comment, header),
//! decoded from an EXPLORE of the block, as s7commplus `block_properties.py` does.
//!
//! The attributes, their datatypes and the data-block kinds follow s7commplus, whose
//! sources are replies from S7-1500s on FW V1.8, V2.9 and V3.0 compared with TIA
//! Portal's "Properties" dialog; none were checked on an S7-1200. The IdentES header
//! (author, family, version, data-block kind) is a compressed XML document, readable
//! only with the `zlib-dicts` feature; without it those fields stay `None`, and a data
//! block's kind comes from its type-info RID.

use crate::blob;
use crate::message::ids;
use crate::program::{BLOCK_LANGUAGE, BLOCK_NUMBER, BlockType};
use crate::pvalue::{PValue, datatype};
use crate::tree::{Item, Value};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub const BLOCK_IDENT_ES: u32 = 2449;
pub const BLOCK_WORK_MEMORY: u32 = 2451;
pub const BLOCK_CODE_MODIFIED: u32 = 2453;
pub const BLOCK_LOAD_MEMORY: u32 = 2454;
pub const BLOCK_DATA_MODIFIED: u32 = 2529;
pub const BLOCK_INTERFACE_MODIFIED: u32 = 2543;
pub const AS_OBJECT_ES_TITLE: u32 = 4287;
pub const AS_OBJECT_ES_COMMENT: u32 = 4288;
pub const DB_TYPE_INFO_RID: u32 = 7833;
pub const BLOCK_LAST_LOADED: u32 = 8067;

/// The attributes `block_properties` asks for.
pub const ATTRIBUTES: [u32; 13] = [
    ids::OBJECT_VARIABLE_TYPE_NAME,
    BLOCK_NUMBER,
    BLOCK_LANGUAGE,
    BLOCK_LOAD_MEMORY,
    BLOCK_WORK_MEMORY,
    BLOCK_CODE_MODIFIED,
    BLOCK_INTERFACE_MODIFIED,
    BLOCK_DATA_MODIFIED,
    BLOCK_LAST_LOADED,
    AS_OBJECT_ES_TITLE,
    AS_OBJECT_ES_COMMENT,
    BLOCK_IDENT_ES,
    DB_TYPE_INFO_RID,
];

/// What kind of data block a block is, as TIA Portal tells them apart. Only the kinds
/// seen on a PLC are named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataBlockKind {
    /// A global data block (TIA's "SharedDB").
    Global,
    /// The instance data block of a function block.
    Instance,
    /// A data block typed with a PLC data type (UDT).
    Udt,
    /// The data block of a technology object, such as a SpeedAxis.
    TechnologyObject,
    /// A kind not seen before, or a PLC that did not say.
    Unknown,
}

const LANGUAGE_TAGS: &[(u32, &str)] = &[
    (1028, "zh-TW"),
    (1029, "cs-CZ"),
    (1030, "da-DK"),
    (1031, "de-DE"),
    (1032, "el-GR"),
    (1033, "en-US"),
    (1034, "es-ES"),
    (1035, "fi-FI"),
    (1036, "fr-FR"),
    (1038, "hu-HU"),
    (1040, "it-IT"),
    (1041, "ja-JP"),
    (1042, "ko-KR"),
    (1043, "nl-NL"),
    (1044, "nb-NO"),
    (1045, "pl-PL"),
    (1046, "pt-BR"),
    (1048, "ro-RO"),
    (1049, "ru-RU"),
    (1051, "sk-SK"),
    (1053, "sv-SE"),
    (1055, "tr-TR"),
    (1060, "sl-SI"),
    (2052, "zh-CN"),
    (2057, "en-GB"),
    (2067, "nl-BE"),
    (2070, "pt-PT"),
    (3082, "es-ES"),
];

/// The language tag of a Windows LCID ([MS-LCID]), e.g. `en-US` for 1033, or the LCID
/// as text when it is not one a TIA project is likely to use.
pub fn language_tag(lcid: u32) -> String {
    LANGUAGE_TAGS
        .iter()
        .find(|(id, _)| *id == lcid)
        .map_or_else(|| lcid.to_string(), |(_, tag)| String::from(*tag))
}

/// The properties of a block. A field is `None` (or empty) when the PLC did not send its
/// attribute, or sent it in a form not seen before. Times are nanoseconds since
/// 1970-01-01 UTC.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockProperties {
    pub name: Option<String>,
    pub number: Option<u64>,
    /// Programming language code: 5 for a DB, 4 for SCL
    /// ([`crate::program::block_language_name`]).
    pub language: Option<u64>,
    pub load_memory: Option<u64>,
    pub work_memory: Option<u64>,
    pub block_modified_ns: Option<u64>,
    pub interface_modified_ns: Option<u64>,
    pub data_modified_ns: Option<u64>,
    pub last_loaded_ns: Option<u64>,
    /// Title per language tag, in the order the PLC sent them.
    pub title: Vec<(String, String)>,
    /// Comment per language tag.
    pub comment: Vec<(String, String)>,
    /// The titles as sent: each LCID with the WString's bytes.
    pub title_raw: Vec<(u32, Vec<u8>)>,
    /// The comments as sent: each LCID with the WString's bytes.
    pub comment_raw: Vec<(u32, Vec<u8>)>,
    pub author: Option<String>,
    pub family: Option<String>,
    /// Header "User-defined ID" (`Name` in the PLC's document).
    pub user_defined_id: Option<String>,
    pub version: Option<String>,
    pub block_type: Option<BlockType>,
    /// For a data block, what kind it is.
    pub db_kind: Option<DataBlockKind>,
    /// The FB an instance DB belongs to, or the UDT a DB is typed with.
    pub db_type_name: Option<String>,
    pub db_type_number: Option<u64>,
    /// The `type` of the IdentES `DatablockType` element as the PLC sent it.
    pub datablock_type: Option<String>,
    /// Whether this is a failsafe block.
    pub failsafe: bool,
    /// A data block's type info (attribute 7833).
    pub type_info_rid: Option<u32>,
}

/// Why a reply holds no properties.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PropertiesError {
    /// The reply holds no object with the block's RID.
    NoObject(u32),
    /// The reply ends inside the object.
    Truncated,
}

impl core::fmt::Display for PropertiesError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PropertiesError::NoObject(rid) => {
                write!(f, "the reply holds no object with RID {rid:#010x}")
            }
            PropertiesError::Truncated => f.write_str("the reply ends inside the object"),
        }
    }
}

impl core::error::Error for PropertiesError {}

/// An object's attributes, each id with its value.
type Attributes<'a> = Vec<(u32, &'a Value)>;

/// The class, class flags and attributes of the object `relation_id` in the decoded trees, without
/// those of the objects it contains.
fn object_attributes(
    trees: &[Vec<Item>],
    relation_id: u32,
) -> Result<(u32, u32, Attributes<'_>), PropertiesError> {
    for items in trees {
        let mut depth = 0usize;
        let mut found: Option<(usize, (u32, u32), Attributes<'_>)> = None;
        for item in items {
            match item {
                Item::ObjectStart {
                    relation_id: rid,
                    class_id,
                    class_flags,
                    ..
                } => {
                    depth += 1;
                    if found.is_none() && *rid == relation_id {
                        found = Some((depth, (*class_id, *class_flags), Vec::new()));
                    }
                }
                Item::Attribute(id, value) => {
                    if let Some((level, _, attributes)) = &mut found
                        && *level == depth
                        && !attributes.iter().any(|(a, _)| a == id)
                    {
                        attributes.push((*id, value));
                    }
                }
                Item::ObjectEnd => {
                    if let Some((level, class, attributes)) = found.take() {
                        if level == depth {
                            return Ok((class.0, class.1, attributes));
                        }
                        found = Some((level, class, attributes));
                    }
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
        if found.is_some() {
            return Err(PropertiesError::Truncated);
        }
    }
    Err(PropertiesError::NoObject(relation_id))
}

fn scalar<'a>(attributes: &[(u32, &'a Value)], id: u32) -> Option<&'a PValue> {
    match attributes.iter().find(|(a, _)| *a == id)?.1 {
        Value::Scalar(v) => Some(v),
        _ => None,
    }
}

fn unsigned(attributes: &[(u32, &Value)], id: u32) -> Option<u64> {
    match scalar(attributes, id)? {
        PValue::USInt(v) => Some(u64::from(*v)),
        PValue::UInt(v) => Some(u64::from(*v)),
        PValue::UDInt(v) => Some(u64::from(*v)),
        PValue::ULInt(v) => Some(*v),
        _ => None,
    }
}

fn nanoseconds(attributes: &[(u32, &Value)], id: u32) -> Option<u64> {
    match scalar(attributes, id)? {
        PValue::ULInt(v) | PValue::Timestamp(v) => Some(*v),
        _ => None,
    }
}

fn texts(attributes: &[(u32, &Value)], id: u32) -> Vec<(String, String)> {
    raw_texts(attributes, id)
        .into_iter()
        .map(|(lcid, text)| {
            (
                language_tag(lcid),
                String::from_utf8_lossy(&text).into_owned(),
            )
        })
        .collect()
}

/// The non-empty texts of a sparse WString array, each with its LCID.
fn raw_texts(attributes: &[(u32, &Value)], id: u32) -> Vec<(u32, Vec<u8>)> {
    match attributes.iter().find(|(a, _)| *a == id).map(|(_, v)| *v) {
        Some(Value::Sparse {
            datatype: datatype::WSTRING,
            entries,
        }) => entries
            .iter()
            .filter_map(|(key, value)| match value {
                PValue::WString(text) if !text.is_empty() => {
                    Some((key.wrapping_sub(1), text.clone()))
                }
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The attributes of the first element `tag` of an XML document.
fn element_attributes(document: Option<&roxmltree::Document>, tag: &str) -> Vec<(String, String)> {
    document
        .and_then(|d| d.descendants().find(|n| n.has_tag_name(tag)))
        .map(|n| {
            n.attributes()
                .map(|a| (a.name().to_string(), a.value().to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn get(attributes: &[(String, String)], name: &str) -> Option<String> {
    attributes
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.clone())
}

fn datablock_kind(
    datablock: &[(String, String)],
    type_info_rid: Option<u32>,
    number: Option<u64>,
) -> DataBlockKind {
    if let Some(kind) = get(datablock, "type") {
        return match (kind.as_str(), get(datablock, "oftype").as_deref()) {
            ("SharedDB", _) => DataBlockKind::Global,
            ("IDBofFB", Some("FB")) => DataBlockKind::Instance,
            ("DBOfType", Some("UDT")) => DataBlockKind::Udt,
            ("IDBofFBT", Some("FBT")) => DataBlockKind::TechnologyObject,
            _ => DataBlockKind::Unknown,
        };
    }
    let Some(rid) = type_info_rid else {
        return DataBlockKind::Unknown;
    };
    match rid >> 16 {
        0x9200 if number == Some(u64::from(rid & 0xffff)) => DataBlockKind::Global,
        // 0x0205: instance DBs of system FBs, such as the F-runtime's (one PLC)
        0x9300 | 0x0205 => DataBlockKind::Instance,
        0x91fd | 0x91ff => DataBlockKind::Udt,
        // a SpeedAxis, the only technology object seen
        0x0204 => DataBlockKind::TechnologyObject,
        _ => DataBlockKind::Unknown,
    }
}

/// The properties of the block `relation_id` from the decoded trees of an EXPLORE of
/// it that asked for [`ATTRIBUTES`].
pub fn parse(trees: &[Vec<Item>], relation_id: u32) -> Result<BlockProperties, PropertiesError> {
    let (class_id, class_flags, attributes) = object_attributes(trees, relation_id)?;
    // The IdentES BLOB has a version before its stream, so the stream is searched for.
    let ident_text = match scalar(&attributes, BLOCK_IDENT_ES) {
        Some(PValue::Blob { data, .. } | PValue::TypedBlob { data, .. }) => {
            blob::preset_streams(data)
                .into_iter()
                .find(|s| s.preset.kind == "IdentES")
                .map(|s| s.text)
        }
        _ => None,
    };
    let number = unsigned(&attributes, BLOCK_NUMBER);
    let type_info_rid = match scalar(&attributes, DB_TYPE_INFO_RID) {
        Some(PValue::Rid(rid)) => Some(*rid),
        _ => None,
    };
    let mut properties = BlockProperties {
        name: match scalar(&attributes, ids::OBJECT_VARIABLE_TYPE_NAME) {
            Some(PValue::WString(raw)) => Some(crate::program::object_name(raw)),
            _ => None,
        },
        number,
        language: unsigned(&attributes, BLOCK_LANGUAGE),
        load_memory: unsigned(&attributes, BLOCK_LOAD_MEMORY),
        work_memory: unsigned(&attributes, BLOCK_WORK_MEMORY),
        block_modified_ns: nanoseconds(&attributes, BLOCK_CODE_MODIFIED),
        interface_modified_ns: nanoseconds(&attributes, BLOCK_INTERFACE_MODIFIED),
        data_modified_ns: nanoseconds(&attributes, BLOCK_DATA_MODIFIED),
        last_loaded_ns: nanoseconds(&attributes, BLOCK_LAST_LOADED),
        title: texts(&attributes, AS_OBJECT_ES_TITLE),
        comment: texts(&attributes, AS_OBJECT_ES_COMMENT),
        title_raw: raw_texts(&attributes, AS_OBJECT_ES_TITLE),
        comment_raw: raw_texts(&attributes, AS_OBJECT_ES_COMMENT),
        block_type: BlockType::of_object(class_id, relation_id),
        failsafe: class_flags & crate::program::FAILSAFE_CLASS_FLAG != 0,
        type_info_rid,
        ..BlockProperties::default()
    };
    apply_ident_es(&mut properties, ident_text.as_deref());
    Ok(properties)
}

/// Fills in what a block's decompressed IdentES document says: the header's author,
/// family, name and version and, for a data block, its kind and the block it is typed
/// with. A document that is not well-formed XML counts as none (s7commplus
/// `parse_block_properties`). `properties` must already hold the block type, number and
/// type info.
pub fn apply_ident_es(properties: &mut BlockProperties, ident_text: Option<&str>) {
    let document = ident_text.and_then(|text| roxmltree::Document::parse(text).ok());
    let header = element_attributes(document.as_ref(), "HeaderData");
    properties.author = get(&header, "Author");
    properties.family = get(&header, "Family");
    properties.user_defined_id = get(&header, "Name");
    properties.version = get(&header, "Version");
    if properties.block_type == Some(BlockType::Db) {
        let datablock = element_attributes(document.as_ref(), "DatablockType");
        properties.datablock_type = get(&datablock, "type");
        let kind = datablock_kind(&datablock, properties.type_info_rid, properties.number);
        if matches!(kind, DataBlockKind::Instance | DataBlockKind::Udt) {
            properties.db_type_name = get(&datablock, "ofname");
            properties.db_type_number = get(&datablock, "ofnumber").and_then(|n| n.parse().ok());
        }
        properties.db_kind = Some(kind);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn kind_from_the_type_info_rid_without_ident_es() {
        assert_eq!(
            datablock_kind(&[], Some(0x9200_0003), Some(3)),
            DataBlockKind::Global
        );
        assert_eq!(
            datablock_kind(&[], Some(0x9200_0004), Some(3)),
            DataBlockKind::Unknown
        );
        assert_eq!(
            datablock_kind(&[], Some(0x9300_0101), Some(3)),
            DataBlockKind::Instance
        );
        assert_eq!(
            datablock_kind(&[], Some(0x91fd_0001), None),
            DataBlockKind::Udt
        );
        assert_eq!(datablock_kind(&[], None, Some(1)), DataBlockKind::Unknown);
        // an F-runtime instance DB and the SpeedAxis of a CPU 1512SP F-1 PN FW V4.1.6 (lab, 2026-12-17)
        assert_eq!(
            datablock_kind(&[], Some(0x0205_0087), Some(30000)),
            DataBlockKind::Instance
        );
        assert_eq!(
            datablock_kind(&[], Some(0x0204_0035), Some(333)),
            DataBlockKind::TechnologyObject
        );
        let axis = vec![
            ("type".into(), "IDBofFBT".into()),
            ("oftype".into(), "FBT".into()),
        ];
        assert_eq!(
            datablock_kind(&axis, Some(0x0204_0035), Some(333)),
            DataBlockKind::TechnologyObject
        );
        assert_eq!(
            BlockType::of_class(crate::program::class::TECHNOLOGY_OBJECT),
            Some(BlockType::Db)
        );
        let idb = vec![
            ("type".into(), "IDBofFB".into()),
            ("oftype".into(), "FB".into()),
        ];
        assert_eq!(
            datablock_kind(&idb, Some(0x9200_0003), Some(3)),
            DataBlockKind::Instance
        );
        assert_eq!(language_tag(1033), "en-US");
        assert_eq!(language_tag(1081), "1081");
    }

    #[test]
    fn missing_and_cut_objects() {
        let start = |rid| Item::ObjectStart {
            relation_id: rid,
            class_id: 2574,
            class_flags: 0,
            attribute_id: 0,
            attribute_flags: 0,
        };
        assert_eq!(
            parse(&[vec![start(1), Item::ObjectEnd]], 2),
            Err(PropertiesError::NoObject(2))
        );
        assert_eq!(parse(&[vec![start(1)]], 1), Err(PropertiesError::Truncated));
        let nested = vec![
            start(1),
            start(9),
            Item::Attribute(BLOCK_NUMBER, Value::Scalar(PValue::UInt(9))),
            Item::ObjectEnd,
            Item::Attribute(BLOCK_NUMBER, Value::Scalar(PValue::UInt(1))),
            Item::ObjectEnd,
        ];
        let p = parse(&[nested], 1).unwrap();
        assert_eq!(
            (p.number, p.block_type, p.db_kind),
            (Some(1), Some(BlockType::Db), Some(DataBlockKind::Unknown))
        );
    }
}
