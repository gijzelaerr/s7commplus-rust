//! Typed symbolic tags: the name-indexed snapshot of `browse` that `read_tag`,
//! `write_tag`, `read_value` and `write_value` resolve names in, as s7commplus
//! `catalog.py` builds it.

use crate::browse::{VarInfo, softdatatype as sdt};
use crate::message::ItemAddress;
use crate::pvalue::{PValue, datatype as dt};
use crate::tree::{Value, array_element_size};
use crate::values::{self, TagValue, ValueError};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// The scalar PValue datatype of a software datatype, as s7commplus `_WIRE_TYPES` maps
/// it (STRING's S7STRING `0x19` is never sent: STRING has a write form).
pub fn wire_type(softdatatype: u8) -> Option<u8> {
    Some(match softdatatype {
        sdt::BOOL | sdt::BBOOL => dt::BOOL,
        sdt::BYTE | sdt::CHAR | 200 => dt::BYTE,
        sdt::WORD | sdt::S5TIME | 144..=156 | 168..=170 => dt::WORD,
        sdt::INT | 160..=164 | 192 | 193 | 195..=197 => dt::INT,
        sdt::DWORD | 128..=130 | 134 | 171 => dt::DWORD,
        sdt::DINT | sdt::TIME => dt::DINT,
        sdt::REAL => dt::REAL,
        sdt::DATE | sdt::UINT | sdt::WCHAR | 173..=175 | 208..=210 => dt::UINT,
        sdt::TIMEOFDAY | sdt::UDINT | 201 => dt::UDINT,
        sdt::DATEANDTIME | sdt::LDT => dt::TIMESTAMP,
        sdt::STRING => 0x19,
        sdt::LREAL => dt::LREAL,
        sdt::ULINT | sdt::LTOD => dt::ULINT,
        sdt::LINT => dt::LINT,
        sdt::LWORD => dt::LWORD,
        sdt::USINT => dt::USINT,
        sdt::SINT => dt::SINT,
        sdt::WSTRING => dt::WSTRING,
        sdt::LTIME => dt::TIMESPAN,
        _ => return None,
    })
}

/// How a tag's raw bytes go out in a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteForm {
    /// One scalar of this PValue datatype.
    Scalar(u8),
    /// An array of this element datatype over the raw bytes.
    Array(u8),
}

/// The form `write_tags` sends a software datatype in. A CHAR goes out as a USINT, a
/// STRING and a WSTRING as USINT and UINT arrays of `[max length, length,
/// characters...]` and a DATE_AND_TIME as an array of its eight BCD bytes: an S7-1500
/// (CPU 1512SP-1 PN, FW V2.9) and PLCSIM Advanced V8 accept these and refuse the scalar
/// forms (s7commplus `_WRITE_FORMS`; not checked on an S7-1200).
pub fn write_form(softdatatype: u8) -> Option<WriteForm> {
    Some(match softdatatype {
        sdt::CHAR => WriteForm::Scalar(dt::USINT),
        sdt::STRING | sdt::DATEANDTIME => WriteForm::Array(dt::USINT),
        sdt::WSTRING => WriteForm::Array(dt::UINT),
        other => WriteForm::Scalar(wire_type(other)?),
    })
}

fn sized(raw: &[u8], size: usize) -> Result<u64, ValueError> {
    if raw.len() != size {
        return Err(ValueError::Range(format!(
            "datatype {size} requires {size} encoded bytes, got {}",
            raw.len()
        )));
    }
    Ok(raw.iter().fold(0, |acc, b| acc << 8 | u64::from(*b)))
}

/// The PValue that writes `raw` (big-endian, as read) in `form`, as s7commplus
/// `encode_pvalue_typed` and `encode_pvalue_array` build it.
pub fn write_value(form: WriteForm, raw: &[u8]) -> Result<Value, ValueError> {
    let datatype = match form {
        WriteForm::Array(element) => {
            let size = array_element_size(element);
            if size == 0 || !raw.len().is_multiple_of(size) {
                return Err(ValueError::Range(format!(
                    "array data of datatype {element:#x} must be a multiple of {size} bytes, got {}",
                    raw.len()
                )));
            }
            return Ok(Value::Array {
                datatype: element,
                elements: raw.to_vec(),
            });
        }
        WriteForm::Scalar(datatype) => datatype,
    };
    let scalar = match datatype {
        dt::BOOL => PValue::Bool(sized(raw, 1)? as u8),
        dt::USINT => PValue::USInt(sized(raw, 1)? as u8),
        dt::BYTE => PValue::Byte(sized(raw, 1)? as u8),
        dt::SINT => PValue::SInt(sized(raw, 1)? as u8 as i8),
        dt::UINT => PValue::UInt(sized(raw, 2)? as u16),
        dt::WORD => PValue::Word(sized(raw, 2)? as u16),
        dt::INT => PValue::Int(sized(raw, 2)? as u16 as i16),
        dt::UDINT => PValue::UDInt(sized(raw, 4)? as u32),
        dt::DWORD => PValue::DWord(sized(raw, 4)? as u32),
        dt::DINT => PValue::DInt(sized(raw, 4)? as u32 as i32),
        dt::REAL => PValue::Real(f32::from_bits(sized(raw, 4)? as u32)),
        dt::ULINT => PValue::ULInt(sized(raw, 8)?),
        dt::LWORD => PValue::LWord(sized(raw, 8)?),
        dt::LINT => PValue::LInt(sized(raw, 8)? as i64),
        dt::LREAL => PValue::LReal(f64::from_bits(sized(raw, 8)?)),
        dt::TIMESTAMP => PValue::Timestamp(sized(raw, 8)?),
        dt::TIMESPAN => PValue::Timespan(sized(raw, 8)? as i64),
        dt::WSTRING => PValue::WString(raw.to_vec()),
        dt::BLOB => PValue::Blob {
            root: 0,
            data: raw.to_vec(),
        },
        other => {
            return Err(ValueError::Type(format!(
                "no write encoding for PValue datatype {other:#x}"
            )));
        }
    };
    Ok(Value::Scalar(scalar))
}

/// A browsed tag with its symbolic address and type.
#[derive(Debug, Clone, PartialEq)]
pub struct SymbolicTag {
    pub name: String,
    pub access_area: u32,
    pub lids: Vec<u32>,
    pub softdatatype: u8,
    pub symbol_crc: u32,
    /// (lower bound, count) per array dimension on the path.
    pub array_dimensions: Vec<(i32, u32)>,
    pub string_length: u32,
    pub opt_address: u32,
    pub opt_bitoffset: u8,
    pub nonopt_address: u32,
    pub nonopt_bitoffset: u8,
    /// Whether the tag is retentive, and what an HMI may do with it.
    pub declared: crate::browse::DeclaredFlags,
}

impl SymbolicTag {
    /// The tag of one `browse` entry, or `None` for an access sequence without LIDs.
    pub fn from_browse(item: &VarInfo) -> Option<SymbolicTag> {
        let (access_area, lids) = item.address()?;
        if lids.is_empty() {
            return None;
        }
        Some(SymbolicTag {
            name: item.name.clone(),
            access_area,
            lids,
            softdatatype: item.softdatatype,
            symbol_crc: item.symbol_crc,
            array_dimensions: item.array_dimensions.clone(),
            string_length: item.string_length,
            opt_address: item.opt_address,
            opt_bitoffset: item.opt_bitoffset,
            nonopt_address: item.nonopt_address,
            nonopt_bitoffset: item.nonopt_bitoffset,
            declared: item.declared,
        })
    }

    /// The read and write address. Its symbol CRC is 0 (no layout check): the browsed
    /// CRC is not the value real CPUs validate, and they reject it (s7commplus).
    pub fn address(&self) -> ItemAddress {
        ItemAddress::symbolic(self.access_area, self.lids.clone())
    }

    /// The PValue datatype a read of this tag answers with, if it has one.
    pub fn datatype(&self) -> Option<u8> {
        wire_type(self.softdatatype)
    }

    /// The value of this tag's raw bytes ([`values::decode`]).
    pub fn decode_value(&self, raw: &[u8]) -> TagValue {
        values::decode(self.softdatatype, raw)
    }

    /// The raw bytes of `value` for this tag ([`values::encode`]).
    pub fn encode_value(&self, value: &TagValue) -> Result<Vec<u8>, ValueError> {
        values::encode(self.softdatatype, value, self.string_length)
    }

    /// The PValue that writes this tag's raw bytes.
    pub fn write_value(&self, raw: &[u8]) -> Result<Value, ValueError> {
        let form = write_form(self.softdatatype).ok_or_else(|| {
            ValueError::Type(format!("No S7CommPlus wire datatype for {:?}", self.name))
        })?;
        write_value(form, raw)
    }
}

/// A name-indexed snapshot of the browsed tags.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SymbolCatalog {
    tags: Vec<SymbolicTag>,
    index: BTreeMap<String, usize>,
}

impl SymbolCatalog {
    /// The catalog of these tags; `Err` names a duplicate.
    pub fn new(tags: Vec<SymbolicTag>) -> Result<SymbolCatalog, String> {
        let mut index = BTreeMap::new();
        for (position, tag) in tags.iter().enumerate() {
            if index.insert(tag.name.clone(), position).is_some() {
                return Err(format!("Duplicate symbolic tag name: {:?}", tag.name));
            }
        }
        Ok(SymbolCatalog { tags, index })
    }

    /// The catalog of a `browse` result.
    pub fn from_browse(variables: &[VarInfo]) -> Result<SymbolCatalog, String> {
        let tags = variables
            .iter()
            .map(|v| {
                SymbolicTag::from_browse(v)
                    .ok_or_else(|| format!("Tag {:?} has an invalid access sequence", v.name))
            })
            .collect::<Result<Vec<_>, _>>()?;
        SymbolCatalog::new(tags)
    }

    /// The tag named `name`.
    pub fn resolve(&self, name: &str) -> Option<&SymbolicTag> {
        self.index.get(name).map(|i| &self.tags[*i])
    }

    /// The leaf tags inside the struct, UDT, DTL or array `name`, in catalog order:
    /// `members("DB.s")` lists `DB.s.a` and `DB.s.arr[0]` but not `DB.sx`.
    pub fn members(&self, name: &str) -> Vec<&SymbolicTag> {
        self.tags
            .iter()
            .filter(|t| values::is_member(name, &t.name))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.tags.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }

    pub fn iter(&self) -> core::slice::Iter<'_, SymbolicTag> {
        self.tags.iter()
    }
}
