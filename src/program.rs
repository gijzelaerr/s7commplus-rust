//! The objects of the PLC program tree: blocks, UDTs and the objects that contain them
//! (s7commplus `program_objects`).

use crate::message::ids;
use crate::pvalue::PValue;
use crate::tree::{Item, Value};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Block.BlockNumber.
pub const BLOCK_NUMBER: u32 = 0x9d9;
/// Block.BlockLanguage.
pub const BLOCK_LANGUAGE: u32 = 0x9db;
/// Block.KnowhowProtected.
pub const BLOCK_KNOWHOW_PROTECTED: u32 = 0x9dc;
/// Block.Unlinked.
pub const BLOCK_UNLINKED: u32 = 0x9df;

/// ClassIds of block objects (s7commplus `Ids`).
pub mod class {
    pub const DB: u32 = 2574;
    /// A technology object's data block, such as a SpeedAxis (DB 333 of a CPU 1512SP F-1
    /// PN FW V4.1.6; s7commplus `Ids.TECHNOLOGY_OBJECT_CLASS_RID`).
    pub const TECHNOLOGY_OBJECT: u32 = 4600;

    /// Whether a ClassId is that of a data block: a DB, or a technology object's DB.
    pub fn is_datablock(class_id: u32) -> bool {
        class_id == DB || class_id == TECHNOLOGY_OBJECT
    }
    pub const FB: u32 = 2578;
    pub const FC: u32 = 2579;
    /// Cyclic-interrupt OB: unverified on a PLC.
    pub const CYCLIC_OB: u32 = 2640;
    /// Program-cycle OB, seen on a PLC.
    pub const PROGRAM_CYCLE_OB: u32 = 2647;
    /// The OB of a technology object's position control, MC_Servo (a CPU 1512SP F-1 PN FW V4.1.6).
    pub const MC_SERVO_OB: u32 = 4637;
    /// MC_Interpolator, as `MC_SERVO_OB`.
    pub const MC_INTERPOLATOR_OB: u32 = 4639;
}

/// The kinds of block that can be looked up by name or number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlockType {
    Db,
    Fb,
    Fc,
    Ob,
    /// A system function block.
    Sfb,
    /// A system function.
    Sfc,
}

/// A block, by name or number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockRef<'a> {
    Name(&'a str),
    /// 1 to 65535.
    Number(u16),
}

impl BlockType {
    /// The block type of an object class, if it is a block; a system block counts as an FB
    /// or FC (see [`BlockType::of_object`]).
    pub fn of_class(class_id: u32) -> Option<BlockType> {
        Some(match class_id {
            class::DB | class::TECHNOLOGY_OBJECT => BlockType::Db,
            class::FB => BlockType::Fb,
            class::FC => BlockType::Fc,
            class::CYCLIC_OB
            | class::PROGRAM_CYCLE_OB
            | class::MC_SERVO_OB
            | class::MC_INTERPOLATOR_OB => BlockType::Ob,
            _ => return None,
        })
    }

    /// The block type of an object, if it is a block. A system function block or function
    /// has the class of an FB or FC and a relation id in an area of its own.
    pub fn of_object(class_id: u32, relation_id: u32) -> Option<BlockType> {
        match (BlockType::of_class(class_id)?, relation_id >> 16) {
            (BlockType::Fb, 0x8a20) => Some(BlockType::Sfb),
            (BlockType::Fc, 0x8a21) => Some(BlockType::Sfc),
            (other, _) => Some(other),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            BlockType::Db => "DB",
            BlockType::Fb => "FB",
            BlockType::Fc => "FC",
            BlockType::Ob => "OB",
            BlockType::Sfb => "SFB",
            BlockType::Sfc => "SFC",
        }
    }
}

const LANGUAGES: &[(u16, &str)] = &[
    (0, "UNDEF"),
    (1, "STL"),
    (2, "LAD"),
    (3, "FBD"),
    (4, "SCL"),
    (5, "DB"),
    (6, "GRAPH"),
    (7, "SDB"),
    (8, "CPU_DB"),
    (17, "CPU_SDB"),
    (21, "C_FOR_S7"),
    (22, "HIGRAPH"),
    (23, "CFC"),
    (24, "SFC"),
    (29, "S7_PDIAG"),
    (31, "RSE"),
    (32, "F_STL"),
    (33, "F_LAD"),
    (34, "F_FBD"),
    (35, "F_DB"),
    (36, "F_CALL"),
    (37, "TECHNO_DB"),
    (38, "F_LAD_LIB"),
    (39, "F_FDB_LIB"),
    (41, "CLASSIC_ENCRYPTION"),
    (50, "FCP"),
    (100, "LAD_IEC"),
    (101, "FBD_IEC"),
    (102, "FLD"),
    (201, "MOTION_DB"),
    (300, "GRAPH_ACTIONS"),
    (301, "GRAPH_SEQUENCE"),
    (303, "GRAPH_ADDINFOS"),
    (310, "GRAPH_PLUS"),
    (400, "MC7PLUS"),
];

/// The name of a block language code (s7commplus `BlockLanguage`; only DB, 5, is
/// verified on a PLC): `language N` for an unknown one.
pub fn block_language_name(code: u16) -> String {
    LANGUAGES
        .iter()
        .find(|(c, _)| *c == code)
        .map_or_else(|| format!("language {code}"), |(_, n)| String::from(*n))
}

/// An object of the program tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProgramObject {
    /// RelationId, e.g. `0x8A0E0001` for DB 1.
    pub rid: u32,
    pub class_id: u32,
    pub class_flags: u32,
    /// ObjectVariableTypeName, empty when the object carries none.
    pub name: String,
    /// Block language, when the reply carries `Block.BlockLanguage`.
    pub language: Option<String>,
    /// The code of [`language`](Self::language), e.g. 4 for SCL.
    pub language_code: Option<u16>,
    /// Whether `Block.KnowhowProtected` is a nonzero integer or any other value
    /// (s7commplus: CPUs send it as a WORD, 0 when the block is not protected).
    pub knowhow_protected: bool,
    /// `Block.Unlinked`; false when the reply does not carry it.
    pub unlinked: bool,
    /// `Block.BlockNumber` as the PLC sent it.
    pub block_number: Option<u32>,
}

impl ProgramObject {
    /// Whether this is a data block: its class and a RID in the DB area.
    pub fn is_datablock(&self) -> bool {
        class::is_datablock(self.class_id) && self.rid >> 16 == 0x8a0e
    }

    /// The block number: `block_number`, else for a data block the low 16 bits of its
    /// RID; `None` for objects that are not blocks.
    pub fn number(&self) -> Option<u32> {
        self.block_number
            .or_else(|| self.is_datablock().then_some(self.rid & 0xffff))
    }

    /// The block type, for a block.
    pub fn block_type(&self) -> Option<BlockType> {
        BlockType::of_object(self.class_id, self.rid)
    }

    /// Whether this is a failsafe block.
    pub fn is_failsafe(&self) -> bool {
        self.class_flags & FAILSAFE_CLASS_FLAG != 0
    }
}

/// The class flag of a failsafe block (the blocks of a CPU 1512SP F-1 PN FW V4.1.6).
pub const FAILSAFE_CLASS_FLAG: u32 = 0x4000_0000;

/// The relation id of a block among the objects of a program ([`program_objects`]). A system
/// block is also found as an FB or FC when no other block has the name or number. A data block
/// given by number is not looked up. `None` when there is no such block, or for number 0.
pub fn find_block(
    objects: &[ProgramObject],
    block: BlockRef<'_>,
    block_type: BlockType,
) -> Option<u32> {
    if block == BlockRef::Number(0) {
        return None;
    }
    let second = match block_type {
        BlockType::Db => {
            return match block {
                BlockRef::Number(n) => Some(ids::DB_ACCESS_AREA_BASE | u32::from(n)),
                BlockRef::Name(name) => objects
                    .iter()
                    .find(|o| o.is_datablock() && o.name == name)
                    .map(|o| o.rid),
            };
        }
        BlockType::Fb => Some(BlockType::Sfb),
        BlockType::Fc => Some(BlockType::Sfc),
        _ => None,
    };
    let find = |wanted| {
        objects.iter().find(|o| {
            o.block_type() == Some(wanted)
                && match block {
                    BlockRef::Name(name) => o.name == name,
                    BlockRef::Number(n) => o.block_number == Some(u32::from(n)),
                }
        })
    };
    find(block_type)
        .or_else(|| second.and_then(find))
        .map(|o| o.rid)
}

/// UTF-16BE text with U+FFFD for what is malformed.
pub(crate) fn utf16_lossy(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect();
    let mut text = String::from_utf16_lossy(&units);
    // Python's decoder replaces a byte left over, together with a high surrogate
    // right before it, by one U+FFFD.
    let high_last = units.last().is_some_and(|u| (0xd800..0xdc00).contains(u));
    if raw.len() % 2 == 1 && !high_last {
        text.push(char::REPLACEMENT_CHARACTER);
    }
    text
}

/// A block name: a WString whose ASCII may come one byte per character (S7-1500), so
/// text with a NUL is UTF-16BE and text without one UTF-8, or Latin-1 when it is not
/// valid UTF-8 (s7commplus `decode_object_name`, issue #325).
pub fn object_name(raw: &[u8]) -> String {
    let text: String = if raw.contains(&0) {
        utf16_lossy(raw)
    } else {
        match core::str::from_utf8(raw) {
            Ok(text) => String::from(text),
            Err(_) => raw.iter().map(|b| char::from(*b)).collect(),
        }
    };
    String::from(text.trim_end_matches('\0'))
}

/// The objects of the decoded trees of an EXPLORE of the program, each listed when it
/// closes (children before their parent).
pub fn program_objects(trees: &[Vec<Item>]) -> Vec<ProgramObject> {
    let mut objects = Vec::new();
    let mut stack: Vec<ProgramObject> = Vec::new();
    for item in trees.iter().flatten() {
        match item {
            Item::ObjectStart {
                relation_id,
                class_id,
                class_flags,
                ..
            } => stack.push(ProgramObject {
                rid: *relation_id,
                class_id: *class_id,
                class_flags: *class_flags,
                name: String::new(),
                language: None,
                language_code: None,
                knowhow_protected: false,
                unlinked: false,
                block_number: None,
            }),
            Item::ObjectEnd => {
                if let Some(object) = stack.pop() {
                    objects.push(object);
                }
            }
            Item::Attribute(id, value) => {
                let Some(top) = stack.last_mut() else {
                    continue;
                };
                let scalar = match value {
                    Value::Scalar(v) => Some(v),
                    _ => None,
                };
                match (*id, scalar) {
                    // s7commplus decodes the bytes of whatever value the name has
                    (ids::OBJECT_VARIABLE_TYPE_NAME, _) => {
                        top.name = object_name(&value.raw_bytes())
                    }
                    // a fixed-width USINT or UINT by firmware, never a VLQ
                    (BLOCK_LANGUAGE, Some(PValue::USInt(code))) => {
                        top.language = Some(block_language_name(u16::from(*code)));
                        top.language_code = Some(u16::from(*code));
                    }
                    (BLOCK_LANGUAGE, Some(PValue::UInt(code) | PValue::Word(code))) => {
                        top.language = Some(block_language_name(*code));
                        top.language_code = Some(*code);
                    }
                    (
                        BLOCK_KNOWHOW_PROTECTED,
                        Some(
                            v @ (PValue::USInt(_)
                            | PValue::UInt(_)
                            | PValue::UDInt(_)
                            | PValue::Byte(_)
                            | PValue::Word(_)
                            | PValue::DWord(_)),
                        ),
                    ) => top.knowhow_protected = v.raw_bytes().iter().any(|b| *b != 0),
                    (BLOCK_KNOWHOW_PROTECTED, _) => top.knowhow_protected = true,
                    (BLOCK_UNLINKED, _) => {
                        if let Some(first) = value.raw_bytes().first() {
                            top.unlinked = *first != 0;
                        }
                    }
                    // UINT on an S7-1500, UDINT from the emulator
                    (BLOCK_NUMBER, Some(PValue::UInt(n))) => top.block_number = Some(u32::from(*n)),
                    (BLOCK_NUMBER, Some(PValue::UDInt(n))) => top.block_number = Some(*n),
                    _ => {}
                }
            }
            // Struct 0xD77 (Mode, Password): built in s7commplus, not seen on a PLC.
            Item::AttributeStruct(BLOCK_KNOWHOW_PROTECTED, _) => {
                if let Some(top) = stack.last_mut() {
                    top.knowhow_protected = true;
                }
            }
            _ => {}
        }
    }
    objects
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn a_technology_object_is_a_data_block() {
        // The SpeedAxis of a CPU 1512SP F-1 PN FW V4.1.6: DB 333, ClassId 4600 (lab, 2026-12-17)
        let axis = ProgramObject {
            rid: 0x8a0e_014d,
            class_id: class::TECHNOLOGY_OBJECT,
            class_flags: 0,
            name: "SpeedAxis_1".into(),
            language: None,
            language_code: Some(201),
            knowhow_protected: false,
            unlinked: false,
            block_number: None,
        };
        assert!(axis.is_datablock());
        assert_eq!(axis.number(), Some(333));
        assert_eq!(axis.block_type(), Some(BlockType::Db));
        let outside = ProgramObject {
            rid: 0x0204_0035,
            ..axis
        };
        assert!(!outside.is_datablock());
    }

    #[test]
    fn names_languages_and_numbers() {
        assert_eq!(object_name(b"Motor_DB"), "Motor_DB");
        assert_eq!(object_name(&[0, b'M', 0, 0xe9, 0, 0]), "Mé");
        assert_eq!(block_language_name(4), "SCL");
        assert_eq!(block_language_name(999), "language 999");
        let trees = vec![vec![
            Item::ObjectStart {
                relation_id: 3,
                class_id: 2520,
                class_flags: 0,
                attribute_id: 0,
                attribute_flags: 0,
            },
            Item::ObjectStart {
                relation_id: 0x8a12_003c,
                class_id: class::FB,
                class_flags: 0,
                attribute_id: 0,
                attribute_flags: 0,
            },
            Item::Attribute(
                ids::OBJECT_VARIABLE_TYPE_NAME,
                Value::Scalar(PValue::WString(b"Motor".to_vec())),
            ),
            Item::Attribute(BLOCK_NUMBER, Value::Scalar(PValue::UInt(60))),
            Item::Attribute(BLOCK_LANGUAGE, Value::Scalar(PValue::UInt(4))),
            Item::Attribute(BLOCK_KNOWHOW_PROTECTED, Value::Scalar(PValue::Null)),
            Item::ObjectEnd,
            Item::ObjectEnd,
        ]];
        let objects = program_objects(&trees);
        assert_eq!(objects.len(), 2);
        let fb = &objects[0];
        assert_eq!(
            (fb.name.as_str(), fb.number(), fb.language.as_deref()),
            ("Motor", Some(60), Some("SCL"))
        );
        assert!(fb.knowhow_protected && !fb.is_datablock());
        assert_eq!(fb.block_type(), Some(BlockType::Fb));
        assert_eq!((objects[1].rid, objects[1].number()), (3, None));
    }

    #[test]
    fn utf8_names_and_know_how_values() {
        assert_eq!(object_name("Pumpe_Öl".as_bytes()), "Pumpe_Öl");
        let block = |knowhow: PValue| {
            alloc::vec![alloc::vec![
                Item::ObjectStart {
                    relation_id: 0x8a12_003c,
                    class_id: class::FB,
                    class_flags: 0,
                    attribute_id: 0,
                    attribute_flags: 0,
                },
                Item::Attribute(BLOCK_KNOWHOW_PROTECTED, Value::Scalar(knowhow)),
                Item::ObjectEnd,
            ]]
        };
        assert!(!program_objects(&block(PValue::Word(0)))[0].knowhow_protected);
        assert!(program_objects(&block(PValue::Word(0x100)))[0].knowhow_protected);
    }
}
