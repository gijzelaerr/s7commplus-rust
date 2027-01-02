//! The blocks of a PLC program in the folders of the TIA project, from an EXPLORE reply. The
//! object `0x8A11FFFF` holds a zlib stream with an XML document, without zlib's last block and
//! checksum; s7commplus `program_structure.py` describes it and says on which CPUs it was seen.

use crate::DecodeError;
use crate::explored::{self, element_text, invalid, named, python_int};
use crate::inflate::{Inflate, inflate};
use crate::tree::Item;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use roxmltree::Node;

/// The object that holds the document.
pub const ES_INFO_RID: u32 = 0x8a11_ffff;
/// Its attribute with the document.
pub const CONSTANTS_GLOBAL_SYMBOLICS: u32 = 4275;

/// The names of nested folders, the outermost first; empty outside any.
pub type Folder = Vec<String>;

/// A block or PLC data type of the program.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StructureBlock {
    pub relation_id: u32,
    pub name: String,
    pub number: i64,
    /// `OB`, `FB`, `FC`, `DB` or `UDT`, as the PLC sends it.
    pub block_type: String,
    /// A finer type, e.g. `OB.ProgramCycle` or `DB.Safety`.
    pub subtype: String,
    /// Its programming language, e.g. `SCL` or `DB`; empty for a data type.
    pub language: String,
    /// When it was last changed, in UTC, as the PLC writes it (ISO 8601 with seven decimals).
    pub modified: String,
    pub folder: Folder,
}

/// A tag table of the program.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StructureTagTable {
    pub name: String,
    /// As [`StructureBlock::modified`].
    pub modified: String,
    pub folder: Folder,
}

/// The blocks, data types and tag tables of a PLC program with their folders.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProgramStructure {
    /// In the order the PLC lists them.
    pub blocks: Vec<StructureBlock>,
    /// An S7-1200 lists none.
    pub tag_tables: Vec<StructureTagTable>,
    /// The document they were read from, which also has fingerprints of each block.
    pub xml: String,
}

impl ProgramStructure {
    /// The folders that hold something, sorted.
    pub fn folders(&self) -> Vec<&[String]> {
        let blocks = self.blocks.iter().map(|b| b.folder.as_slice());
        let tables = self.tag_tables.iter().map(|t| t.folder.as_slice());
        let all: BTreeSet<&[String]> = blocks.chain(tables).filter(|f| !f.is_empty()).collect();
        all.into_iter().collect()
    }

    /// The blocks directly in a folder; for no names those in no folder.
    pub fn in_folder(&self, folder: &[&str]) -> Vec<&StructureBlock> {
        self.blocks.iter().filter(|b| b.folder == folder).collect()
    }
}

/// Decompresses a zlib stream without a preset dictionary that may end before its last block.
fn inflate_open_ended(data: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let [cmf, flg, deflate @ ..] = data else {
        return Ok(Vec::new());
    };
    if cmf & 0x0f != 8
        || cmf >> 4 > 7
        || u16::from_be_bytes([*cmf, *flg]) % 31 != 0
        || flg & 0x20 != 0
    {
        return Err(invalid("the program structure is no zlib stream"));
    }
    match inflate(deflate, &[], crate::blob::MAX_OUTPUT) {
        (Inflate::Truncated, out, _) => Ok(out),
        (Inflate::Done, out, used) => match deflate.get(used..used + 4) {
            Some(sum) if sum != crate::blob::adler32(&out).to_be_bytes() => {
                Err(invalid("the program structure has a wrong checksum"))
            }
            _ => Ok(out),
        },
        _ => Err(invalid("the program structure cannot be unpacked")),
    }
}

fn attribute(node: Node, name: &str) -> String {
    String::from(node.attribute(name).unwrap_or_default())
}

fn children<'a, 'i>(node: Node<'a, 'i>, name: &'a str) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(move |n| named(n, name))
}

/// The structure in a reply of [`ES_INFO_RID`].
pub fn parse_program_structure(trees: &[Vec<Item>]) -> Result<ProgramStructure, DecodeError> {
    let object = explored::object(trees, ES_INFO_RID)?;
    let data = explored::blob(&object, CONSTANTS_GLOBAL_SYMBOLICS)
        .ok_or(invalid("the reply does not hold the program structure"))?;
    let xml = String::from_utf8_lossy(&inflate_open_ended(data)?).into_owned();
    let (mut blocks, mut tag_tables) = (Vec::new(), Vec::new());
    {
        let document = roxmltree::Document::parse(&xml)
            .map_err(|_| invalid("the program structure is not XML"))?;
        let root = document.root_element();
        let target = children(root, "Entity").find(|e| e.attribute("Id") == Some("Target"));
        let folders = target.map(folders_by_online_id).unwrap_or_default();
        let folder_of = |id: &str| folders.get(id).cloned().unwrap_or_default();
        for entity in children(root, "Entity").filter(|e| e.attribute("Id") == Some("Block")) {
            let Some(header) = children(entity, "Header").next() else {
                continue;
            };
            let online_id = entity.attribute("Rid").unwrap_or_default();
            blocks.push(StructureBlock {
                relation_id: python_int(online_id)
                    .and_then(|rid| u32::try_from(rid).ok())
                    .ok_or(invalid("a block of the program structure without a RID"))?,
                name: attribute(header, "Name"),
                number: header
                    .attribute("Number")
                    .and_then(python_int)
                    .ok_or(invalid("a block of the program structure without a number"))?,
                block_type: attribute(header, "Type"),
                subtype: attribute(header, "SubType"),
                language: attribute(header, "ProgrammingLanguage"),
                modified: attribute(header, "LastModified"),
                folder: folder_of(online_id),
            });
        }
        for table in target
            .iter()
            .flat_map(Node::descendants)
            .filter(|n| named(n, "TagTable"))
        {
            let name = attribute(table, "Name");
            tag_tables.push(StructureTagTable {
                modified: attribute(table, "LoadRelevantModifiedTime"),
                folder: folder_of(&name),
                name,
            });
        }
    }
    Ok(ProgramStructure {
        blocks,
        tag_tables,
        xml,
    })
}

/// The folder of each online id. One listed twice is in the last, in the order s7commplus
/// reads them: of the folders side by side the last one first.
fn folders_by_online_id(target: Node) -> BTreeMap<String, Folder> {
    let mut folders = BTreeMap::new();
    for unit in children(target, "GroupStructureV2").flat_map(|g| children(g, "Unit")) {
        let mut top = Folder::new();
        top.extend(
            unit.attribute("Name")
                .filter(|n| !n.is_empty())
                .map(String::from),
        );
        let mut pending: Vec<(Node, Folder)> = unit
            .children()
            .flat_map(|section| children(section, "Group"))
            .map(|group| (group, top.clone()))
            .collect();
        while let Some((group, mut path)) = pending.pop() {
            path.push(attribute(group, "Name"));
            for id in children(group, "OnlineId") {
                folders.insert(unescape_name(&element_text(id)), path.clone());
            }
            pending.extend(children(group, "Group").map(|g| (g, path.clone())));
        }
    }
    folders
}

/// Undoes the `_xHHHH_` escapes of an XML name.
fn unescape_name(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("_x") {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let code = rest
            .get(2..6)
            .filter(|code| code.bytes().all(|b| b.is_ascii_hexdigit()))
            .filter(|_| rest.as_bytes().get(6) == Some(&b'_'))
            .and_then(|code| u32::from_str_radix(code, 16).ok());
        match code {
            Some(code) => {
                out.push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
                rest = &rest[7..];
            }
            None => {
                out.push('_');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unescaped() {
        assert_eq!(unescape_name("A_x0020_B__x0041_"), "A B_A");
        assert_eq!(unescape_name("_x_x002_é_x00"), "_x_x002_é_x00");
    }
}
