//! The comments typed in TIA Portal, resolved onto the names `browse` returns, as
//! s7commplus `block_interface.py` and `comments.py` do.
//!
//! Two EXPLORE attributes carry them, compressed against preset dictionaries (so this
//! needs the `zlib-dicts` feature to find anything). `LineComm` keys each block comment
//! by a colon-joined path of interface ids (`<Comment Path="52:51">`), which the block
//! interface (`<BlockInterface>`, `DebugInfo IntfDesc` or `IntfDesc`) turns into member
//! names. A process area answers with `IntfDescTag` and `TagLineComm` instead, where
//! the comment's `RefID` is the tag's LID. An instance DB repeats its FB's interface but
//! none of its comments, and the comments on a member typed with a UDT or an FB sit on
//! that UDT or FB, so the documents of every block are resolved together.
//!
//! s7commplus verified this on S7-1200 and S7-1500 V2 TLS sessions only.

use crate::blob::PresetStream;
use crate::browse::PROCESS_AREAS;
use crate::message::ids;
use crate::program::{class, object_name};
use crate::tree::Item;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use roxmltree::{Document, Node, NodeId};

/// Data.InterfaceDescription.
pub const INTERFACE_DESCRIPTION: u32 = 2544;
/// Data.LineComments.
pub const LINE_COMMENTS: u32 = 2546;
/// ClassId of a UDT.
pub const UDT_CLASS: u32 = 3932;
/// The attributes to explore the program with: each object's name, interface and
/// comments.
pub const ATTRIBUTES: [u32; 3] = [
    ids::OBJECT_VARIABLE_TYPE_NAME,
    INTERFACE_DESCRIPTION,
    LINE_COMMENTS,
];

/// Interface dictionaries, most preferred first: `DebugInfo IntfDesc` carries the
/// optimized interface, `IntfDesc` the standard one.
const INTFDESC_KINDS: [&str; 2] = ["DebugInfo IntfDesc", "IntfDesc"];
/// The Part kinds seen embedding the FB or UDT a DB is declared with (S7-1500 FW V2.9).
const SOURCE_KINDS: [&str; 2] = ["BlockSource", "DataTypeSource"];

/// Siemens SoftDataType names by id, as s7commplus spells them (most confirmed by
/// browsing an S7-1500 6ES7 512-1CK01 FW V2.9).
const SOFTDATATYPE: &[(u32, &str)] = &[
    (0, "Void"),
    (1, "Bool"),
    (2, "Byte"),
    (3, "Char"),
    (4, "Word"),
    (5, "Int"),
    (6, "DWord"),
    (7, "DInt"),
    (8, "Real"),
    (9, "Date"),
    (10, "TimeOfDay"),
    (11, "Time"),
    (12, "S5Time"),
    (13, "S5Count"),
    (14, "DateAndTime"),
    (15, "InternetTime"),
    (16, "Array"),
    (17, "Struct"),
    (18, "EndStruct"),
    (19, "String"),
    (20, "Pointer"),
    (21, "MultiFB"),
    (22, "Any"),
    (23, "BlockFB"),
    (24, "BlockFC"),
    (25, "BlockDB"),
    (26, "BlockSDB"),
    (28, "Counter"),
    (29, "Timer"),
    (30, "IEC_COUNTER"),
    (31, "IEC_TIMER"),
    (37, "BlockUDT"),
    (40, "BBool"),
    (48, "LReal"),
    (49, "ULInt"),
    (50, "LInt"),
    (51, "LWord"),
    (52, "USInt"),
    (53, "UInt"),
    (54, "UDInt"),
    (55, "SInt"),
    (61, "WChar"),
    (62, "WString"),
    (63, "Variant"),
    (64, "LTime"),
    (65, "LTimeOfDay"),
    (66, "LDT"),
    (67, "DTL"),
    (68, "IEC_LTIMER"),
    (69, "IEC_SCOUNTER"),
    (70, "IEC_DCOUNTER"),
    (71, "IEC_LCOUNTER"),
    (72, "IEC_UCOUNTER"),
    (73, "IEC_USCOUNTER"),
    (74, "IEC_UDCOUNTER"),
    (75, "IEC_ULCOUNTER"),
    (96, "Remote"),
    (97, "ErrorStruct"),
    (98, "NREF"),
    (101, "CREF"),
    (128, "AOM_IDENT"),
    (129, "EVENT_ANY"),
    (130, "EVENT_ATT"),
    (134, "EVENT_HWINT"),
    (144, "HW_ANY"),
    (145, "HW_IOSYSTEM"),
    (146, "HW_DPMASTER"),
    (147, "HW_DEVICE"),
    (148, "HW_DPSLAVE"),
    (149, "HW_IO"),
    (150, "HW_MODULE"),
    (151, "HW_SUBMODULE"),
    (152, "HW_HSC"),
    (153, "HW_PWM"),
    (154, "HW_PTO"),
    (155, "HW_INTERFACE"),
    (156, "HW_IEPORT"),
    (160, "OB_ANY"),
    (161, "OB_DELAY"),
    (162, "OB_TOD"),
    (163, "OB_CYCLIC"),
    (164, "OB_ATT"),
    (168, "CONN_ANY"),
    (169, "CONN_PRG"),
    (170, "CONN_OUC"),
    (171, "CONN_R_ID"),
    (173, "PORT"),
    (174, "RTM"),
    (175, "PIP"),
    (192, "OB_PCYCLE"),
    (193, "OB_HWINT"),
    (195, "OB_DIAG"),
    (196, "OB_TIMEERROR"),
    (197, "OB_STARTUP"),
    (200, "OPC_UA_LocalizedTextEncodingMask"),
    (201, "OPC_UA_ByteStringActualLength"),
    (208, "DB_ANY"),
    (209, "DB_WWW"),
    (210, "DB_DYN"),
];

/// Why documents could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommentsError {
    /// A document is not well-formed XML, or holds a number that is not one.
    Malformed(String),
    /// The documents exceed a limit.
    Limit(String),
}

impl core::fmt::Display for CommentsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CommentsError::Malformed(m) | CommentsError::Limit(m) => f.write_str(m),
        }
    }
}

impl core::error::Error for CommentsError {}

type Result<T> = core::result::Result<T, CommentsError>;

/// A variable of a data block or an FB, FC, OB or UDT interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Member {
    pub name: String,
    /// SoftDataType name, the inline type (`Array[0..5] of Int`, `"Motor"`) or `Struct`.
    pub data_type: String,
    pub lid: i64,
    /// Standard (non-optimized) byte offset.
    pub offset: i64,
    pub rid: u32,
    /// Input, Output, InOut, Static, Temp, Constant or Return; empty in a DB.
    pub section: String,
    /// The members of a Struct, UDT or FB type the interface embeds.
    pub fields: Vec<Member>,
    /// Interface id, unique among its siblings; 0 names none.
    pub id: i64,
    /// The type a SubPartIndex references without the interface embedding it.
    pub referenced_type: Option<String>,
}

/// The length of a leading `Array[...] of ` of a type.
fn array_prefix(data_type: &str) -> Option<usize> {
    let rest = data_type.strip_prefix("Array[")?;
    let close = rest.find(']')?;
    rest[close..]
        .starts_with("] of ")
        .then_some("Array[".len() + close + "] of ".len())
}

/// The quoted name of a type `"X"` or `Array[...] of "X"`.
fn quoted_block(data_type: &str) -> Option<&str> {
    let whole = |s: &str| -> Option<usize> {
        let inner = s.strip_prefix('"')?.strip_suffix('"')?;
        (!inner.is_empty() && !inner.contains('"')).then_some(inner.len())
    };
    if whole(data_type).is_some() {
        return Some(&data_type[1..data_type.len() - 1]);
    }
    if !data_type.starts_with("Array[") {
        return None;
    }
    // `Array\[.*\] of "X"`: the quoted part after the last `] of `
    let mut search = data_type.len();
    while let Some(position) = data_type[..search].rfind("] of ") {
        let rest = &data_type[position + "] of ".len()..];
        if whole(rest).is_some() && position >= "Array[".len() {
            return Some(&rest[1..rest.len() - 1]);
        }
        search = position;
    }
    None
}

impl Member {
    /// The type of this member, or of each element of this array, without bounds or
    /// quotes.
    pub fn element_type(&self) -> &str {
        self.data_type[array_prefix(&self.data_type).unwrap_or(0)..].trim_matches('"')
    }

    /// The UDT, FB or library type this member (or each element) is declared with.
    pub fn typed_block(&self) -> Option<&str> {
        match &self.referenced_type {
            Some(r) if !r.is_empty() => Some(r),
            _ => quoted_block(&self.data_type),
        }
    }
}

/// A parsed `<BlockInterface>` document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockInterface {
    pub members: Vec<Member>,
    /// The FB of an instance DB or the UDT of a DB declared of a UDT.
    pub source: Option<String>,
    /// The other types the interface names.
    pub references: BTreeSet<String>,
    /// The Part kind of `source`: `BlockSource` or `DataTypeSource`.
    pub kind: Option<String>,
}

struct Limits {
    max_members: usize,
    max_depth: usize,
    used: usize,
}

fn child<'a, 'i>(node: Node<'a, 'i>, tag: &str) -> Option<Node<'a, 'i>> {
    node.children().find(|n| n.has_tag_name(tag))
}

fn children<'a, 'i>(node: Node<'a, 'i>, tag: &'a str) -> impl Iterator<Item = Node<'a, 'i>> + 'a {
    node.children().filter(move |n| n.has_tag_name(tag))
}

/// `./Payload/Member`: the headers whose `Member` children a section or Structure part holds.
fn payload_members<'a, 'i>(part: Node<'a, 'i>) -> Vec<Node<'a, 'i>> {
    children(part, "Payload")
        .flat_map(|p| children(p, "Member"))
        .collect()
}

fn int(node: Node, name: &str, default: i64) -> Result<i64> {
    match node.attribute(name) {
        None => Ok(default),
        Some(text) => text
            .trim()
            .replace('_', "")
            .parse()
            .map_err(|_| CommentsError::Malformed(format!("{name}={text:?} is not a number"))),
    }
}

fn hex(text: &str) -> Option<u32> {
    let text = text.trim().replace('_', "");
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(&text);
    u32::from_str_radix(digits, 16).ok()
}

fn member_type(member: Node, target: Option<Node>) -> String {
    if let Some(explicit) = member.attribute("Type").filter(|t| !t.is_empty()) {
        return explicit.to_string();
    }
    if target.is_some_and(|t| t.attribute("Kind") == Some("Structure")) {
        return "Struct".into();
    }
    let Some(rid) = hex(member
        .attribute("RID")
        .filter(|r| !r.is_empty())
        .unwrap_or("0"))
    else {
        return String::new();
    };
    if rid & 0xffff_0000 == 0x0200_0000 {
        let id = rid & 0xffff;
        return SOFTDATATYPE
            .iter()
            .find(|(i, _)| *i == id)
            .map_or_else(|| format!("SoftType#{id}"), |(_, n)| String::from(*n));
    }
    format!("0x{rid:08X}")
}

fn subpart<'a, 'i>(
    member: Node,
    subparts: &[Node<'a, 'i>],
    seen: &[NodeId],
) -> Result<Option<Node<'a, 'i>>> {
    let index = int(member, "SubPartIndex", -1)?;
    Ok(usize::try_from(index)
        .ok()
        .and_then(|i| subparts.get(i).copied())
        .filter(|p| !seen.contains(&p.id())))
}

fn build_members(
    containers: &[Node],
    section: &str,
    subparts: &[Node],
    seen: &[NodeId],
    limits: &mut Limits,
) -> Result<Vec<Member>> {
    let mut out = Vec::new();
    for container in containers {
        for m in children(*container, "Member").filter(|m| m.attribute("RID").is_some()) {
            out.push(build_member(m, section, subparts, seen, limits)?);
        }
    }
    Ok(out)
}

fn build_member(
    m: Node,
    section: &str,
    subparts: &[Node],
    seen: &[NodeId],
    limits: &mut Limits,
) -> Result<Member> {
    if limits.used == limits.max_members {
        return Err(CommentsError::Limit(format!(
            "Block interface expands to more than {} members",
            limits.max_members
        )));
    }
    limits.used += 1;
    let target = subpart(m, subparts, seen)?;
    let rid_text = m.attribute("RID").filter(|r| !r.is_empty()).unwrap_or("0");
    let rid = hex(rid_text)
        .ok_or_else(|| CommentsError::Malformed(format!("RID={rid_text:?} is not a number")))?;
    Ok(Member {
        name: m.attribute("Name").unwrap_or("").to_string(),
        data_type: member_type(m, target),
        lid: int(m, "LID", 0)?,
        offset: int(m, "StdO", 0)?,
        rid,
        section: section.to_string(),
        fields: member_fields(target, section, subparts, seen, limits)?,
        id: int(m, "ID", 0)?,
        // a referenced, not embedded, type is a part with a Block but no Kind
        referenced_type: target
            .filter(|t| t.attribute("Kind").is_none_or(str::is_empty))
            .and_then(|t| t.attribute("Block"))
            .filter(|b| !b.is_empty())
            .map(String::from),
    })
}

fn member_fields(
    target: Option<Node>,
    section: &str,
    subparts: &[Node],
    seen: &[NodeId],
    limits: &mut Limits,
) -> Result<Vec<Member>> {
    let Some(target) = target else {
        return Ok(Vec::new());
    };
    if seen.len() >= limits.max_depth {
        return Err(CommentsError::Limit(format!(
            "Block interface nests deeper than {} levels",
            limits.max_depth
        )));
    }
    let kind = target.attribute("Kind").unwrap_or("");
    let mut inner = seen.to_vec();
    inner.push(target.id());
    if kind.ends_with("Source") {
        return parse_source_part(target, section, &inner, limits);
    }
    if kind == "Structure" {
        return build_members(&payload_members(target), section, subparts, &inner, limits);
    }
    Ok(Vec::new())
}

fn parse_source_part(
    part: Node,
    section: &str,
    seen: &[NodeId],
    limits: &mut Limits,
) -> Result<Vec<Member>> {
    let subparts: Vec<Node> = child(part, "SubParts")
        .map(|s| s.children().filter(Node::is_element).collect())
        .unwrap_or_default();
    let roots: Vec<Node> = children(part, "Payload")
        .flat_map(|p| children(p, "Root"))
        .collect();
    let mut members = build_members(&roots, section, &subparts, seen, limits)?;
    // FB, FC and OB: Root holds one header per section, which holds its variables itself
    // or selects the `*Section` part that does.
    let mut read: Vec<NodeId> = Vec::new();
    for root in &roots {
        for header in children(*root, "Member").filter(|m| m.attribute("RID").is_none()) {
            let name = header.attribute("Name").unwrap_or("");
            members.extend(build_members(&[header], name, &subparts, seen, limits)?);
            if let Some(target) = subpart(header, &subparts, seen)? {
                let kind = target.attribute("Kind").unwrap_or("");
                if let Some(section) = kind.strip_suffix("Section")
                    && !read.contains(&target.id())
                {
                    read.push(target.id());
                    members.extend(build_members(
                        &payload_members(target),
                        section,
                        &subparts,
                        seen,
                        limits,
                    )?);
                }
            }
        }
    }
    // a section part no header selects (corrupt SubPartIndex) is still read
    for sp in &subparts {
        if let Some(section) = sp.attribute("Kind").unwrap_or("").strip_suffix("Section")
            && !read.contains(&sp.id())
        {
            members.extend(build_members(
                &payload_members(*sp),
                section,
                &subparts,
                seen,
                limits,
            )?);
        }
    }
    Ok(members)
}

fn parse_xml<'a>(text: &'a str, what: &str) -> Result<Document<'a>> {
    Document::parse(text)
        .map_err(|e| CommentsError::Malformed(format!("{what} XML is not well-formed: {e}")))
}

impl BlockInterface {
    /// Parses a decompressed `<BlockInterface>` document. `max_members` caps the members
    /// at every level together and `max_depth` the nesting of parts.
    pub fn from_xml(text: &str, max_members: usize, max_depth: usize) -> Result<BlockInterface> {
        let document = parse_xml(text, "Block interface")?;
        let root = document.root_element();
        let mut references: BTreeSet<String> = BTreeSet::new();
        for node in root.descendants() {
            if node.has_tag_name("Part") {
                references.insert(node.attribute("Block").unwrap_or("").to_string());
            } else if node.has_tag_name("ExternalType") {
                references.insert(node.attribute("Name").unwrap_or("").to_string());
            } else if node.has_tag_name("Member")
                && let Some(block) = quoted_block(node.attribute("Type").unwrap_or(""))
            {
                references.insert(block.to_string());
            }
        }
        let mut primary = child(root, "Part");
        if let Some(p) = primary {
            references.remove(p.attribute("Block").unwrap_or(""));
        }
        references.remove("");
        let mut source = None;
        let mut kind = None;
        if let Some(p) = primary.filter(|p| p.attribute("Kind") == Some("Values")) {
            primary = children(p, "SubParts").find_map(|s| child(s, "Part"));
            if let Some(p) = primary
                && let Some(block) = p.attribute("Block").filter(|b| !b.is_empty())
            {
                let part_kind = p.attribute("Kind").unwrap_or("");
                if SOURCE_KINDS.contains(&part_kind) {
                    kind = Some(part_kind.to_string());
                    references.remove(block);
                    source = Some(block.to_string());
                }
            }
        }
        let mut limits = Limits {
            max_members,
            max_depth,
            used: 0,
        };
        let members = match primary {
            Some(p) => parse_source_part(p, "", &Vec::new(), &mut limits)?,
            None => Vec::new(),
        };
        Ok(BlockInterface {
            members,
            source,
            references,
            kind,
        })
    }

    /// The interface among a block's decompressed documents: the first interface
    /// dictionary present, or an empty interface.
    pub fn from_streams(
        streams: &[PresetStream],
        max_members: usize,
        max_depth: usize,
    ) -> Result<BlockInterface> {
        for kind in INTFDESC_KINDS {
            if let Some(stream) = streams.iter().find(|s| s.preset.kind == kind) {
                return BlockInterface::from_xml(&stream.text, max_members, max_depth);
            }
        }
        Ok(BlockInterface::default())
    }

    /// The `IntfDescTag` documents of a process area as an interface with its tags as
    /// members, each with its LID as id.
    pub fn from_tag_xml<'t>(texts: impl IntoIterator<Item = &'t str>) -> Result<BlockInterface> {
        let mut members = Vec::new();
        for text in texts {
            let document = parse_xml(text, "Tag interface")?;
            for ident in document
                .root_element()
                .descendants()
                .filter(|n| n.has_tag_name("Ident"))
            {
                let (Some(name), Some(lid)) = (ident.attribute("Name"), ident.attribute("LID"))
                else {
                    continue;
                };
                if name.is_empty() || lid.is_empty() || !lid.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let Ok(lid) = lid.parse::<i64>() else {
                    continue;
                };
                let udt = child(ident, "UserDataType")
                    .and_then(|u| u.text())
                    .filter(|t| !t.is_empty());
                members.push(Member {
                    name: name.to_string(),
                    data_type: udt.map(|u| format!("\"{u}\"")).unwrap_or_default(),
                    lid,
                    id: lid,
                    ..Member::default()
                });
            }
        }
        let references = members
            .iter()
            .filter(|m| !m.data_type.is_empty())
            .map(|m| m.element_type().to_string())
            .collect();
        Ok(BlockInterface {
            members,
            references,
            ..BlockInterface::default()
        })
    }
}

/// One segment of a LineComm path: a member id and, for an array element, its index
/// list (`51[0,0]`).
fn id_segment(segment: &str) -> Option<(i64, &str)> {
    let digits = segment.bytes().take_while(u8::is_ascii_digit).count();
    if !(1..=10).contains(&digits) {
        return None;
    }
    let (id, index) = segment.split_at(digits);
    if !index.is_empty() {
        let inner = index.strip_prefix('[')?.strip_suffix(']')?;
        for part in inner.split(',') {
            let number = part.strip_prefix('-').unwrap_or(part);
            if !(1..=10).contains(&number.len()) || !number.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
    }
    Some((id.parse().ok()?, index))
}

/// The dotted member names a LineComm id path refers to: each segment is a member id
/// among the fields of the previous segment's member, and an array element keeps its
/// index (`60:51[2]` is `motor.speeds[2]`). A member whose type the interface did not
/// embed continues in the members `types` holds for it. `None` when a segment is
/// malformed or names no member.
pub fn resolve_id_path(
    members: &[Member],
    id_path: &str,
    types: &BTreeMap<String, Vec<Member>>,
) -> Option<String> {
    let mut names: Vec<String> = Vec::new();
    let mut members = members;
    for segment in id_path.split(':') {
        let (id, index) = id_segment(segment)?;
        if id == 0 {
            return None;
        }
        let entry = members.iter().find(|m| m.id == id)?;
        let prefix = array_prefix(&entry.data_type);
        let dimensions = prefix.map_or(0, |p| entry.data_type[..p].matches(',').count() + 1);
        if !index.is_empty() && index.matches(',').count() + 1 != dimensions {
            return None;
        }
        names.push(format!("{}{index}", entry.name));
        members = if !entry.fields.is_empty() || &entry.data_type[prefix.unwrap_or(0)..] == "Struct"
        {
            &entry.fields
        } else {
            let key = entry
                .referenced_type
                .as_deref()
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| entry.element_type());
            types.get(key).map_or(&[][..], Vec::as_slice)
        };
    }
    Some(names.join("."))
}

/// Texts by language, in the order the PLC sent them.
pub type Texts = Vec<(String, String)>;

fn update(texts: &mut Texts, more: &Texts) {
    for (language, text) in more {
        match texts.iter_mut().find(|(l, _)| l == language) {
            Some(slot) => slot.1 = text.clone(),
            None => texts.push((language.clone(), text.clone())),
        }
    }
}

/// An insertion-ordered map from names to texts.
#[derive(Debug, Clone, Default)]
struct Entries {
    order: Vec<(String, Texts)>,
    index: BTreeMap<String, usize>,
}

impl Entries {
    fn get(&self, name: &str) -> Option<&Texts> {
        self.index.get(name).map(|i| &self.order[*i].1)
    }

    fn contains(&self, name: &str) -> bool {
        self.index.contains_key(name)
    }

    /// Adds or replaces an entry (a dict assignment).
    fn set(&mut self, name: String, texts: Texts) {
        match self.index.get(&name) {
            Some(i) => self.order[*i].1 = texts,
            None => {
                self.index.insert(name.clone(), self.order.len());
                self.order.push((name, texts));
            }
        }
    }

    /// Merges texts into an entry, language by language (`setdefault().update()`).
    fn update(&mut self, name: &str, texts: &Texts) {
        match self.index.get(name) {
            Some(i) => update(&mut self.order[*i].1, texts),
            None => self.set(name.to_string(), texts.clone()),
        }
    }
}

/// Comments keyed by the variable names `browse` returns, e.g. `Motors.speed[1]` or
/// `IArea.Start`.
#[derive(Debug, Clone, Default)]
pub struct Comments {
    entries: Entries,
    /// Every language a comment has, in the order first seen; the first is the default.
    pub languages_present: Vec<String>,
    /// For each name without indexes, the index offsets its entries keep.
    layouts: BTreeMap<String, BTreeSet<Vec<usize>>>,
}

/// `DB.m[1].s[2,3]` as `DB.m.s` and each index with its offset there.
fn split_indexes(name: &str) -> (String, Vec<(usize, &str)>) {
    let mut shape = String::new();
    let mut indexes = Vec::new();
    let mut last = 0;
    let mut position = 0;
    while let Some(open) = name[position..].find('[').map(|o| o + position) {
        let Some(close) = name[open..].find(']').map(|c| c + open) else {
            break;
        };
        shape.push_str(&name[last..open]);
        indexes.push((shape.len(), &name[open..=close]));
        last = close + 1;
        position = last;
    }
    shape.push_str(&name[last..]);
    (shape, indexes)
}

impl Comments {
    /// Comments from texts by name, in order; names without text are dropped.
    pub fn new(entries: Vec<(String, Texts)>) -> Comments {
        let mut languages_present: Vec<String> = Vec::new();
        for (_, texts) in &entries {
            for (language, _) in texts {
                if !languages_present.contains(language) {
                    languages_present.push(language.clone());
                }
            }
        }
        let rank = |language: &str| {
            languages_present
                .iter()
                .position(|l| l == language)
                .unwrap_or(0)
        };
        let mut stored = Entries::default();
        let mut layouts: BTreeMap<String, BTreeSet<Vec<usize>>> = BTreeMap::new();
        for (name, mut texts) in entries {
            if texts.is_empty() {
                continue;
            }
            texts.sort_by_key(|(l, _)| rank(l));
            let (shape, indexes) = split_indexes(&name);
            let mut offsets: Vec<usize> = indexes.iter().map(|(o, _)| *o).collect();
            offsets.dedup();
            layouts.entry(shape).or_default().insert(offsets);
            stored.set(name, texts);
        }
        Comments {
            entries: stored,
            languages_present,
            layouts,
        }
    }

    /// The text of `name` itself, in the first of `languages_present` it has.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries.get(name)?.first().map(|(_, t)| t.as_str())
    }

    /// Every name with its texts, in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Texts)> {
        self.entries.order.iter().map(|(n, t)| (n.as_str(), t))
    }

    pub fn len(&self) -> usize {
        self.entries.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.order.is_empty()
    }

    /// `name` and the names [`Comments::find`] falls back to, in the order tried.
    fn candidates(&self, name: &str) -> Vec<String> {
        let (shape, indexes) = split_indexes(name);
        let offsets: Vec<usize> = indexes.iter().map(|(o, _)| *o).collect();
        let Some(stored) = self.layouts.get(&shape) else {
            return Vec::new();
        };
        let mut layouts: Vec<&Vec<usize>> = stored
            .iter()
            .filter(|layout| layout.iter().all(|o| offsets.contains(o)))
            .collect();
        // the fewest dropped first, then the innermost
        let dropped = |layout: &Vec<usize>| {
            let mut d: Vec<usize> = offsets
                .iter()
                .enumerate()
                .filter(|(_, o)| !layout.contains(o))
                .map(|(i, _)| offsets.len() - 1 - i)
                .collect();
            d.sort_unstable();
            d
        };
        layouts.sort_by(|a, b| {
            b.len()
                .cmp(&a.len())
                .then_with(|| dropped(a).cmp(&dropped(b)))
        });
        layouts
            .into_iter()
            .map(|layout| {
                let mut out = String::new();
                let mut last = 0;
                for (offset, index) in &indexes {
                    if layout.contains(offset) {
                        out.push_str(&shape[last..*offset]);
                        out.push_str(index);
                        last = *offset;
                    }
                }
                out.push_str(&shape[last..]);
                out
            })
            .collect()
    }

    /// The text [`Comments::find`] returns for each language.
    pub fn languages(&self, name: &str) -> Texts {
        let mut merged: Texts = Vec::new();
        for candidate in self.candidates(name) {
            for (language, text) in self.entries.get(&candidate).into_iter().flatten() {
                if !merged.iter().any(|(l, _)| l == language) {
                    merged.push((language.clone(), text.clone()));
                }
            }
        }
        merged
    }

    /// The comment of a variable, of the array it is an element of, or of its field in
    /// every element: `DB.values[3]` falls back to `DB.values`, and
    /// `DB.motors[1].speed` to `DB.motors.speed`, the innermost indexes and the fewest
    /// dropped first. Without `language`, the first of `languages_present` any of these
    /// names has.
    pub fn find(&self, name: &str, language: Option<&str>) -> Option<String> {
        let texts = self.languages(name);
        let pick = |language: &str| {
            texts
                .iter()
                .find(|(l, _)| l == language)
                .map(|(_, t)| t.clone())
        };
        match language {
            Some(language) => pick(language),
            None => self.languages_present.iter().find_map(|l| pick(l)),
        }
    }
}

/// What one block or process area contributes.
#[derive(Debug, Clone)]
struct BlockComments {
    interface: BlockInterface,
    /// LineComm texts by id path; a process area's TagLineComm texts by LID.
    line_comments: Entries,
}

fn parse_comments(streams: &[PresetStream], kind: &str, key: &str) -> Result<Entries> {
    let mut comments = Entries::default();
    for stream in streams.iter().filter(|s| s.preset.kind == kind) {
        add_line_comments(&mut comments, &stream.text, kind, key)?;
    }
    Ok(comments)
}

/// The comments of a `LineComm` (`key` `Path`) or `TagLineComm` (`key` `RefID`) document:
/// each `Comment`'s key with its texts by language, in document order, a key seen again
/// updating its texts (s7commplus `_parse_comments`).
pub fn line_comments(text: &str, key: &str) -> Result<Vec<(String, Texts)>> {
    let mut comments = Entries::default();
    add_line_comments(&mut comments, text, "LineComm", key)?;
    Ok(comments.order)
}

fn add_line_comments(comments: &mut Entries, text: &str, kind: &str, key: &str) -> Result<()> {
    {
        let document = parse_xml(text, kind)?;
        for comment in document
            .root_element()
            .descendants()
            .filter(|n| n.has_tag_name("Comment"))
        {
            let Some(value) = comment.attribute(key) else {
                continue;
            };
            let mut texts: Texts = Vec::new();
            for entry in comment
                .descendants()
                .filter(|n| n.has_tag_name("DictEntry"))
            {
                if let Some(text) = entry.text() {
                    update(
                        &mut texts,
                        &alloc::vec![(
                            entry.attribute("Language").unwrap_or("").to_string(),
                            text.to_string()
                        )],
                    );
                }
            }
            if !texts.is_empty() {
                comments.update(value, &texts);
            }
        }
    }
    Ok(())
}

impl BlockComments {
    fn for_block(streams: &[PresetStream]) -> Result<BlockComments> {
        Ok(BlockComments {
            interface: BlockInterface::from_streams(streams, 250_000, 64)?,
            line_comments: parse_comments(streams, "LineComm", "Path")?,
        })
    }

    fn for_area(streams: &[PresetStream]) -> Result<BlockComments> {
        let interface = BlockInterface::from_tag_xml(
            streams
                .iter()
                .filter(|s| s.preset.kind == "IntfDescTag")
                .map(|s| s.text.as_str()),
        )?;
        Ok(BlockComments {
            interface,
            line_comments: parse_comments(streams, "TagLineComm", "RefID")?,
        })
    }
}

/// An object [`CommentCollector::add`] takes from an EXPLORE reply: a process area, or a
/// data block, FB or UDT with a name (s7commplus-lean `Comments.candidates`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub relation_id: u32,
    pub class_id: u32,
    pub name: String,
    /// A process area, whatever its class.
    pub area: bool,
    /// A data block, which resolving starts from.
    pub root: bool,
    /// The bytes of each of [`ATTRIBUTES`], empty for one the object lacks.
    pub documents: Vec<Vec<u8>>,
}

/// The objects [`CommentCollector::add`] takes from the decoded trees of an EXPLORE
/// reply, level by level as s7commplus walks the tree. An attribute sent twice keeps its
/// last value.
pub fn candidates(trees: &[Vec<Item>]) -> Vec<Candidate> {
    struct Object {
        depth: usize,
        rid: u32,
        class_id: u32,
        attributes: Vec<(u32, Vec<u8>)>,
    }
    let mut objects: Vec<Object> = Vec::new();
    for items in trees {
        let mut stack: Vec<usize> = Vec::new();
        for item in items {
            match item {
                Item::ObjectStart {
                    relation_id,
                    class_id,
                    ..
                } => {
                    stack.push(objects.len());
                    objects.push(Object {
                        depth: stack.len(),
                        rid: *relation_id,
                        class_id: *class_id,
                        attributes: Vec::new(),
                    });
                }
                Item::ObjectEnd => {
                    stack.pop();
                }
                Item::Attribute(id, value) => {
                    if let Some(&top) = stack.last() {
                        let attributes = &mut objects[top].attributes;
                        match attributes.iter_mut().find(|(a, _)| a == id) {
                            Some(slot) => slot.1 = value.raw_bytes(),
                            None => attributes.push((*id, value.raw_bytes())),
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // breadth first, as s7commplus walks the tree
    let mut order: Vec<usize> = (0..objects.len()).collect();
    order.sort_by_key(|i| objects[*i].depth);
    let mut out = Vec::new();
    for i in order {
        let object = &objects[i];
        let raw = |id: u32| {
            object
                .attributes
                .iter()
                .find(|(a, _)| *a == id)
                .map_or_else(Vec::new, |(_, v)| v.clone())
        };
        let name = object_name(&raw(ids::OBJECT_VARIABLE_TYPE_NAME));
        let area = area_name(object.rid).is_some();
        let block_class = [class::DB, class::FB, UDT_CLASS].contains(&object.class_id);
        if !area && !(block_class && !name.is_empty()) {
            continue;
        }
        out.push(Candidate {
            relation_id: object.rid,
            class_id: object.class_id,
            name,
            area,
            root: object.class_id == class::DB
                && object.rid & 0xffff_0000 == ids::DB_ACCESS_AREA_BASE,
            documents: ATTRIBUTES.iter().map(|id| raw(*id)).collect(),
        });
    }
    out
}

/// Collects the names, interfaces and comments of the blocks and process areas of
/// EXPLORE replies, and resolves the comments onto variable names. Sans-IO: explore the
/// program with [`ATTRIBUTES`], [`CommentCollector::add`] the decoded reply, then
/// [`CommentCollector::resolve`].
#[derive(Debug, Clone, Default)]
pub struct CommentCollector {
    roots: Vec<String>,
    blocks: BTreeMap<String, BlockComments>,
    areas: Vec<(u32, BlockComments)>,
    /// Objects whose documents were corrupt and are skipped, with why.
    pub skipped: Vec<(u32, String)>,
}

fn area_name(rid: u32) -> Option<&'static str> {
    PROCESS_AREAS
        .iter()
        .find(|(_, a, _)| *a == rid)
        .map(|(n, _, _)| *n)
}

impl CommentCollector {
    pub fn new() -> CommentCollector {
        CommentCollector::default()
    }

    /// Adds the blocks and process areas of the decoded trees of an EXPLORE reply, at
    /// any depth. A block added again with its documents replaces the one before.
    pub fn add(&mut self, trees: &[Vec<Item>]) {
        for candidate in candidates(trees) {
            // an S7-1500 puts a version before each stream and its checksum after it
            let streams: Vec<PresetStream> = candidate
                .documents
                .iter()
                .flat_map(|d| crate::blob::preset_streams(d))
                .collect();
            self.add_streams(&candidate, &streams);
        }
    }

    /// Adds one object [`candidates`] gives, with the decompressed documents of its
    /// attributes.
    pub fn add_streams(&mut self, candidate: &Candidate, streams: &[PresetStream]) {
        if candidate.root && !self.roots.contains(&candidate.name) {
            self.roots.push(candidate.name.clone());
        }
        if streams.is_empty() {
            return;
        }
        let parsed = if candidate.area {
            BlockComments::for_area(streams)
        } else {
            BlockComments::for_block(streams)
        };
        let rid = candidate.relation_id;
        match parsed {
            Ok(block) if candidate.area => match self.areas.iter_mut().find(|(r, _)| *r == rid) {
                Some(slot) => slot.1 = block,
                None => self.areas.push((rid, block)),
            },
            Ok(block) => {
                self.blocks.insert(candidate.name.clone(), block);
            }
            Err(e) => self.skipped.push((rid, e.to_string())),
        }
    }

    /// Resolves the comments of the data blocks and process areas added so far. A
    /// member typed with a UDT or an FB takes that block's comments, and a DB those of
    /// the FB or UDT it is declared with; comments a block writes itself win, language
    /// by language. `max_comments` caps the names over every block and copy, and
    /// `max_depth` the levels of blocks typed with blocks.
    pub fn resolve(&self, max_comments: usize, max_depth: usize) -> Result<Comments> {
        let mut resolver = Resolver {
            blocks: &self.blocks,
            types: self
                .blocks
                .iter()
                .map(|(n, b)| (n.clone(), b.interface.members.clone()))
                .collect(),
            max_comments,
            max_depth,
            count: 0,
            resolving: Vec::new(),
            resolved: BTreeMap::new(),
        };
        let mut result = Entries::default();
        for name in &self.roots {
            if self.blocks.contains_key(name) {
                for (path, texts) in resolver.block(name)?.order {
                    result.set(format!("{name}.{path}"), texts);
                }
            }
        }
        for (rid, area) in &self.areas {
            let area_name = area_name(*rid).unwrap_or("");
            for (path, texts) in resolver.comments(area)?.order {
                resolver.merge(&mut result, &format!("{area_name}.{path}"), &texts)?;
            }
        }
        Ok(Comments::new(result.order))
    }
}

struct Resolver<'a> {
    blocks: &'a BTreeMap<String, BlockComments>,
    types: BTreeMap<String, Vec<Member>>,
    max_comments: usize,
    max_depth: usize,
    count: usize,
    resolving: Vec<String>,
    resolved: BTreeMap<String, Entries>,
}

impl Resolver<'_> {
    fn merge(&mut self, comments: &mut Entries, name: &str, texts: &Texts) -> Result<()> {
        if !comments.contains(name) {
            self.count += 1;
            if self.count > self.max_comments {
                return Err(CommentsError::Limit(format!(
                    "Comments resolve to more than {} names",
                    self.max_comments
                )));
            }
        }
        comments.update(name, texts);
        Ok(())
    }

    fn block(&mut self, name: &str) -> Result<Entries> {
        if let Some(done) = self.resolved.get(name) {
            return Ok(done.clone());
        }
        if self.resolving.len() > self.max_depth {
            return Err(CommentsError::Limit(format!(
                "Blocks typed with blocks nest deeper than {} levels",
                self.max_depth
            )));
        }
        let block = &self.blocks[name];
        self.resolving.push(name.to_string());
        let comments = self.comments(block);
        self.resolving.pop();
        let comments = comments?;
        self.resolved.insert(name.to_string(), comments.clone());
        Ok(comments)
    }

    fn comments(&mut self, block: &BlockComments) -> Result<Entries> {
        let mut comments = Entries::default();
        let mut own = Vec::new();
        own_members(&block.interface.members, "", &mut own);
        for (owner_path, member) in own {
            if let Some(typed_with) = member.typed_block() {
                // a block on the way down is typed with itself: its copy would never end
                if self.blocks.contains_key(typed_with)
                    && !self.resolving.iter().any(|r| r == typed_with)
                {
                    for (path, texts) in self.block(typed_with)?.order {
                        self.merge(&mut comments, &format!("{owner_path}.{path}"), &texts)?;
                    }
                }
            }
        }
        let inherited = block
            .interface
            .source
            .as_ref()
            .and_then(|s| self.blocks.get(s))
            .map(|b| b.line_comments.clone())
            .unwrap_or_default();
        for line_comments in [&inherited, &block.line_comments] {
            for (id_path, texts) in &line_comments.order {
                if let Some(name) = resolve_id_path(&block.interface.members, id_path, &self.types)
                    .filter(|n| !n.is_empty())
                {
                    self.merge(&mut comments, &name, texts)?;
                }
            }
        }
        Ok(comments)
    }
}

/// Every member a block declares itself, inline Struct fields included, with its name
/// path; the fields of a member typed with a UDT or an FB belong to that block.
fn own_members<'m>(members: &'m [Member], prefix: &str, out: &mut Vec<(String, &'m Member)>) {
    for member in members {
        let path = format!("{prefix}{}", member.name);
        out.push((path.clone(), member));
        if member.typed_block().is_none() && member.element_type() == "Struct" {
            own_members(&member.fields, &format!("{path}."), out);
        }
    }
}
