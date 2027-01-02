//! The symbolic tag tree of `browse`: type-information objects expanded under each
//! data block and process area, and flattened into readable tags, as s7commplus
//! `typeinfo.build_tree` and `build_flat_list` do.

use crate::tree::Item;
use crate::typeinfo::VartypeElement;
use alloc::string::String;
use alloc::vec::Vec;

/// PLC software datatype ids (s7commplus `typeinfo.Softdatatype`).
pub mod softdatatype {
    pub const VOID: u8 = 0;
    pub const BOOL: u8 = 1;
    pub const BYTE: u8 = 2;
    pub const CHAR: u8 = 3;
    pub const WORD: u8 = 4;
    pub const INT: u8 = 5;
    pub const DWORD: u8 = 6;
    pub const DINT: u8 = 7;
    pub const REAL: u8 = 8;
    pub const DATE: u8 = 9;
    pub const TIMEOFDAY: u8 = 10;
    pub const TIME: u8 = 11;
    pub const S5TIME: u8 = 12;
    pub const DATEANDTIME: u8 = 14;
    pub const STRING: u8 = 19;
    pub const POINTER: u8 = 20;
    pub const ANY: u8 = 22;
    pub const BBOOL: u8 = 40;
    pub const LREAL: u8 = 48;
    pub const ULINT: u8 = 49;
    pub const LINT: u8 = 50;
    pub const LWORD: u8 = 51;
    pub const USINT: u8 = 52;
    pub const UINT: u8 = 53;
    pub const UDINT: u8 = 54;
    pub const SINT: u8 = 55;
    pub const WCHAR: u8 = 61;
    pub const WSTRING: u8 = 62;
    pub const LTIME: u8 = 64;
    pub const LTOD: u8 = 65;
    pub const LDT: u8 = 66;
    pub const DTL: u8 = 67;
    pub const REMOTE: u8 = 96;
}
use softdatatype as sdt;

const NAMES: &[(u8, &str)] = &[
    (0, "VOID"),
    (1, "BOOL"),
    (2, "BYTE"),
    (3, "CHAR"),
    (4, "WORD"),
    (5, "INT"),
    (6, "DWORD"),
    (7, "DINT"),
    (8, "REAL"),
    (9, "DATE"),
    (10, "TIMEOFDAY"),
    (11, "TIME"),
    (12, "S5TIME"),
    (14, "DATEANDTIME"),
    (15, "INTERNETTIME"),
    (16, "ARRAY"),
    (17, "STRUCT"),
    (18, "ENDSTRUCT"),
    (19, "STRING"),
    (20, "POINTER"),
    (21, "MULTIFB"),
    (22, "ANY"),
    (23, "BLOCKFB"),
    (24, "BLOCKFC"),
    (25, "BLOCKDB"),
    (26, "BLOCKSDB"),
    (28, "COUNTER"),
    (29, "TIMER"),
    (40, "BBOOL"),
    (48, "LREAL"),
    (49, "ULINT"),
    (50, "LINT"),
    (51, "LWORD"),
    (52, "USINT"),
    (53, "UINT"),
    (54, "UDINT"),
    (55, "SINT"),
    (61, "WCHAR"),
    (62, "WSTRING"),
    (63, "VARIANT"),
    (64, "LTIME"),
    (65, "LTOD"),
    (66, "LDT"),
    (67, "DTL"),
    (96, "REMOTE"),
    (128, "AOMIDENT"),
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
    (200, "OPC_UA_LOCALIZEDTEXTENCODINGMASK"),
    (201, "OPC_UA_BYTESTRINGACTUALLENGTH"),
    (208, "DB_ANY"),
    (209, "DB_WWW"),
    (210, "DB_DYN"),
];

/// The name s7commplus gives a software datatype, if it has one.
pub fn softdatatype_name(code: u8) -> Option<&'static str> {
    NAMES.iter().find(|(c, _)| *c == code).map(|(_, n)| *n)
}

/// Whether `browse` emits a leaf of this datatype as a readable tag.
pub fn is_supported(code: u8) -> bool {
    matches!(
        code,
        1..=14 | 19 | 20 | 22 | 40 | 48..=55 | 61 | 62 | 64..=66 | 128..=130 | 134
            | 144..=156 | 160..=164 | 168..=171 | 173..=175 | 192 | 193 | 195..=197
            | 200 | 201 | 208..=210
    ) && code != 13
}

/// The element stride of a datatype; `string_len` is the declared STRING/WSTRING length.
pub fn datatype_size(code: u8, string_len: u32) -> u32 {
    match code {
        1 | 2 | 3 | 52 | 55 | 40 | 200 => 1,
        4
        | 5
        | 53
        | 9
        | 12
        | 61
        | 144..=156
        | 160..=164
        | 168..=170
        | 173..=175
        | 192
        | 193
        | 195..=197
        | 208..=210 => 2,
        6 | 7 | 8 | 10 | 11 | 54 | 128..=130 | 134 | 171 | 201 => 4,
        48..=51 | 14 | 64..=66 => 8,
        sdt::DTL => 12,
        sdt::POINTER => 6,
        sdt::ANY | sdt::REMOTE => 10,
        sdt::STRING => string_len + 2,
        sdt::WSTRING => 2 * (string_len + 2),
        _ => 0,
    }
}

/// A POffsetInfoType, decoded (s7commplus `typeinfo.OffsetInfo`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OffsetInfo {
    pub opt_addr: u32,
    pub nonopt_addr: u32,
    pub unspecified1: u32,
    pub array_lower_bound: i32,
    pub array_element_count: u32,
    pub mdim_lower_bounds: [i32; 6],
    pub mdim_element_count: [u32; 6],
    pub opt_struct_size: u32,
    pub relation_id: u32,
    pub is_1dim: bool,
    pub is_mdim: bool,
    pub has_relation: bool,
}

impl OffsetInfo {
    /// Decodes the offset info of a vartype element.
    pub fn of(vte: &VartypeElement) -> OffsetInfo {
        let u16_at = |i| u32::from(vte.info_u16(i));
        let u32_at = |i| vte.info_u32(i);
        let i32_at = |i| vte.info_u32(i) as i32;
        let mut oi = OffsetInfo::default();
        let mdim = |oi: &mut OffsetInfo, at: usize| {
            for k in 0..6 {
                oi.mdim_lower_bounds[k] = i32_at(at + 4 * k);
                oi.mdim_element_count[k] = u32_at(at + 24 + 4 * k);
            }
        };
        let array = |oi: &mut OffsetInfo| {
            oi.unspecified1 = u16_at(0);
            oi.opt_addr = u32_at(4);
            oi.nonopt_addr = u32_at(8);
            oi.array_lower_bound = i32_at(12);
            oi.array_element_count = u32_at(16);
        };
        match vte.kind() {
            1 => {
                oi.nonopt_addr = u16_at(0);
                oi.opt_addr = u16_at(2);
            }
            8 => {
                oi.opt_addr = u16_at(0);
                oi.nonopt_addr = u16_at(2);
            }
            2 | 9 => {
                // The struct-member form (2) sends the two lengths swapped.
                oi.unspecified1 = if vte.kind() == 2 {
                    u16_at(2)
                } else {
                    u16_at(0)
                };
                oi.opt_addr = u32_at(4);
                oi.nonopt_addr = u32_at(8);
            }
            3 | 10 => {
                array(&mut oi);
                oi.is_1dim = true;
            }
            4 | 11 => {
                array(&mut oi);
                mdim(&mut oi, 20);
                oi.is_mdim = true;
            }
            5 | 12 | 15 => {
                oi.unspecified1 = u16_at(0);
                oi.opt_addr = u32_at(4);
                oi.nonopt_addr = u32_at(8);
                oi.relation_id = u32_at(12);
                oi.has_relation = true;
            }
            6 | 13 => {
                array(&mut oi);
                oi.opt_struct_size = u32_at(24);
                oi.relation_id = u32_at(28);
                oi.has_relation = true;
                oi.is_1dim = true;
            }
            7 | 14 => {
                array(&mut oi);
                mdim(&mut oi, 20);
                oi.opt_struct_size = u32_at(72);
                oi.relation_id = u32_at(76);
                oi.has_relation = true;
                oi.is_mdim = true;
            }
            0 => {
                oi.unspecified1 = u16_at(0);
                oi.opt_addr = u32_at(4);
                oi.nonopt_addr = u32_at(8);
                oi.relation_id = u32_at(12);
                oi.array_element_count = u32_at(32 + 8);
                mdim(&mut oi, 56);
                oi.has_relation = true;
            }
            _ => {}
        }
        oi
    }
}

/// A type-information object: its relation id, members and TCOM size (attribute 1502).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TypeObject {
    pub relation_id: u32,
    pub vartypes: Vec<VartypeElement>,
    pub names: Vec<String>,
    pub tcom_size: u32,
    /// The raw bytes of attribute 529 (VariableTypeStructModificationTime), where the
    /// PLC reports it.
    pub modification_time: Option<Vec<u8>>,
}

/// VariableTypeStructModificationTime (s7commplus `Ids`).
pub const TYPE_MODIFICATION_TIME: u32 = 529;

/// A browse root: a data block or a process area, and its type-info object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub name: String,
    pub access_id: u32,
    pub type_info_rid: u32,
}

/// The process areas `browse` adds: name, access RID and synthetic type-info id.
pub const PROCESS_AREAS: [(&str, u32, u32); 5] = [
    ("IArea", 80, 0x9001_0000),
    ("QArea", 81, 0x9002_0000),
    ("MArea", 82, 0x9003_0000),
    ("S7Timers", 84, 0x9005_0000),
    ("S7Counters", 83, 0x9006_0000),
];

/// The flags of a tag's declaration: what TIA Portal's block editor shows for it. A tag inside
/// a struct, UDT, array or FB instance has those of the block's own member, whatever the flags
/// in the reusable type say.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeclaredFlags {
    /// [`VartypeElement::attribute_flags`].
    pub attributes: u16,
    /// [`VartypeElement::bit_offset_flags`].
    pub bit_offset: u8,
}

impl DeclaredFlags {
    /// "Retain": the value is kept when the CPU loses power.
    pub fn retain(self) -> bool {
        self.bit_offset & 0x80 != 0
    }
    /// "Accessible from HMI/OPC UA/Web API".
    pub fn accessible(self) -> bool {
        self.attributes & 0x200 != 0
    }
    /// "Writable from HMI/OPC UA/Web API". The PLC does not refuse a write without it.
    pub fn writable(self) -> bool {
        self.attributes & 0x600 == 0x200
    }
    /// "Visible in HMI engineering".
    pub fn visible(self) -> bool {
        self.attributes & 0xa00 == 0xa00
    }
}

/// A readable tag (s7commplus `typeinfo.VarInfo` and the `browse()` dict).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VarInfo {
    pub name: String,
    /// `AREA.LID.LID…` in hex, for [`crate::subscription::SubscriptionItem::from_access_sequence`].
    pub access_sequence: String,
    pub softdatatype: u8,
    pub opt_address: u32,
    pub opt_bitoffset: u8,
    pub nonopt_address: u32,
    pub nonopt_bitoffset: u8,
    pub symbol_crc: u32,
    /// (lower bound, count) per array dimension on the path.
    pub array_dimensions: Vec<(i32, u32)>,
    pub string_length: u32,
    /// Whether the tag is retentive, and what an HMI may do with it.
    pub declared: DeclaredFlags,
}

impl VarInfo {
    /// The access area and LID path of the access sequence.
    pub fn address(&self) -> Option<(u32, Vec<u32>)> {
        let mut parts = self.access_sequence.split('.');
        let area = u32::from_str_radix(parts.next()?, 16).ok()?;
        let lids = parts
            .map(|p| u32::from_str_radix(p, 16).ok())
            .collect::<Option<Vec<_>>>()?;
        Some((area, lids))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Root,
    Member,
    Array,
    StructArray,
}

#[derive(Debug, Clone)]
struct Node {
    kind: Kind,
    name: String,
    access_id: u32,
    softdatatype: u8,
    vte: Option<(VartypeElement, OffsetInfo)>,
    offset_opt: u32,
    offset_nonopt: u32,
    bit_nonopt: u8,
    children: Vec<Node>,
}

impl Node {
    fn new(kind: Kind, name: String, access_id: u32, softdatatype: u8) -> Node {
        Node {
            kind,
            name,
            access_id,
            softdatatype,
            vte: None,
            offset_opt: 0,
            offset_nonopt: 0,
            bit_nonopt: 0,
            children: Vec::new(),
        }
    }
}

/// How deep type objects may nest (a malformed or cyclic type-info tree stops here).
const MAX_DEPTH: usize = 32;
/// The most tags a browse produces.
const MAX_TAGS: usize = 1_000_000;

fn find(objects: &[TypeObject], relation_id: u32) -> Option<&TypeObject> {
    objects.iter().find(|o| o.relation_id == relation_id)
}

fn nonopt_element(vte: &VartypeElement, access_id: u32, offset: u32) -> (u32, u8) {
    if vte.softdatatype() == sdt::BOOL {
        (access_id / 8, (access_id % 8) as u8)
    } else {
        (offset, 0)
    }
}

struct Builder<'a> {
    objects: &'a [TypeObject],
    nodes: usize,
}

impl Builder<'_> {
    fn add_subnodes(&mut self, node: &mut Node, object: &TypeObject, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        for (i, vte) in object.vartypes.iter().enumerate() {
            if self.nodes > MAX_TAGS {
                return;
            }
            let name = object.names.get(i).cloned().unwrap_or_default();
            let oi = OffsetInfo::of(vte);
            let mut sub = Node::new(Kind::Member, name, vte.lid(), vte.softdatatype());
            sub.vte = Some((vte.clone(), oi.clone()));
            self.nodes += 1;
            if oi.is_1dim {
                for elem in 0..oi.array_element_count {
                    if self.nodes > MAX_TAGS {
                        break;
                    }
                    self.nodes += 1;
                    let label =
                        alloc::format!("[{}]", i64::from(elem) + i64::from(oi.array_lower_bound));
                    if oi.has_relation {
                        let struct_type = find(self.objects, oi.relation_id);
                        let stride = struct_type.map_or(0, |t| t.tcom_size);
                        let mut a = Node::new(Kind::StructArray, label, elem, vte.softdatatype());
                        a.vte = sub.vte.clone();
                        a.offset_opt = elem.wrapping_mul(oi.opt_struct_size);
                        a.offset_nonopt = elem.wrapping_mul(stride);
                        if let Some(t) = struct_type {
                            self.add_subnodes(&mut a, t, depth + 1);
                        }
                        sub.children.push(a);
                    } else {
                        let stride = datatype_size(vte.softdatatype(), oi.unspecified1);
                        let (off, bit) = nonopt_element(vte, elem, elem.wrapping_mul(stride));
                        let mut a = Node::new(Kind::Array, label, elem, vte.softdatatype());
                        a.vte = sub.vte.clone();
                        a.offset_opt = elem.wrapping_mul(stride);
                        a.offset_nonopt = off;
                        a.bit_nonopt = bit;
                        sub.children.push(a);
                    }
                }
            } else if oi.is_mdim {
                self.add_mdim(&mut sub, vte, &oi, depth);
            } else if oi.has_relation
                && let Some(t) = find(self.objects, oi.relation_id)
            {
                self.add_subnodes(&mut sub, t, depth + 1);
            }
            node.children.push(sub);
        }
    }

    fn add_mdim(&mut self, sub: &mut Node, vte: &VartypeElement, oi: &OffsetInfo, depth: usize) {
        let counts = oi.mdim_element_count;
        let lowers = oi.mdim_lower_bounds;
        let dims = counts.iter().filter(|c| **c > 0).count();
        let struct_type = if oi.has_relation {
            find(self.objects, oi.relation_id)
        } else {
            None
        };
        let stride = if oi.has_relation {
            struct_type.map_or(0, |t| t.tcom_size)
        } else {
            datatype_size(vte.softdatatype(), oi.unspecified1)
        };
        let mut xx = [0u32; 6];
        let mut arr_id: u32 = 0;
        for n in 1..=oi.array_element_count {
            if self.nodes > MAX_TAGS {
                break;
            }
            self.nodes += 1;
            let indices: Vec<String> = (0..dims)
                .rev()
                .map(|j| alloc::format!("{}", i64::from(xx[j]) + i64::from(lowers[j])))
                .collect();
            let label = alloc::format!("[{}]", indices.join(","));
            let elem_off = (n - 1).wrapping_mul(stride);
            if oi.has_relation {
                let mut a = Node::new(Kind::StructArray, label, arr_id, vte.softdatatype());
                a.vte = sub.vte.clone();
                a.offset_opt = (n - 1).wrapping_mul(oi.opt_struct_size);
                a.offset_nonopt = elem_off;
                if let Some(t) = struct_type {
                    self.add_subnodes(&mut a, t, depth + 1);
                }
                sub.children.push(a);
            } else {
                let (off, bit) = nonopt_element(vte, arr_id, elem_off);
                let mut a = Node::new(Kind::Array, label, arr_id, vte.softdatatype());
                a.vte = sub.vte.clone();
                a.offset_opt = elem_off;
                a.offset_nonopt = off;
                a.bit_nonopt = bit;
                sub.children.push(a);
            }
            xx[0] += 1;
            if matches!(vte.softdatatype(), sdt::BOOL | sdt::BBOOL)
                && xx[0] >= counts[0]
                && !counts[0].is_multiple_of(8)
            {
                arr_id = arr_id.wrapping_add(8 - (xx[0] % 8));
            }
            for dim in 0..5 {
                if xx[dim] >= counts[dim] {
                    xx[dim] = 0;
                    xx[dim + 1] += 1;
                }
            }
            arr_id = arr_id.wrapping_add(1);
        }
    }
}

fn dimensions(vte: &Option<(VartypeElement, OffsetInfo)>) -> Vec<(i32, u32)> {
    let Some((_, oi)) = vte else {
        return Vec::new();
    };
    if oi.is_mdim {
        oi.mdim_lower_bounds
            .iter()
            .zip(oi.mdim_element_count.iter())
            .filter(|(_, c)| **c > 0)
            .map(|(l, c)| (*l, *c))
            .collect()
    } else if oi.is_1dim {
        Vec::from([(oi.array_lower_bound, oi.array_element_count)])
    } else {
        Vec::new()
    }
}

#[allow(clippy::too_many_arguments)]
fn walk(
    node: &Node,
    names: &str,
    access: &str,
    mut opt: u32,
    mut nonopt: u32,
    dims: &[(i32, u32)],
    declared: Option<DeclaredFlags>,
    out: &mut Vec<VarInfo>,
) {
    let declared = declared.or_else(|| {
        node.vte.as_ref().map(|(vte, _)| DeclaredFlags {
            attributes: vte.attribute_flags(),
            bit_offset: vte.bit_offset_flags(),
        })
    });
    let (names, access) = match node.kind {
        Kind::Root => (
            alloc::format!("{names}{}", node.name),
            alloc::format!("{access}{:X}", node.access_id),
        ),
        Kind::Array => (
            alloc::format!("{names}{}", node.name),
            alloc::format!("{access}.{:X}", node.access_id),
        ),
        Kind::StructArray => (
            alloc::format!("{names}{}", node.name),
            alloc::format!("{access}.{:X}.1", node.access_id),
        ),
        Kind::Member => (
            alloc::format!("{names}.{}", node.name),
            alloc::format!("{access}.{:X}", node.access_id),
        ),
    };
    let mut dims = dims.to_vec();
    if matches!(node.kind, Kind::Array | Kind::StructArray) {
        dims.extend(dimensions(&node.vte));
    }
    if !node.children.is_empty() {
        match (node.kind, &node.vte) {
            (Kind::Array, Some((_, oi))) => {
                opt = oi.opt_addr;
                nonopt = oi.nonopt_addr;
            }
            (Kind::StructArray, _) => {
                opt = opt.wrapping_add(node.offset_opt);
                nonopt = nonopt.wrapping_add(node.offset_nonopt);
            }
            (_, Some((_, oi))) => {
                opt = opt.wrapping_add(oi.opt_addr);
                nonopt = nonopt.wrapping_add(oi.nonopt_addr);
            }
            _ => {}
        }
        for child in &node.children {
            let (mut co, mut cn) = (opt, nonopt);
            if child.kind == Kind::Array {
                co = co.wrapping_add(child.offset_opt);
                cn = cn.wrapping_add(child.offset_nonopt);
            }
            walk(child, &names, &access, co, cn, &dims, declared, out);
        }
        return;
    }
    if !is_supported(node.softdatatype) || out.len() >= MAX_TAGS {
        return;
    }
    let mut info = VarInfo {
        name: names,
        access_sequence: access,
        softdatatype: node.softdatatype,
        array_dimensions: dims,
        declared: declared.unwrap_or_default(),
        ..VarInfo::default()
    };
    if let Some((vte, oi)) = &node.vte {
        info.symbol_crc = vte.symbol_crc();
        info.string_length = oi.unspecified1;
        if node.kind == Kind::Array {
            info.opt_address = opt;
            info.nonopt_address = nonopt;
        } else {
            info.opt_address = opt.wrapping_add(oi.opt_addr);
            info.nonopt_address = nonopt.wrapping_add(oi.nonopt_addr);
        }
        let flags = vte.attribute_flags();
        let bits = vte.bit_offset_flags();
        let attribute_bit = (flags & 0x07) as u8;
        if node.softdatatype == sdt::BOOL {
            // A top-level member (POffsetInfoType 8) keeps both bits in the
            // BitoffsetinfoFlags, standard in bits 4..6 and optimized in bits 0..2 (an
            // S7-1500, FW V2.9; s7commplus-python #310); a struct member keeps its bit in
            // the AttributeFlags.
            let top_level = flags >> 12 == 8;
            info.opt_bitoffset = if top_level {
                bits & 0x07
            } else {
                attribute_bit
            };
            info.nonopt_bitoffset = if top_level || bits & 0x08 != 0 {
                (bits & 0x70) >> 4
            } else {
                attribute_bit
            };
        } else if node.softdatatype == sdt::BBOOL {
            info.opt_bitoffset = bits & 0x07;
        }
        if node.kind == Kind::Array && node.softdatatype == sdt::BOOL {
            info.nonopt_bitoffset = node.bit_nonopt;
        }
    }
    out.push(info);
}

/// Expands each root against the type objects and flattens the result into tags.
pub fn build(roots: &[Root], objects: &[TypeObject]) -> Vec<VarInfo> {
    let mut builder = Builder { objects, nodes: 0 };
    let mut out = Vec::new();
    for root in roots {
        let mut node = Node::new(Kind::Root, root.name.clone(), root.access_id, 0);
        if let Some(object) = find(objects, root.type_info_rid) {
            builder.add_subnodes(&mut node, object, 0);
        }
        if !node.children.is_empty() {
            walk(&node, "", "", 0, 0, &[], None, &mut out);
        }
    }
    out
}

/// The TCOM (standard-access) size of a type-info object.
const TI_TCOM_SIZE: u32 = 1502;

/// Collects the type objects (with members or a TCOM size) of an object tree.
pub fn collect_type_objects(items: &[Item], out: &mut Vec<TypeObject>) {
    let mut stack: Vec<TypeObject> = Vec::new();
    for item in items {
        match item {
            Item::ObjectStart { relation_id, .. } => stack.push(TypeObject {
                relation_id: *relation_id,
                ..TypeObject::default()
            }),
            Item::Attribute(TI_TCOM_SIZE, value) => {
                if let (Some(top), Some(size)) =
                    (stack.last_mut(), value.scalar().and_then(|v| v.as_i128()))
                {
                    top.tcom_size = size as u32;
                }
            }
            Item::Attribute(TYPE_MODIFICATION_TIME, value) => {
                if let Some(top) = stack.last_mut() {
                    top.modification_time = Some(value.raw_bytes());
                }
            }
            Item::Vartypes(list) => {
                if let Some(top) = stack.last_mut() {
                    top.vartypes = list.elements().cloned().collect();
                }
            }
            Item::Varnames(list) => {
                if let Some(top) = stack.last_mut() {
                    top.names = list
                        .elements()
                        .map(|n| String::from_utf8_lossy(n).into_owned())
                        .collect();
                }
            }
            Item::ObjectEnd => {
                if let Some(top) = stack.pop()
                    && (!top.vartypes.is_empty() || top.tcom_size != 0)
                {
                    out.push(top);
                }
            }
            _ => {}
        }
    }
}

/// The type objects of an EXPLORE reply payload of the type-information container.
pub fn type_objects_from_explore(payload: &[u8]) -> Result<Vec<TypeObject>, crate::DecodeError> {
    let mut out = Vec::new();
    for items in crate::message::explore_trees(payload)? {
        collect_type_objects(&items, &mut out);
    }
    Ok(out)
}
