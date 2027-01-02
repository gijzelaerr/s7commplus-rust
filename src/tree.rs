//! Attribute values and the object tree, following s7commplus-lean `Tree.lean`.
//!
//! A value is a scalar PValue, a fixed-size array (flags `0x10`, `0x20` or `0x90`), an array of
//! BLOBs, or a sparse array (flags `0x40`) of BLOBs or WSTRINGs. A struct is flags `0x00`,
//! datatype `0x17`, a big-endian struct id, members and a `0x00` terminator.
//!
//! The tree is read as a flat sequence of items with a stack of open objects and structs.

use crate::cursor::Cursor;
use crate::pvalue::{self, PValue, datatype};
use crate::typeinfo::{self, VarnameList, VartypeList};
use crate::{DecodeError, vlq};
use alloc::vec::Vec;

/// The element size of an array datatype, or 0 when arrays of it are not accepted.
pub fn array_element_size(dt: u8) -> usize {
    use datatype::*;
    match dt {
        BOOL | USINT | BYTE | SINT => 1,
        UINT | WORD | INT => 2,
        REAL | RID => 4,
        LREAL | TIMESTAMP => 8,
        _ => 0,
    }
}

/// An attribute or member value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Scalar(PValue),
    /// A fixed-size array: the element datatype and the elements' bytes.
    Array {
        datatype: u8,
        elements: Vec<u8>,
    },
    /// An array of BLOBs.
    BlobArray(Vec<PValue>),
    /// A sparse array: nonzero keys and values of one datatype.
    Sparse {
        datatype: u8,
        entries: Vec<(u32, PValue)>,
    },
}

impl Value {
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Value::Scalar(v) => v.encode(out),
            Value::BlobArray(values) => {
                out.extend_from_slice(&[0x10, datatype::BLOB]);
                vlq::put_u32(out, values.len() as u32);
                for v in values {
                    v.encode_body(out);
                }
            }
            Value::Sparse { datatype, entries } => {
                out.extend_from_slice(&[0x40, *datatype]);
                for (key, v) in entries {
                    vlq::put_u32(out, *key);
                    v.encode_body(out);
                }
                vlq::put_u32(out, 0);
            }
            Value::Array { datatype, elements } => {
                out.extend_from_slice(&[0x10, *datatype]);
                let size = array_element_size(*datatype).max(1);
                vlq::put_u32(out, (elements.len() / size) as u32);
                out.extend_from_slice(elements);
            }
        }
    }

    /// The value's bytes as s7commplus `decode_pvalue_to_bytes` returns them.
    pub fn raw_bytes(&self) -> Vec<u8> {
        match self {
            Value::Scalar(v) => v.raw_bytes(),
            Value::Array { elements, .. } => elements.clone(),
            Value::BlobArray(values) => values.iter().flat_map(|v| v.raw_bytes()).collect(),
            Value::Sparse { entries, .. } => {
                entries.iter().flat_map(|(_, v)| v.raw_bytes()).collect()
            }
        }
    }

    /// The scalar, if this is one.
    pub fn scalar(&self) -> Option<&PValue> {
        match self {
            Value::Scalar(v) => Some(v),
            _ => None,
        }
    }
}

fn decode_array(cursor: &mut Cursor) -> Result<Value, DecodeError> {
    cursor.u8()?;
    let dt = cursor.u8()?;
    let size = array_element_size(dt);
    if size == 0 {
        return Err(cursor.invalid("unsupported array element datatype"));
    }
    let count = cursor.vlq_u32()? as usize;
    let length = count.checked_mul(size).ok_or(DecodeError::Truncated)?;
    let elements = cursor.bytes(length)?.to_vec();
    Ok(Value::Array {
        datatype: dt,
        elements,
    })
}

fn decode_blob_array(cursor: &mut Cursor) -> Result<Value, DecodeError> {
    cursor.u8()?;
    cursor.u8()?;
    let count = cursor.vlq_u32()?;
    let mut values = Vec::new();
    for _ in 0..count {
        values.push(pvalue::decode_blob_body(cursor)?);
    }
    Ok(Value::BlobArray(values))
}

fn decode_sparse(cursor: &mut Cursor) -> Result<Value, DecodeError> {
    cursor.u8()?;
    let dt = cursor.u8()?;
    if dt != datatype::BLOB && dt != datatype::WSTRING {
        return Err(DecodeError::Invalid {
            offset: cursor.offset() - 1,
            what: "unsupported sparse array datatype",
        });
    }
    let mut entries = Vec::new();
    loop {
        let key = cursor.vlq_u32()?;
        if key == 0 {
            break;
        }
        entries.push((key, pvalue::decode_body(dt, cursor)?));
    }
    Ok(Value::Sparse {
        datatype: dt,
        entries,
    })
}

/// Decodes a scalar, a fixed-size array, an array of BLOBs or a sparse array.
pub fn decode_value(cursor: &mut Cursor) -> Result<Value, DecodeError> {
    let flags = cursor.peek().ok_or(DecodeError::Truncated)?;
    // 0x20 is an address array: an S7-1500 sends its project languages so
    if matches!(flags, 0x10 | 0x20 | 0x90) {
        let (_, dt) = cursor.peek2().ok_or(DecodeError::Truncated)?;
        if dt == datatype::BLOB {
            decode_blob_array(cursor)
        } else {
            decode_array(cursor)
        }
    } else if flags == 0x40 {
        decode_sparse(cursor)
    } else {
        pvalue::decode(cursor).map(Value::Scalar)
    }
}

/// A frame of the object-tree stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    Object,
    Struct,
}

/// One element of an object tree.
#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    ObjectStart {
        relation_id: u32,
        class_id: u32,
        class_flags: u32,
        attribute_id: u32,
        attribute_flags: u32,
    },
    ObjectEnd,
    Attribute(u32, Value),
    AttributeStruct(u32, u32),
    Relation(u32, u32),
    Vartypes(VartypeList),
    Varnames(VarnameList),
    Member(u32, Value),
    MemberStruct(u32, u32),
    StructEnd,
}

fn struct_header(out: &mut Vec<u8>, struct_id: u32) {
    out.extend_from_slice(&[0x00, datatype::STRUCT]);
    out.extend_from_slice(&struct_id.to_be_bytes());
}

impl Item {
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Item::ObjectStart {
                relation_id,
                class_id,
                class_flags,
                attribute_id,
                attribute_flags,
            } => {
                out.push(0xa1);
                out.extend_from_slice(&relation_id.to_be_bytes());
                vlq::put_u32(out, *class_id);
                vlq::put_u32(out, *class_flags);
                vlq::put_u32(out, *attribute_id);
                if *attribute_id != 0 {
                    vlq::put_u32(out, *attribute_flags);
                }
            }
            Item::ObjectEnd => out.push(0xa2),
            Item::Attribute(id, v) => {
                out.push(0xa3);
                vlq::put_u32(out, *id);
                v.encode(out);
            }
            Item::AttributeStruct(id, sid) => {
                out.push(0xa3);
                vlq::put_u32(out, *id);
                struct_header(out, *sid);
            }
            Item::Relation(id, target) => {
                out.push(0xa4);
                vlq::put_u32(out, *id);
                out.extend_from_slice(&target.to_be_bytes());
            }
            Item::Vartypes(list) => {
                out.push(0xab);
                list.encode(out);
            }
            Item::Varnames(list) => {
                out.push(0xac);
                list.encode(out);
            }
            Item::Member(key, v) => {
                vlq::put_u32(out, *key);
                v.encode(out);
            }
            Item::MemberStruct(key, sid) => {
                vlq::put_u32(out, *key);
                struct_header(out, *sid);
            }
            Item::StructEnd => out.push(0x00),
        }
    }
}

/// The stack after an item, or `None` when the item cannot follow.
pub fn step(stack: &mut Vec<Frame>, item: &Item) -> bool {
    match stack.last() {
        None => {
            if matches!(item, Item::ObjectStart { .. }) {
                stack.push(Frame::Object);
                true
            } else {
                false
            }
        }
        Some(Frame::Object) => match item {
            Item::ObjectStart { .. } => {
                stack.push(Frame::Object);
                true
            }
            Item::ObjectEnd => {
                stack.pop();
                true
            }
            Item::AttributeStruct(..) => {
                stack.push(Frame::Struct);
                true
            }
            Item::Attribute(..) | Item::Relation(..) | Item::Vartypes(..) | Item::Varnames(..) => {
                true
            }
            _ => false,
        },
        Some(Frame::Struct) => match item {
            Item::Member(..) => true,
            Item::MemberStruct(..) => {
                stack.push(Frame::Struct);
                true
            }
            Item::StructEnd => {
                stack.pop();
                true
            }
            _ => false,
        },
    }
}

enum Slot {
    Struct(u32),
    Value(Value),
}

fn decode_slot(cursor: &mut Cursor) -> Result<Slot, DecodeError> {
    let (flags, dt) = cursor.peek2().ok_or(DecodeError::Truncated)?;
    if flags == 0x00 && dt == datatype::STRUCT {
        cursor.skip(2)?;
        Ok(Slot::Struct(cursor.u32be()?))
    } else {
        decode_value(cursor).map(Slot::Value)
    }
}

/// Decodes one item. Outside a struct it is an object element; inside a struct a member
/// or the struct terminator.
pub fn decode_item(top: Frame, cursor: &mut Cursor) -> Result<Item, DecodeError> {
    match top {
        Frame::Object => {
            let tag = cursor.u8()?;
            match tag {
                0xa1 => {
                    let relation_id = cursor.u32be()?;
                    let class_id = cursor.vlq_u32()?;
                    let class_flags = cursor.vlq_u32()?;
                    let attribute_id = cursor.vlq_u32()?;
                    let attribute_flags = if attribute_id == 0 {
                        0
                    } else {
                        cursor.vlq_u32()?
                    };
                    Ok(Item::ObjectStart {
                        relation_id,
                        class_id,
                        class_flags,
                        attribute_id,
                        attribute_flags,
                    })
                }
                0xa2 => Ok(Item::ObjectEnd),
                0xa3 => {
                    let id = cursor.vlq_u32()?;
                    Ok(match decode_slot(cursor)? {
                        Slot::Struct(sid) => Item::AttributeStruct(id, sid),
                        Slot::Value(v) => Item::Attribute(id, v),
                    })
                }
                0xa4 => {
                    let id = cursor.vlq_u32()?;
                    Ok(Item::Relation(id, cursor.u32be()?))
                }
                0xab => Ok(Item::Vartypes(typeinfo::decode_vartype_list(cursor)?)),
                0xac => Ok(Item::Varnames(typeinfo::decode_varname_list(cursor)?)),
                _ => Err(DecodeError::Invalid {
                    offset: cursor.offset() - 1,
                    what: "unsupported object element",
                }),
            }
        }
        Frame::Struct => {
            if cursor.peek().ok_or(DecodeError::Truncated)? == 0x00 {
                cursor.skip(1)?;
                return Ok(Item::StructEnd);
            }
            let key = cursor.vlq_u32()?;
            if key == 0 {
                return Err(cursor.invalid("struct member key 0"));
            }
            Ok(match decode_slot(cursor)? {
                Slot::Struct(sid) => Item::MemberStruct(key, sid),
                Slot::Value(v) => Item::Member(key, v),
            })
        }
    }
}

/// Decodes one complete object tree, starting with `A1` and ending when it closes.
pub fn decode_tree(cursor: &mut Cursor) -> Result<Vec<Item>, DecodeError> {
    let mut stack = Vec::new();
    let mut items = Vec::new();
    loop {
        let top = stack.last().copied().unwrap_or(Frame::Object);
        let item = decode_item(top, cursor)?;
        if !step(&mut stack, &item) {
            return Err(cursor.invalid("object tree element out of place"));
        }
        items.push(item);
        if stack.is_empty() {
            return Ok(items);
        }
    }
}

/// Appends the items' encodings.
pub fn encode_items(items: &[Item], out: &mut Vec<u8>) {
    for item in items {
        item.encode(out);
    }
}

/// An object of a decoded tree, built from its items.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Object {
    pub relation_id: u32,
    pub class_id: u32,
    pub class_flags: u32,
    pub attribute_id: u32,
    pub attributes: Vec<(u32, Attr)>,
    pub relations: Vec<(u32, u32)>,
    pub vartypes: Option<VartypeList>,
    pub varnames: Option<VarnameList>,
    pub children: Vec<Object>,
}

/// An attribute's value: a value or a struct of members.
#[derive(Debug, Clone, PartialEq)]
pub enum Attr {
    Value(Value),
    Struct(u32, Vec<(u32, Attr)>),
}

impl Attr {
    pub fn value(&self) -> Option<&Value> {
        match self {
            Attr::Value(v) => Some(v),
            Attr::Struct(..) => None,
        }
    }
}

impl Object {
    /// The last attribute with this id.
    pub fn attribute(&self, id: u32) -> Option<&Attr> {
        self.attributes
            .iter()
            .rev()
            .find(|(i, _)| *i == id)
            .map(|(_, a)| a)
    }

    /// The scalar of the last attribute with this id.
    pub fn scalar(&self, id: u32) -> Option<&PValue> {
        self.attribute(id)?.value()?.scalar()
    }

    /// Every object in this tree, depth first, this one first.
    pub fn walk<'a>(&'a self, out: &mut Vec<&'a Object>) {
        out.push(self);
        for child in &self.children {
            child.walk(out);
        }
    }

    /// Builds the object from a closed item sequence; `None` when the items do not form one
    /// object, or nest deeper than 64 levels.
    pub fn from_items(items: &[Item]) -> Option<Object> {
        if nesting(items) > MAX_DEPTH {
            return None;
        }
        let mut index = 0;
        let object = build_object(items, &mut index)?;
        (index == items.len()).then_some(object)
    }
}

/// Deepest nesting [`Object::from_items`] accepts: it, [`Object::walk`] and dropping the
/// object recurse, and a PLC must not be able to exhaust the stack.
const MAX_DEPTH: usize = 64;

/// How deep the objects and structs of `items` nest.
fn nesting(items: &[Item]) -> usize {
    let (mut depth, mut deepest) = (0usize, 0);
    for item in items {
        match item {
            Item::ObjectStart { .. } | Item::AttributeStruct(..) | Item::MemberStruct(..) => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            Item::ObjectEnd | Item::StructEnd => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

fn build_struct(items: &[Item], index: &mut usize) -> Option<Vec<(u32, Attr)>> {
    let mut members = Vec::new();
    loop {
        let item = items.get(*index)?;
        *index += 1;
        match item {
            Item::Member(key, v) => members.push((*key, Attr::Value(v.clone()))),
            Item::MemberStruct(key, sid) => {
                let inner = build_struct(items, index)?;
                members.push((*key, Attr::Struct(*sid, inner)));
            }
            Item::StructEnd => return Some(members),
            _ => return None,
        }
    }
}

fn build_object(items: &[Item], index: &mut usize) -> Option<Object> {
    let mut object = match items.get(*index)? {
        Item::ObjectStart {
            relation_id,
            class_id,
            class_flags,
            attribute_id,
            ..
        } => Object {
            relation_id: *relation_id,
            class_id: *class_id,
            class_flags: *class_flags,
            attribute_id: *attribute_id,
            ..Object::default()
        },
        _ => return None,
    };
    *index += 1;
    loop {
        match items.get(*index)? {
            Item::ObjectEnd => {
                *index += 1;
                return Some(object);
            }
            Item::ObjectStart { .. } => {
                let child = build_object(items, index)?;
                object.children.push(child);
            }
            Item::Attribute(id, v) => {
                object.attributes.push((*id, Attr::Value(v.clone())));
                *index += 1;
            }
            Item::AttributeStruct(id, sid) => {
                *index += 1;
                let members = build_struct(items, index)?;
                object.attributes.push((*id, Attr::Struct(*sid, members)));
            }
            Item::Relation(id, target) => {
                object.relations.push((*id, *target));
                *index += 1;
            }
            Item::Vartypes(list) => {
                object.vartypes = Some(list.clone());
                *index += 1;
            }
            Item::Varnames(list) => {
                object.varnames = Some(list.clone());
                *index += 1;
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn deep_nesting_is_refused() {
        let nested = |depth: usize| {
            let start = Item::ObjectStart {
                relation_id: 1,
                class_id: 2,
                class_flags: 0,
                attribute_id: 0,
                attribute_flags: 0,
            };
            let mut items = vec![start; depth];
            items.extend(vec![Item::ObjectEnd; depth]);
            items
        };
        assert!(Object::from_items(&nested(64)).is_some());
        assert!(Object::from_items(&nested(65)).is_none());
        assert!(Object::from_items(&nested(1_000_000)).is_none());
    }

    #[test]
    fn tree_round_trip() {
        let items = vec![
            Item::ObjectStart {
                relation_id: 1,
                class_id: 2,
                class_flags: 3,
                attribute_id: 4,
                attribute_flags: 5,
            },
            Item::Attribute(233, Value::Scalar(PValue::UDInt(7))),
            Item::AttributeStruct(300, 0x1234),
            Item::Member(
                1,
                Value::Array {
                    datatype: datatype::USINT,
                    elements: vec![1, 2],
                },
            ),
            Item::StructEnd,
            Item::Relation(9, 10),
            Item::ObjectEnd,
        ];
        let mut bytes = Vec::new();
        encode_items(&items, &mut bytes);
        let mut cursor = Cursor::new(&bytes);
        assert_eq!(decode_tree(&mut cursor), Ok(items.clone()));
        assert!(cursor.is_empty());
        let object = Object::from_items(&items).unwrap();
        assert_eq!(object.scalar(233), Some(&PValue::UDInt(7)));
    }
}
