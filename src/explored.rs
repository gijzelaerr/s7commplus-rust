//! Lookups in the objects of an EXPLORE reply, shared by its readers.

use crate::DecodeError;
use crate::pvalue::PValue;
use crate::tree::{Item, Object, Value};
use alloc::string::String;
use alloc::vec::Vec;

pub(crate) const fn invalid(what: &'static str) -> DecodeError {
    DecodeError::Invalid { offset: 0, what }
}

/// The object with a relation id in the trees of a reply.
pub(crate) fn object(trees: &[Vec<Item>], relation_id: u32) -> Result<Object, DecodeError> {
    for items in trees {
        let root = Object::from_items(items).ok_or(invalid("malformed object tree"))?;
        let mut all = Vec::new();
        root.walk(&mut all);
        if let Some(found) = all.into_iter().find(|o| o.relation_id == relation_id) {
            return Ok(found.clone());
        }
    }
    Err(invalid("the reply does not hold the object asked for"))
}

pub(crate) fn blob_data(value: &PValue) -> Option<&[u8]> {
    match value {
        PValue::Blob { data, .. } | PValue::TypedBlob { data, .. } => Some(data),
        _ => None,
    }
}

/// A BLOB attribute.
pub(crate) fn blob(object: &Object, id: u32) -> Option<&[u8]> {
    object.scalar(id).and_then(blob_data)
}

/// The BLOBs of a sparse array by key; of a repeated key the last one counts.
pub(crate) fn sparse_blobs(object: &Object, id: u32) -> Vec<&[u8]> {
    let Some(Value::Sparse { entries, .. }) = object.attribute(id).and_then(|a| a.value()) else {
        return Vec::new();
    };
    let last: alloc::collections::BTreeMap<u32, &PValue> =
        entries.iter().map(|(key, value)| (*key, value)).collect();
    last.into_values().filter_map(blob_data).collect()
}

/// A BLOB attribute, or the first BLOB of a sparse array that holds something.
pub(crate) fn first_blob(object: &Object, id: u32) -> Vec<u8> {
    blob(object, id)
        .or_else(|| {
            sparse_blobs(object, id)
                .into_iter()
                .find(|data| !data.is_empty())
        })
        .unwrap_or_default()
        .to_vec()
}

/// An integer attribute that is not negative.
pub(crate) fn unsigned(object: &Object, id: u32) -> Option<u64> {
    match object.scalar(id)? {
        PValue::Bool(_) => None,
        value => u64::try_from(value.as_i128()?).ok(),
    }
}

/// A Bool attribute.
pub(crate) fn boolean(object: &Object, id: u32) -> Option<bool> {
    match object.scalar(id)? {
        PValue::Bool(value) => Some(*value != 0),
        _ => None,
    }
}

/// A WString attribute; empty without one.
pub(crate) fn text(object: &Object, id: u32) -> String {
    match object.scalar(id) {
        Some(PValue::WString(raw)) => String::from_utf8_lossy(raw).into_owned(),
        _ => String::new(),
    }
}

/// Whether an XML element has a name, in no namespace.
pub(crate) fn named(node: &roxmltree::Node, name: &str) -> bool {
    node.is_element() && node.tag_name().name() == name && node.tag_name().namespace().is_none()
}

/// The text of an XML element before its first child element.
pub(crate) fn element_text(node: roxmltree::Node) -> String {
    node.children()
        .take_while(|n| !n.is_element())
        .filter(|n| n.is_text())
        .filter_map(|n| n.text())
        .collect()
}

/// A decimal number as Python's `int()` reads it.
pub(crate) fn python_int(text: &str) -> Option<i64> {
    let text = text.trim();
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if !digits
        .split('_')
        .all(|group| !group.is_empty() && group.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    text.replace('_', "").parse().ok()
}
