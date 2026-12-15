//! Vartype and varname lists of type-information objects, following s7commplus-lean
//! `TypeInfo.lean` (s7commplus `typeinfo.py`).
//!
//! Both are blocked lists: blocks that each start with a big-endian 16-bit length, closed
//! by a block of length 0. The first block of a vartype list starts with a 4-byte FirstId.
//! An element must end exactly at its block's end, and a name must be followed by a zero.

use crate::DecodeError;
use crate::cursor::Cursor;
use alloc::vec::Vec;

/// The size of each POffsetInfoType, by the selector in bits 12-15 of the attribute flags.
pub fn offset_info_size(kind: u8) -> usize {
    match kind {
        0 => 104,
        1 | 8 => 4,
        2 | 9 => 12,
        3 | 10 => 20,
        4 | 11 => 68,
        5 | 12 => 32,
        6 | 13 => 48,
        7 | 14 => 96,
        15 => 40,
        _ => 0,
    }
}

/// One vartype entry: a 12-byte header and its POffsetInfoType.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VartypeElement {
    pub header: [u8; 12],
    pub offset_info: Vec<u8>,
}

impl VartypeElement {
    pub fn lid(&self) -> u32 {
        u32::from_le_bytes([
            self.header[0],
            self.header[1],
            self.header[2],
            self.header[3],
        ])
    }
    pub fn symbol_crc(&self) -> u32 {
        u32::from_le_bytes([
            self.header[4],
            self.header[5],
            self.header[6],
            self.header[7],
        ])
    }
    pub fn softdatatype(&self) -> u8 {
        self.header[8]
    }
    pub fn attribute_flags(&self) -> u16 {
        u16::from_be_bytes([self.header[9], self.header[10]])
    }
    pub fn bit_offset_flags(&self) -> u8 {
        self.header[11]
    }
    /// The POffsetInfoType selector.
    pub fn kind(&self) -> u8 {
        self.header[9] >> 4
    }
    /// A little-endian 32-bit word of the offset info, 0 past its end.
    pub fn info_u32(&self, index: usize) -> u32 {
        match self.offset_info.get(index..index + 4) {
            Some(b) => u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            None => 0,
        }
    }
    /// A little-endian 16-bit word of the offset info, 0 past its end.
    pub fn info_u16(&self, index: usize) -> u16 {
        match self.offset_info.get(index..index + 2) {
            Some(b) => u16::from_le_bytes([b[0], b[1]]),
            None => 0,
        }
    }
}

/// A blocked list: the first block's prefix and the elements of each block.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Blocked<T> {
    pub first_prefix: Vec<u8>,
    pub blocks: Vec<Vec<T>>,
}

impl<T> Blocked<T> {
    /// Every element, block after block.
    pub fn elements(&self) -> impl Iterator<Item = &T> {
        self.blocks.iter().flatten()
    }
}

pub type VartypeList = Blocked<VartypeElement>;
pub type VarnameList = Blocked<Vec<u8>>;

fn encode_blocked<T>(list: &Blocked<T>, out: &mut Vec<u8>, encode: impl Fn(&T, &mut Vec<u8>)) {
    for (index, block) in list.blocks.iter().enumerate() {
        let mut body = Vec::new();
        if index == 0 {
            body.extend_from_slice(&list.first_prefix);
        }
        for e in block {
            encode(e, &mut body);
        }
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(&body);
    }
    out.extend_from_slice(&[0, 0]);
}

impl VartypeList {
    pub fn encode(&self, out: &mut Vec<u8>) {
        encode_blocked(self, out, |e, o| {
            o.extend_from_slice(&e.header);
            o.extend_from_slice(&e.offset_info);
        });
    }
}

impl VarnameList {
    pub fn encode(&self, out: &mut Vec<u8>) {
        encode_blocked(self, out, |name, o| {
            o.push(name.len() as u8);
            o.extend_from_slice(name);
            o.push(0);
        });
    }
}

fn decode_vartype_element(cursor: &mut Cursor) -> Result<VartypeElement, DecodeError> {
    let header: [u8; 12] = cursor.array()?;
    let offset_info = cursor.bytes(offset_info_size(header[9] >> 4))?.to_vec();
    Ok(VartypeElement {
        header,
        offset_info,
    })
}

fn decode_varname(cursor: &mut Cursor) -> Result<Vec<u8>, DecodeError> {
    let length = cursor.u8()?;
    let name = cursor.bytes(length as usize)?.to_vec();
    if cursor.u8()? != 0 {
        return Err(DecodeError::Invalid {
            offset: cursor.offset() - 1,
            what: "name not followed by a zero byte",
        });
    }
    Ok(name)
}

fn decode_until_end<T>(
    body: &[u8],
    start: usize,
    decode: &impl Fn(&mut Cursor) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    let mut cursor = Cursor::at(body, start);
    let mut out = Vec::new();
    while !cursor.is_empty() {
        out.push(decode(&mut cursor)?);
    }
    Ok(out)
}

fn decode_blocked<T>(
    cursor: &mut Cursor,
    prefix_size: usize,
    decode: impl Fn(&mut Cursor) -> Result<T, DecodeError>,
) -> Result<Blocked<T>, DecodeError> {
    let length = cursor.u16be()?;
    if length == 0 {
        return Ok(Blocked {
            first_prefix: Vec::new(),
            blocks: Vec::new(),
        });
    }
    let body = cursor.bytes(length as usize)?;
    if body.len() < prefix_size {
        return Err(cursor.invalid("list block shorter than its prefix"));
    }
    let mut blocks = alloc::vec![decode_until_end(body, prefix_size, &decode)?];
    loop {
        let length = cursor.u16be()?;
        if length == 0 {
            break;
        }
        let body = cursor.bytes(length as usize)?;
        blocks.push(decode_until_end(body, 0, &decode)?);
    }
    Ok(Blocked {
        first_prefix: body[..prefix_size].to_vec(),
        blocks,
    })
}

/// Decodes a vartype list after its `0xAB` tag.
pub fn decode_vartype_list(cursor: &mut Cursor) -> Result<VartypeList, DecodeError> {
    decode_blocked(cursor, 4, decode_vartype_element)
}

/// Decodes a varname list after its `0xAC` tag.
pub fn decode_varname_list(cursor: &mut Cursor) -> Result<VarnameList, DecodeError> {
    decode_blocked(cursor, 0, decode_varname)
}
