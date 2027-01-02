//! Typed scalar values (PValues): a flags byte, a datatype byte and the value.
//!
//! Follows s7commplus-lean `PValue.lean`: fixed-width types are big-endian, UDINT, AID,
//! ULINT, DINT, LINT and TIMESPAN are VLQs, a BLOB is a root id, (for a root id of 2 or
//! more an eight-byte header and VLQ flags `0x02`, `0x03` or `0x83`), a length and the
//! bytes, and a WSTRING is a length and the UTF-8 bytes.

use crate::cursor::Cursor;
use crate::{DecodeError, vlq};
use alloc::vec::Vec;

/// Datatype bytes.
pub mod datatype {
    pub const NULL: u8 = 0x00;
    pub const BOOL: u8 = 0x01;
    pub const USINT: u8 = 0x02;
    pub const UINT: u8 = 0x03;
    pub const UDINT: u8 = 0x04;
    pub const ULINT: u8 = 0x05;
    pub const SINT: u8 = 0x06;
    pub const INT: u8 = 0x07;
    pub const DINT: u8 = 0x08;
    pub const LINT: u8 = 0x09;
    pub const BYTE: u8 = 0x0a;
    pub const WORD: u8 = 0x0b;
    pub const DWORD: u8 = 0x0c;
    pub const LWORD: u8 = 0x0d;
    pub const REAL: u8 = 0x0e;
    pub const LREAL: u8 = 0x0f;
    pub const TIMESTAMP: u8 = 0x10;
    pub const TIMESPAN: u8 = 0x11;
    pub const RID: u8 = 0x12;
    pub const AID: u8 = 0x13;
    pub const BLOB: u8 = 0x14;
    pub const WSTRING: u8 = 0x15;
    pub const STRUCT: u8 = 0x17;
    pub const S7STRING: u8 = 0x19;
}

/// A scalar value.
#[derive(Debug, Clone, PartialEq)]
pub enum PValue {
    Null,
    Bool(u8),
    USInt(u8),
    UInt(u16),
    UDInt(u32),
    ULInt(u64),
    SInt(i8),
    Int(i16),
    DInt(i32),
    LInt(i64),
    Byte(u8),
    Word(u16),
    DWord(u32),
    LWord(u64),
    Real(f32),
    LReal(f64),
    Timestamp(u64),
    Timespan(i64),
    Rid(u32),
    Aid(u32),
    /// A BLOB with root id 0 or 1.
    Blob {
        root: u32,
        data: Vec<u8>,
    },
    /// A type-safe BLOB: root id 2 or more, an eight-byte header and flags.
    TypedBlob {
        root: u32,
        header: u64,
        flags: u32,
        data: Vec<u8>,
    },
    /// UTF-8 bytes, not checked.
    WString(Vec<u8>),
}

impl PValue {
    /// The datatype byte.
    pub fn datatype(&self) -> u8 {
        use datatype::*;
        match self {
            PValue::Null => NULL,
            PValue::Bool(_) => BOOL,
            PValue::USInt(_) => USINT,
            PValue::UInt(_) => UINT,
            PValue::UDInt(_) => UDINT,
            PValue::ULInt(_) => ULINT,
            PValue::SInt(_) => SINT,
            PValue::Int(_) => INT,
            PValue::DInt(_) => DINT,
            PValue::LInt(_) => LINT,
            PValue::Byte(_) => BYTE,
            PValue::Word(_) => WORD,
            PValue::DWord(_) => DWORD,
            PValue::LWord(_) => LWORD,
            PValue::Real(_) => REAL,
            PValue::LReal(_) => LREAL,
            PValue::Timestamp(_) => TIMESTAMP,
            PValue::Timespan(_) => TIMESPAN,
            PValue::Rid(_) => RID,
            PValue::Aid(_) => AID,
            PValue::Blob { .. } | PValue::TypedBlob { .. } => BLOB,
            PValue::WString(_) => WSTRING,
        }
    }

    /// Appends the value bytes after the flags and datatype.
    pub fn encode_body(&self, out: &mut Vec<u8>) {
        match self {
            PValue::Null => {}
            PValue::Bool(v) | PValue::USInt(v) | PValue::Byte(v) => out.push(*v),
            PValue::SInt(v) => out.push(*v as u8),
            PValue::UInt(v) | PValue::Word(v) => out.extend_from_slice(&v.to_be_bytes()),
            PValue::Int(v) => out.extend_from_slice(&v.to_be_bytes()),
            PValue::UDInt(v) | PValue::Aid(v) => vlq::put_u32(out, *v),
            PValue::ULInt(v) => vlq::put_u64(out, *v),
            PValue::DInt(v) => vlq::put_i32(out, *v),
            PValue::LInt(v) | PValue::Timespan(v) => vlq::put_i64(out, *v),
            PValue::DWord(v) | PValue::Rid(v) => out.extend_from_slice(&v.to_be_bytes()),
            PValue::LWord(v) | PValue::Timestamp(v) => out.extend_from_slice(&v.to_be_bytes()),
            PValue::Real(v) => out.extend_from_slice(&v.to_bits().to_be_bytes()),
            PValue::LReal(v) => out.extend_from_slice(&v.to_bits().to_be_bytes()),
            PValue::Blob { root, data } => {
                vlq::put_u32(out, *root);
                put_bytes(out, data);
            }
            PValue::TypedBlob {
                root,
                header,
                flags,
                data,
            } => {
                vlq::put_u32(out, *root);
                out.extend_from_slice(&header.to_be_bytes());
                vlq::put_u32(out, *flags);
                if *flags == 0 {
                    out.extend_from_slice(data);
                    out.push(0);
                } else {
                    put_bytes(out, data);
                }
            }
            PValue::WString(data) => put_bytes(out, data),
        }
    }

    /// Appends the scalar encoding: flags `0x00`, the datatype and the body.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(0x00);
        out.push(self.datatype());
        self.encode_body(out);
    }

    /// The scalar encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    /// The value as big-endian bytes, as s7commplus `decode_pvalue_to_bytes` returns them:
    /// VLQ integers widened to 4 or 8 bytes, a BLOB's or WSTRING's data.
    pub fn raw_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            PValue::UDInt(v) | PValue::Aid(v) => out.extend_from_slice(&v.to_be_bytes()),
            PValue::DInt(v) => out.extend_from_slice(&v.to_be_bytes()),
            PValue::ULInt(v) => out.extend_from_slice(&v.to_be_bytes()),
            PValue::LInt(v) | PValue::Timespan(v) => out.extend_from_slice(&v.to_be_bytes()),
            PValue::Blob { data, .. } | PValue::TypedBlob { data, .. } | PValue::WString(data) => {
                out.extend_from_slice(data)
            }
            other => other.encode_body(&mut out),
        }
        out
    }

    /// The value as a signed integer, for the integer datatypes (as Python's `int()`).
    pub fn as_i128(&self) -> Option<i128> {
        Some(match self {
            PValue::Bool(v) => i128::from(*v != 0),
            PValue::USInt(v) | PValue::Byte(v) => i128::from(*v),
            PValue::SInt(v) => i128::from(*v),
            PValue::UInt(v) | PValue::Word(v) => i128::from(*v),
            PValue::Int(v) => i128::from(*v),
            PValue::UDInt(v) | PValue::Aid(v) | PValue::DWord(v) | PValue::Rid(v) => i128::from(*v),
            PValue::DInt(v) => i128::from(*v),
            PValue::ULInt(v) | PValue::LWord(v) | PValue::Timestamp(v) => i128::from(*v),
            PValue::LInt(v) | PValue::Timespan(v) => i128::from(*v),
            _ => return None,
        })
    }
}

/// Appends a VLQ length and the bytes.
pub fn put_bytes(out: &mut Vec<u8>, data: &[u8]) {
    vlq::put_u32(out, data.len() as u32);
    out.extend_from_slice(data);
}

/// Reads a VLQ length and that many bytes.
pub fn read_bytes<'a>(cursor: &mut Cursor<'a>) -> Result<&'a [u8], DecodeError> {
    let length = cursor.vlq_u32()?;
    cursor.bytes(length as usize)
}

/// Whether type-safe BLOB flags are accepted.
fn typed_blob_flags(flags: u32) -> bool {
    matches!(flags, 0x02 | 0x03 | 0x83)
}

/// What a type-safe BLOB with flags 0 holds instead of a length and bytes: members, each a key
/// and a plain BLOB, up to the key 0. They are returned as sent, without that key. Attribute
/// 7921 of the CPU object of a CPU 1211C FW V4.7, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP
/// F-1 PN FW V4.1.6 is such a BLOB.
fn read_blob_members<'a>(cursor: &mut Cursor<'a>) -> Result<&'a [u8], DecodeError> {
    let from = cursor.rest();
    loop {
        let end = from.len() - cursor.remaining();
        if cursor.vlq_u32()? == 0 {
            return Ok(&from[..end]);
        }
        if cursor.u16be()? != u16::from(datatype::BLOB) || cursor.vlq_u32()? > 1 {
            return Err(cursor.invalid("unsupported member of a type-safe BLOB"));
        }
        read_bytes(cursor)?;
    }
}

/// A BLOB after its datatype byte.
pub fn decode_blob_body(cursor: &mut Cursor) -> Result<PValue, DecodeError> {
    let root = cursor.vlq_u32()?;
    if root <= 1 {
        let data = read_bytes(cursor)?.to_vec();
        Ok(PValue::Blob { root, data })
    } else {
        let header = cursor.u64be()?;
        let flags = cursor.vlq_u32()?;
        let data = match flags {
            0 => read_blob_members(cursor)?,
            flags if typed_blob_flags(flags) => read_bytes(cursor)?,
            _ => return Err(cursor.invalid("unsupported type-safe BLOB flags")),
        }
        .to_vec();
        Ok(PValue::TypedBlob {
            root,
            header,
            flags,
            data,
        })
    }
}

/// The value bytes of a scalar after its datatype byte.
pub fn decode_body(dt: u8, cursor: &mut Cursor) -> Result<PValue, DecodeError> {
    use datatype::*;
    Ok(match dt {
        NULL => PValue::Null,
        BOOL => PValue::Bool(cursor.u8()?),
        USINT => PValue::USInt(cursor.u8()?),
        UINT => PValue::UInt(cursor.u16be()?),
        UDINT => PValue::UDInt(cursor.vlq_u32()?),
        ULINT => PValue::ULInt(cursor.vlq_u64()?),
        SINT => PValue::SInt(cursor.u8()? as i8),
        INT => PValue::Int(cursor.u16be()? as i16),
        DINT => PValue::DInt(cursor.vlq_i32()?),
        LINT => PValue::LInt(cursor.vlq_i64()?),
        BYTE => PValue::Byte(cursor.u8()?),
        WORD => PValue::Word(cursor.u16be()?),
        DWORD => PValue::DWord(cursor.u32be()?),
        LWORD => PValue::LWord(cursor.u64be()?),
        REAL => PValue::Real(f32::from_bits(cursor.u32be()?)),
        LREAL => PValue::LReal(f64::from_bits(cursor.u64be()?)),
        TIMESTAMP => PValue::Timestamp(cursor.u64be()?),
        TIMESPAN => PValue::Timespan(cursor.vlq_i64()?),
        RID => PValue::Rid(cursor.u32be()?),
        AID => PValue::Aid(cursor.vlq_u32()?),
        BLOB => decode_blob_body(cursor)?,
        WSTRING => PValue::WString(read_bytes(cursor)?.to_vec()),
        _ => return Err(cursor.invalid("unsupported PValue datatype")),
    })
}

/// Decodes a scalar PValue with flags `0x00` or `0x80` (a CPU 1512SP F-1 PN FW V1.8.4
/// sets `0x80` on every value of a read reply).
pub fn decode(cursor: &mut Cursor) -> Result<PValue, DecodeError> {
    let flags = cursor.u8()?;
    if flags != 0x00 && flags != 0x80 {
        return Err(cursor.invalid("unsupported PValue flags"));
    }
    let dt = cursor.u8()?;
    decode_body(dt, cursor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn round_trips() {
        let values = vec![
            PValue::Null,
            PValue::Bool(1),
            PValue::Int(-2),
            PValue::DInt(-100_000),
            PValue::ULInt(u64::MAX),
            PValue::Real(1.5),
            PValue::Blob {
                root: 0,
                data: vec![1, 2, 3],
            },
            PValue::TypedBlob {
                root: 7,
                header: 9,
                flags: 0x83,
                data: vec![4],
            },
            PValue::TypedBlob {
                root: 1848,
                header: 0,
                flags: 0,
                data: b"\x8e\x39\x00\x14\x00\x00\x8e\x3a\x00\x14\x00\x02\xaa\xbb".to_vec(),
            },
            PValue::WString(b"abc".to_vec()),
        ];
        for value in values {
            let bytes = value.to_bytes();
            let mut cursor = Cursor::new(&bytes);
            assert_eq!(decode(&mut cursor), Ok(value));
            assert!(cursor.is_empty());
            for n in 0..bytes.len() {
                assert!(decode(&mut Cursor::new(&bytes[..n])).is_err());
            }
        }
    }
}
