//! Typed values (PValues): a flags byte, a datatype byte and the value.
//!
//! [`decode_scalar`] is lean-s7commplus `decodePValue` (`PValue.lean`): a strict decoder
//! of scalar values, BLOBs and WSTRINGs with flags `0x00` or `0x80`. It answers the
//! conformance corpus's `pvalue` cases. [`decode_to_bytes`] reads the wider set of values
//! a read reply can hold (arrays, sparse arrays, structs) as s7commplus
//! `decode_pvalue_to_bytes` does, except that it refuses a value that is cut short.

use alloc::vec::Vec;

use crate::cursor::Reader;
use crate::protocol::datatype as dt;
use crate::{vlq, DecodeError};

/// A scalar value. SINT and INT keep their bit patterns, REAL and LREAL their IEEE bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PValue {
    Null,
    Bool(u8),
    USInt(u8),
    UInt(u16),
    UDInt(u32),
    ULInt(u64),
    SInt(u8),
    Int(u16),
    DInt(i32),
    LInt(i64),
    Byte(u8),
    Word(u16),
    DWord(u32),
    LWord(u64),
    Real(u32),
    LReal(u64),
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
    /// A WSTRING's UTF-8 bytes, unchecked.
    WString(Vec<u8>),
}

/// The type-safe BLOB flags s7commplus accepts: `0x02` (S7-1500 FW V2.9), `0x83` (CPU
/// 1512SP F-1 PN FW V1.8.4) and `0x03` (unverified).
fn typed_blob_flags(flags: u32) -> bool {
    matches!(flags, 0x02 | 0x03 | 0x83)
}

fn read_bytes(r: &mut Reader<'_>) -> Result<Vec<u8>, DecodeError> {
    let length = r.vlq_u32()? as usize;
    Ok(r.bytes(length)?.to_vec())
}

fn decode_blob_body(r: &mut Reader<'_>) -> Result<PValue, DecodeError> {
    let root = r.vlq_u32()?;
    if root <= 1 {
        return Ok(PValue::Blob {
            root,
            data: read_bytes(r)?,
        });
    }
    let header = r.u64()?;
    let flags = r.vlq_u32()?;
    if !typed_blob_flags(flags) {
        return Err(DecodeError::Invalid);
    }
    Ok(PValue::TypedBlob {
        root,
        header,
        flags,
        data: read_bytes(r)?,
    })
}

fn decode_body(datatype: u8, r: &mut Reader<'_>) -> Result<PValue, DecodeError> {
    Ok(match datatype {
        dt::NULL => PValue::Null,
        dt::BOOL => PValue::Bool(r.u8()?),
        dt::USINT => PValue::USInt(r.u8()?),
        dt::UINT => PValue::UInt(r.u16()?),
        dt::UDINT => PValue::UDInt(r.vlq_u32()?),
        dt::ULINT => PValue::ULInt(r.vlq_u64()?),
        dt::SINT => PValue::SInt(r.u8()?),
        dt::INT => PValue::Int(r.u16()?),
        dt::DINT => PValue::DInt(r.vlq_i32()?),
        dt::LINT => PValue::LInt(r.vlq_i64()?),
        dt::BYTE => PValue::Byte(r.u8()?),
        dt::WORD => PValue::Word(r.u16()?),
        dt::DWORD => PValue::DWord(r.u32()?),
        dt::LWORD => PValue::LWord(r.u64()?),
        dt::REAL => PValue::Real(r.u32()?),
        dt::LREAL => PValue::LReal(r.u64()?),
        dt::TIMESTAMP => PValue::Timestamp(r.u64()?),
        dt::TIMESPAN => PValue::Timespan(r.vlq_i64()?),
        dt::RID => PValue::Rid(r.u32()?),
        dt::AID => PValue::Aid(r.vlq_u32()?),
        dt::BLOB => decode_blob_body(r)?,
        dt::WSTRING => PValue::WString(read_bytes(r)?),
        _ => return Err(DecodeError::Invalid),
    })
}

/// Decodes a scalar PValue at the start of `data`, with the bytes it read.
pub fn decode_scalar(data: &[u8]) -> Result<(PValue, usize), DecodeError> {
    let mut r = Reader::new(data);
    let flags = r.u8()?;
    if flags != 0x00 && flags != 0x80 {
        return Err(DecodeError::Invalid);
    }
    let datatype = r.u8()?;
    let value = decode_body(datatype, &mut r)?;
    Ok((value, r.pos()))
}

impl PValue {
    pub fn datatype(&self) -> u8 {
        match self {
            PValue::Null => dt::NULL,
            PValue::Bool(_) => dt::BOOL,
            PValue::USInt(_) => dt::USINT,
            PValue::UInt(_) => dt::UINT,
            PValue::UDInt(_) => dt::UDINT,
            PValue::ULInt(_) => dt::ULINT,
            PValue::SInt(_) => dt::SINT,
            PValue::Int(_) => dt::INT,
            PValue::DInt(_) => dt::DINT,
            PValue::LInt(_) => dt::LINT,
            PValue::Byte(_) => dt::BYTE,
            PValue::Word(_) => dt::WORD,
            PValue::DWord(_) => dt::DWORD,
            PValue::LWord(_) => dt::LWORD,
            PValue::Real(_) => dt::REAL,
            PValue::LReal(_) => dt::LREAL,
            PValue::Timestamp(_) => dt::TIMESTAMP,
            PValue::Timespan(_) => dt::TIMESPAN,
            PValue::Rid(_) => dt::RID,
            PValue::Aid(_) => dt::AID,
            PValue::Blob { .. } | PValue::TypedBlob { .. } => dt::BLOB,
            PValue::WString(_) => dt::WSTRING,
        }
    }

    /// The bytes after the flags and datatype bytes.
    pub fn encode_body(&self, out: &mut Vec<u8>) {
        match self {
            PValue::Null => {}
            PValue::Bool(v) | PValue::USInt(v) | PValue::SInt(v) | PValue::Byte(v) => out.push(*v),
            PValue::UInt(v) | PValue::Int(v) | PValue::Word(v) => {
                out.extend_from_slice(&v.to_be_bytes())
            }
            PValue::UDInt(v) | PValue::Aid(v) => vlq::encode_u32_into(out, *v),
            PValue::ULInt(v) => vlq::encode_u64_into(out, *v),
            PValue::DInt(v) => vlq::encode_i32_into(out, *v),
            PValue::LInt(v) | PValue::Timespan(v) => vlq::encode_i64_into(out, *v),
            PValue::DWord(v) | PValue::Real(v) | PValue::Rid(v) => {
                out.extend_from_slice(&v.to_be_bytes())
            }
            PValue::LWord(v) | PValue::LReal(v) | PValue::Timestamp(v) => {
                out.extend_from_slice(&v.to_be_bytes())
            }
            PValue::Blob { root, data } => {
                vlq::encode_u32_into(out, *root);
                vlq::encode_u32_into(out, data.len() as u32);
                out.extend_from_slice(data);
            }
            PValue::TypedBlob {
                root,
                header,
                flags,
                data,
            } => {
                vlq::encode_u32_into(out, *root);
                out.extend_from_slice(&header.to_be_bytes());
                vlq::encode_u32_into(out, *flags);
                vlq::encode_u32_into(out, data.len() as u32);
                out.extend_from_slice(data);
            }
            PValue::WString(utf8) => {
                vlq::encode_u32_into(out, utf8.len() as u32);
                out.extend_from_slice(utf8);
            }
        }
    }

    /// The scalar PValue: flags `0x00`, the datatype byte and the body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = alloc::vec![0x00, self.datatype()];
        self.encode_body(&mut out);
        out
    }

    /// The bytes s7commplus `decode_pvalue_to_bytes` returns for the value: VLQ integers
    /// at their fixed big-endian width, BLOBs and WSTRINGs as their bytes.
    pub fn raw(&self) -> Vec<u8> {
        match self {
            PValue::Null => Vec::new(),
            PValue::UDInt(v) | PValue::Aid(v) => v.to_be_bytes().to_vec(),
            PValue::ULInt(v) => v.to_be_bytes().to_vec(),
            PValue::DInt(v) => v.to_be_bytes().to_vec(),
            PValue::LInt(v) | PValue::Timespan(v) => v.to_be_bytes().to_vec(),
            PValue::Blob { data, .. } | PValue::TypedBlob { data, .. } | PValue::WString(data) => {
                data.clone()
            }
            other => {
                let mut out = Vec::new();
                other.encode_body(&mut out);
                out
            }
        }
    }
}

/// The array kind in the `0x70` bits of a flags byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArrayKind {
    Scalar,
    Fixed,
    Dynamic,
    Sparse,
}

impl ArrayKind {
    pub fn from_flags(flags: u8) -> Result<Self, DecodeError> {
        match flags & 0x70 {
            0x00 => Ok(ArrayKind::Scalar),
            0x10 => Ok(ArrayKind::Fixed),
            0x20 => Ok(ArrayKind::Dynamic),
            0x40 => Ok(ArrayKind::Sparse),
            _ => Err(DecodeError::Invalid),
        }
    }
}

/// The size of a fixed-width array element, or 0 for a VLQ element.
fn element_size(datatype: u8) -> usize {
    match datatype {
        dt::BOOL | dt::USINT | dt::BYTE | dt::SINT => 1,
        dt::UINT | dt::WORD | dt::INT => 2,
        dt::REAL | dt::DWORD | dt::RID => 4,
        dt::LREAL | dt::TIMESTAMP | dt::LWORD => 8,
        _ => 0,
    }
}

/// A VLQ array element at its fixed width, as s7commplus `_vlq_element_codec` re-encodes it.
fn push_vlq_element(
    datatype: u8,
    r: &mut Reader<'_>,
    out: &mut Vec<u8>,
) -> Result<(), DecodeError> {
    match datatype {
        dt::ULINT => out.extend_from_slice(&r.vlq_u64()?.to_be_bytes()),
        dt::LINT | dt::TIMESPAN => out.extend_from_slice(&r.vlq_i64()?.to_be_bytes()),
        dt::DINT => out.extend_from_slice(&r.vlq_i32()?.to_be_bytes()),
        _ => out.extend_from_slice(&r.vlq_u32()?.to_be_bytes()),
    }
    Ok(())
}

/// A BLOB after its datatype byte: the root id, the type-safe header for root ids of 2
/// and more, the length and the bytes (s7commplus `decode_blob_element`).
pub fn read_blob_element<'a>(r: &mut Reader<'a>) -> Result<(u32, &'a [u8]), DecodeError> {
    let root = r.vlq_u32()?;
    if root > 1 {
        r.skip(8)?;
        if !typed_blob_flags(r.vlq_u32()?) {
            return Err(DecodeError::Invalid);
        }
    }
    let length = r.vlq_u32()? as usize;
    Ok((root, r.bytes(length)?))
}

/// The (key, element) pairs of a sparse array of BLOBs or WSTRINGs, from just after its
/// header to its closing key of 0. A repeated key is refused.
pub fn read_sparse_elements<'a>(
    datatype: u8,
    r: &mut Reader<'a>,
) -> Result<Vec<(u32, &'a [u8])>, DecodeError> {
    if datatype != dt::BLOB && datatype != dt::WSTRING {
        return Err(DecodeError::Invalid);
    }
    let mut elements: Vec<(u32, &'a [u8])> = Vec::new();
    loop {
        let key = r.vlq_u32()?;
        if key == 0 {
            return Ok(elements);
        }
        if elements.iter().any(|(k, _)| *k == key) {
            return Err(DecodeError::Invalid);
        }
        let element = if datatype == dt::BLOB {
            read_blob_element(r)?.1
        } else {
            let length = r.vlq_u32()? as usize;
            r.bytes(length)?
        };
        elements.push((key, element));
    }
}

/// Whether a struct id marks a packed struct, whose members travel as one opaque blob.
pub fn is_packed_struct(struct_id: u32) -> bool {
    (0x9000_0000 < struct_id && struct_id < 0x9fff_ffff)
        || (0x0200_0000 < struct_id && struct_id < 0x02ff_ffff)
}

/// Decodes any PValue to the bytes s7commplus `decode_pvalue_to_bytes` returns, from the
/// reader's position. Arrays give their elements at fixed width, sparse arrays their
/// elements in order, structs their members' bytes, packed structs their blob.
pub fn read_to_bytes(r: &mut Reader<'_>, out: &mut Vec<u8>) -> Result<(), DecodeError> {
    read_to_bytes_depth(r, out, 0)
}

const MAX_STRUCT_DEPTH: usize = 64;

fn read_to_bytes_depth(
    r: &mut Reader<'_>,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), DecodeError> {
    let flags = r.u8()?;
    let datatype = r.u8()?;
    read_body_to_bytes(r, flags, datatype, out, depth)
}

/// [`read_to_bytes`] for a value whose flags and datatype bytes were already read.
pub fn read_body_to_bytes(
    r: &mut Reader<'_>,
    flags: u8,
    datatype: u8,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), DecodeError> {
    match ArrayKind::from_flags(flags)? {
        ArrayKind::Sparse => {
            for (_, element) in read_sparse_elements(datatype, r)? {
                out.extend_from_slice(element);
            }
            Ok(())
        }
        ArrayKind::Fixed | ArrayKind::Dynamic => {
            let count = r.vlq_u32()? as usize;
            if datatype == dt::BLOB {
                for _ in 0..count {
                    out.extend_from_slice(read_blob_element(r)?.1);
                }
                return Ok(());
            }
            let size = element_size(datatype);
            if size > 0 {
                let total = count.checked_mul(size).ok_or(DecodeError::Truncated)?;
                out.extend_from_slice(r.bytes(total)?);
            } else {
                if !matches!(
                    datatype,
                    dt::UDINT | dt::ULINT | dt::DINT | dt::LINT | dt::AID | dt::TIMESPAN
                ) {
                    return Err(DecodeError::Invalid);
                }
                for _ in 0..count {
                    push_vlq_element(datatype, r, out)?;
                }
            }
            Ok(())
        }
        ArrayKind::Scalar => match datatype {
            dt::STRUCT => {
                if depth >= MAX_STRUCT_DEPTH {
                    return Err(DecodeError::Invalid);
                }
                let struct_id = r.u32()?;
                if is_packed_struct(struct_id) {
                    r.skip(8)?;
                    let transport_flags = r.vlq_u32()?;
                    let mut count = r.vlq_u32()?;
                    if transport_flags & 0x400 != 0 {
                        count = r.vlq_u32()?;
                    }
                    out.extend_from_slice(r.bytes(count as usize)?);
                    return Ok(());
                }
                loop {
                    let key = r.vlq_u32()?;
                    if key == 0 {
                        return Ok(());
                    }
                    read_to_bytes_depth(r, out, depth + 1)?;
                }
            }
            dt::S7STRING => {
                let length = r.vlq_u32()? as usize;
                out.extend_from_slice(r.bytes(length)?);
                Ok(())
            }
            _ => {
                let value = decode_body(datatype, r)?;
                out.extend_from_slice(&value.raw());
                Ok(())
            }
        },
    }
}

/// [`read_to_bytes`] at the start of `data`, with the bytes it read.
pub fn decode_to_bytes(data: &[u8]) -> Result<(Vec<u8>, usize), DecodeError> {
    let mut r = Reader::new(data);
    let mut out = Vec::new();
    read_to_bytes(&mut r, &mut out)?;
    Ok((out, r.pos()))
}

/// Skips the value of a PValue whose flags and datatype bytes were just read, as
/// s7commplus `skip_typed_value` walks an object tree, but refusing a value it cannot
/// skip instead of stopping there.
pub fn skip_body(r: &mut Reader<'_>, datatype: u8, flags: u8) -> Result<(), DecodeError> {
    let mut sink = Vec::new();
    read_body_to_bytes(r, flags, datatype, &mut sink, 0)
}

/// A BLOB PValue with root id 0 (s7commplus `encode_pvalue_blob`).
pub fn encode_blob(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&[0x00, dt::BLOB]);
    vlq::encode_u32_into(out, 0);
    vlq::encode_u32_into(out, data.len() as u32);
    out.extend_from_slice(data);
}

/// The size in bytes a fixed-width scalar of `datatype` takes in big-endian form, as
/// s7commplus `encode_pvalue_typed` checks it.
pub fn fixed_size(datatype: u8) -> Option<usize> {
    match datatype {
        dt::BOOL | dt::USINT | dt::BYTE | dt::SINT => Some(1),
        dt::UINT | dt::WORD | dt::INT => Some(2),
        dt::UDINT | dt::DWORD | dt::DINT | dt::REAL | dt::RID | dt::AID => Some(4),
        dt::ULINT | dt::LWORD | dt::LINT | dt::LREAL | dt::TIMESTAMP | dt::TIMESPAN => Some(8),
        _ => None,
    }
}

/// A typed scalar PValue from big-endian value bytes (s7commplus `encode_pvalue_typed`).
pub fn encode_typed(out: &mut Vec<u8>, datatype: u8, data: &[u8]) -> Result<(), DecodeError> {
    if let Some(size) = fixed_size(datatype) {
        if data.len() != size {
            return Err(DecodeError::Range);
        }
    }
    let be = |n: usize| -> u64 {
        data.iter()
            .take(n)
            .fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
    };
    out.extend_from_slice(&[0x00, datatype]);
    match datatype {
        dt::NULL if data.is_empty() => {}
        dt::NULL => return Err(DecodeError::Range),
        dt::BLOB => {
            vlq::encode_u32_into(out, 0);
            vlq::encode_u32_into(out, data.len() as u32);
            out.extend_from_slice(data);
        }
        dt::WSTRING | dt::S7STRING => {
            vlq::encode_u32_into(out, data.len() as u32);
            out.extend_from_slice(data);
        }
        dt::UDINT | dt::AID => vlq::encode_u32_into(out, be(4) as u32),
        dt::ULINT => vlq::encode_u64_into(out, be(8)),
        dt::DINT => vlq::encode_i32_into(out, be(4) as u32 as i32),
        dt::LINT | dt::TIMESPAN => vlq::encode_i64_into(out, be(8) as i64),
        d if fixed_size(d).is_some() => out.extend_from_slice(data),
        _ => return Err(DecodeError::Invalid),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn scalars_round_trip() {
        let values = [
            PValue::Null,
            PValue::Bool(1),
            PValue::UDInt(300),
            PValue::DInt(-5),
            PValue::LInt(i64::MIN),
            PValue::Real(0x3f80_0000),
            PValue::Blob {
                root: 0,
                data: vec![1, 2, 3],
            },
            PValue::TypedBlob {
                root: 2,
                header: 7,
                flags: 0x83,
                data: vec![9],
            },
            PValue::WString(b"abc".to_vec()),
        ];
        for value in values {
            let encoded = value.encode();
            assert_eq!(decode_scalar(&encoded), Ok((value.clone(), encoded.len())));
        }
    }

    #[test]
    fn python_bytes_of_arrays_and_structs() {
        // A DWORD array of two elements.
        let data = [0x10, dt::DWORD, 0x02, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 1];
        assert_eq!(decode_to_bytes(&data), Ok((data[3..].to_vec(), data.len())));
        // A struct with a UDINT member and a BOOL member.
        let data = [
            0x00,
            dt::STRUCT,
            0,
            0,
            0,
            1,
            0x81,
            0x00,
            0x00,
            dt::UDINT,
            0x05,
            0x02,
            0x00,
            dt::BOOL,
            1,
            0x00,
        ];
        assert_eq!(
            decode_to_bytes(&data),
            Ok((vec![0, 0, 0, 5, 1], data.len()))
        );
        // Cut short.
        assert_eq!(
            decode_to_bytes(&[0x00, dt::REAL, 0, 0]),
            Err(DecodeError::Truncated)
        );
    }
}
