//! Variable-length quantities of S7CommPlus.
//!
//! The rules follow lean-s7commplus (`LeanS7CommPlus/Vlq.lean`, `VlqSigned.lean`): seven-bit
//! groups, most significant first, the high bit marking a continuation. 32-bit values take
//! at most five groups. 64-bit values take at most eight groups and then, when all eight
//! continue, a ninth byte carrying eight bits. Signed values are the two's-complement
//! pattern over the groups read, or over 64 bits for the nine-byte form.
//!
//! Each decoder returns the value and the number of bytes it read.

use crate::DecodeError;

fn read_groups(data: &[u8], limit: usize) -> Result<(u64, usize), DecodeError> {
    let mut accumulator: u64 = 0;
    for index in 0..limit {
        let byte = *data.get(index).ok_or(DecodeError::Truncated)?;
        accumulator = accumulator * 128 + u64::from(byte & 0x7f);
        if byte < 0x80 {
            return Ok((accumulator, index + 1));
        }
    }
    Err(DecodeError::TooLong)
}

fn read_groups_then_byte(data: &[u8]) -> Result<(u64, usize), DecodeError> {
    let mut accumulator: u64 = 0;
    for index in 0..8 {
        let byte = *data.get(index).ok_or(DecodeError::Truncated)?;
        accumulator = accumulator * 128 + u64::from(byte & 0x7f);
        if byte < 0x80 {
            return Ok((accumulator, index + 1));
        }
    }
    let last = *data.get(8).ok_or(DecodeError::Truncated)?;
    // accumulator < 2^56 here, so this cannot overflow.
    Ok((accumulator * 256 + u64::from(last), 9))
}

/// Two's complement of `raw` over `groups` seven-bit groups (at most eight).
fn signed_over_groups(raw: u64, groups: usize) -> i64 {
    let width = 1i64 << (7 * groups);
    let value = raw as i64; // raw < width <= 2^56
    if 2 * value >= width {
        value - width
    } else {
        value
    }
}

/// Decodes an unsigned 32-bit VLQ.
pub fn decode_u32(data: &[u8]) -> Result<(u32, usize), DecodeError> {
    let (raw, read) = read_groups(data, 5)?;
    let value = u32::try_from(raw).map_err(|_| DecodeError::Range)?;
    Ok((value, read))
}

/// Decodes an unsigned 64-bit VLQ.
pub fn decode_u64(data: &[u8]) -> Result<(u64, usize), DecodeError> {
    read_groups_then_byte(data)
}

/// Decodes a signed 32-bit VLQ.
pub fn decode_i32(data: &[u8]) -> Result<(i32, usize), DecodeError> {
    let (raw, read) = read_groups(data, 5)?;
    let value = i32::try_from(signed_over_groups(raw, read)).map_err(|_| DecodeError::Range)?;
    Ok((value, read))
}

/// Decodes a signed 64-bit VLQ.
pub fn decode_i64(data: &[u8]) -> Result<(i64, usize), DecodeError> {
    let (raw, read) = read_groups_then_byte(data)?;
    if read == 9 {
        Ok((raw as i64, read)) // the 64-bit pattern itself
    } else {
        Ok((signed_over_groups(raw, read), read))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        assert_eq!(decode_u32(&[0x81, 0x00]), Ok((128, 2)));
        assert_eq!(decode_i32(&[0x40]), Ok((-64, 1)));
        assert_eq!(decode_u64(&[0xff; 9]), Ok((u64::MAX, 9)));
        assert_eq!(decode_i64(&[0xff; 9]), Ok((-1, 9)));
        assert_eq!(
            decode_u32(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00]),
            Err(DecodeError::TooLong)
        );
        assert_eq!(decode_u32(&[0x81]), Err(DecodeError::Truncated));
    }
}
