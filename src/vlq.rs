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
use alloc::vec::Vec;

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

/// Appends `count` seven-bit groups of `pattern`, most significant first.
fn push_groups(out: &mut Vec<u8>, pattern: u64, count: usize) {
    for index in (0..count).rev() {
        let group = ((pattern >> (7 * index)) & 0x7f) as u8;
        out.push(if index == 0 { group } else { group | 0x80 });
    }
}

fn group_count(value: u64) -> usize {
    let mut count = 1;
    let mut rest = value >> 7;
    while rest > 0 {
        count += 1;
        rest >>= 7;
    }
    count
}

/// Appends the minimal VLQ of an unsigned 32-bit value.
pub fn put_u32(out: &mut Vec<u8>, value: u32) {
    push_groups(out, u64::from(value), group_count(u64::from(value)));
}

/// Appends the VLQ of an unsigned 64-bit value: minimal below 2^56, else the nine-byte form.
pub fn put_u64(out: &mut Vec<u8>, value: u64) {
    if value < 1 << 56 {
        push_groups(out, value, group_count(value));
    } else {
        let high = value >> 8;
        let count = group_count(high);
        out.extend(core::iter::repeat(0x80).take(8 - count));
        for index in (0..count).rev() {
            out.push((((high >> (7 * index)) & 0x7f) as u8) | 0x80);
        }
        out.push(value as u8);
    }
}

/// The number of groups the reference encoder gives a signed value, at most `1 + extra`.
fn signed_count(value: i64, extra: usize) -> usize {
    let mut magnitude = if value < 0 {
        !value as u64
    } else {
        value as u64
    };
    let mut count = 1;
    while count <= extra && magnitude >= 64 {
        count += 1;
        magnitude /= 128;
    }
    count
}

/// Appends the VLQ of a signed 32-bit value.
pub fn put_i32(out: &mut Vec<u8>, value: i32) {
    let value = i64::from(value);
    push_groups(out, value as u64, signed_count(value, 4));
}

/// Appends the VLQ of a signed 64-bit value.
pub fn put_i64(out: &mut Vec<u8>, value: i64) {
    let magnitude = if value < 0 {
        !value as u64
    } else {
        value as u64
    };
    if magnitude < 1 << 55 {
        push_groups(out, value as u64, signed_count(value, 7));
    } else {
        let pattern = value as u64;
        for index in (0..8).rev() {
            out.push((((pattern >> 8 >> (7 * index)) & 0x7f) as u8) | 0x80);
        }
        out.push(pattern as u8);
    }
}

/// The VLQ of an unsigned 32-bit value.
pub fn encode_u32(value: u32) -> Vec<u8> {
    let mut out = Vec::new();
    put_u32(&mut out, value);
    out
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

    #[test]
    fn round_trips() {
        for &v in &[0u32, 1, 127, 128, 16383, 16384, u32::MAX] {
            let e = encode_u32(v);
            assert_eq!(decode_u32(&e), Ok((v, e.len())));
        }
        for &v in &[0u64, 1, (1 << 56) - 1, 1 << 56, u64::MAX] {
            let mut e = Vec::new();
            put_u64(&mut e, v);
            assert_eq!(decode_u64(&e), Ok((v, e.len())), "{v}");
        }
        for &v in &[0i32, -1, 63, 64, -64, -65, i32::MAX, i32::MIN] {
            let mut e = Vec::new();
            put_i32(&mut e, v);
            assert_eq!(decode_i32(&e), Ok((v, e.len())), "{v}");
        }
        for &v in &[
            0i64,
            -1,
            1 << 54,
            -(1 << 55),
            (1 << 55) - 1,
            1 << 55,
            i64::MAX,
            i64::MIN,
        ] {
            let mut e = Vec::new();
            put_i64(&mut e, v);
            assert_eq!(decode_i64(&e), Ok((v, e.len())), "{v}");
        }
        let mut e = Vec::new();
        put_i32(&mut e, -64);
        assert_eq!(e, [0x40]);
    }
}
