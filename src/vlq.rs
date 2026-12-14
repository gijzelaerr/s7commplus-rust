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

/// Appends the low `count` seven-bit groups of `value`, most significant first; every
/// group but the last carries the continuation bit, unless `continue_last` is set.
fn push_groups(out: &mut Vec<u8>, value: u64, count: usize, continue_last: bool) {
    for index in (0..count).rev() {
        let group = ((value >> (7 * index)) & 0x7f) as u8;
        out.push(if index > 0 || continue_last {
            group | 0x80
        } else {
            group
        });
    }
}

/// Appends the shortest VLQ of an unsigned 32-bit value.
pub fn encode_u32_into(out: &mut Vec<u8>, value: u32) {
    encode_u64_into(out, u64::from(value));
}

/// Appends the shortest VLQ of an unsigned 64-bit value: one to eight groups, or eight
/// continued groups and a full last byte for values of 2^56 and more.
pub fn encode_u64_into(out: &mut Vec<u8>, value: u64) {
    if value >= 1 << 56 {
        push_groups(out, value >> 8, 8, true);
        out.push(value as u8);
        return;
    }
    let mut count = 1;
    while count < 8 && value >= 1u64 << (7 * count) {
        count += 1;
    }
    push_groups(out, value, count, false);
}

/// Appends the shortest VLQ of a signed 32-bit value (`-64` is `40`, not `ff 40`).
pub fn encode_i32_into(out: &mut Vec<u8>, value: i32) {
    encode_i64_into(out, i64::from(value));
}

/// Appends the shortest VLQ of a signed 64-bit value, the two's-complement pattern over
/// its groups, or eight continued groups and a full last byte outside +-2^55.
pub fn encode_i64_into(out: &mut Vec<u8>, value: i64) {
    let mut count = 1;
    while count < 8 {
        let half = 1i64 << (7 * count - 1);
        if (-half..half).contains(&value) {
            break;
        }
        count += 1;
    }
    let half = 1i64 << (7 * count - 1);
    if !(-half..half).contains(&value) {
        push_groups(out, (value >> 8) as u64, 8, true);
        out.push(value as u8);
        return;
    }
    push_groups(out, value as u64, count, false);
}

/// The shortest VLQ of an unsigned 32-bit value.
pub fn encode_u32(value: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    encode_u32_into(&mut out, value);
    out
}

/// The shortest VLQ of an unsigned 64-bit value.
pub fn encode_u64(value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    encode_u64_into(&mut out, value);
    out
}

/// The shortest VLQ of a signed 32-bit value.
pub fn encode_i32(value: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    encode_i32_into(&mut out, value);
    out
}

/// The shortest VLQ of a signed 64-bit value.
pub fn encode_i64(value: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    encode_i64_into(&mut out, value);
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
    fn encoders_round_trip() {
        let unsigned = [
            0u64,
            1,
            127,
            128,
            16383,
            16384,
            (1 << 56) - 1,
            1 << 56,
            u64::MAX,
        ];
        for value in unsigned {
            let encoded = encode_u64(value);
            assert_eq!(decode_u64(&encoded), Ok((value, encoded.len())), "{value}");
        }
        for value in [0u32, 127, 128, u32::MAX] {
            let encoded = encode_u32(value);
            assert_eq!(decode_u32(&encoded), Ok((value, encoded.len())), "{value}");
        }
        let signed = [
            0i64,
            -1,
            -64,
            63,
            64,
            -65,
            -8192,
            8191,
            -(1 << 55),
            (1 << 55) - 1,
            1 << 55,
            i64::MIN,
            i64::MAX,
        ];
        for value in signed {
            let encoded = encode_i64(value);
            assert_eq!(decode_i64(&encoded), Ok((value, encoded.len())), "{value}");
        }
        for value in [0i32, -64, 64, i32::MIN, i32::MAX] {
            let encoded = encode_i32(value);
            assert_eq!(decode_i32(&encoded), Ok((value, encoded.len())), "{value}");
        }
        assert_eq!(encode_i32(-64), [0x40]);
        assert_eq!(encode_u32(128), [0x81, 0x00]);
        assert_eq!(encode_u64(u64::MAX), [0xff; 9]);
    }
}
