//! Legitimation codecs, following lean-s7commplus `Legitimation.lean` and
//! `TlsLegitimation.lean`: the challenge and protection-level replies of
//! GetVarSubstreamed, and the legitimation exchange a firmware expects.

use crate::cursor::Cursor;
use crate::{vlq, DecodeError};
use alloc::string::String;
use alloc::vec::Vec;

/// The legitimation exchange a PLC's firmware expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegitimationMode {
    /// SHA-1 of the password XORed with the challenge, to address 304.
    Legacy,
    /// An AES-256-CBC payload keyed from the TLS OMS secret, to address 1846.
    New,
}

impl LegitimationMode {
    pub fn name(self) -> &'static str {
        match self {
            LegitimationMode::Legacy => "legacy",
            LegitimationMode::New => "new",
        }
    }
}

/// Where a value starts after a return value: at the cursor when `header` accepts the
/// flags and datatype there, else after a single zero marker.
fn value_start(header: impl Fn(u8, u8) -> bool, cursor: &mut Cursor) {
    if let Some((flags, dt)) = cursor.peek2() {
        if !header(flags, dt) && flags == 0 {
            let _ = cursor.skip(1);
        }
    }
}

fn challenge_header(flags: u8, dt: u8) -> bool {
    dt == 0x14 || (dt == 0x02 && flags & 0x10 != 0)
}

/// The challenge in a GetVarSubstreamed reply payload: the return value, an optional zero
/// marker, then a BLOB or a USINT array.
pub fn decode_challenge(payload: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let mut cursor = Cursor::new(payload);
    let return_value = cursor.vlq_u64()?;
    if return_value != 0 {
        return Err(DecodeError::Remote(return_value));
    }
    value_start(challenge_header, &mut cursor);
    let flags = cursor.u8()?;
    let dt = cursor.u8()?;
    if dt == 0x14 {
        cursor.vlq_u32()?;
    } else if !(dt == 0x02 && flags & 0x10 != 0) {
        return Err(cursor.invalid("unexpected challenge value"));
    }
    let length = cursor.vlq_u32()?;
    Ok(cursor.bytes(length as usize)?.to_vec())
}

/// The effective protection level in a GetVarSubstreamed reply payload: 0 no protection,
/// 1 full access, 2 read access, 3 HMI access, 4 no access.
pub fn decode_protection_level(payload: &[u8]) -> Result<u32, DecodeError> {
    let mut cursor = Cursor::new(payload);
    let return_value = cursor.vlq_u64()?;
    if return_value != 0 {
        return Err(DecodeError::Remote(return_value));
    }
    value_start(|f, d| d == 0x04 && f & 0x10 == 0, &mut cursor);
    let flags = cursor.u8()?;
    let dt = cursor.u8()?;
    if dt != 0x04 || flags & 0x10 != 0 {
        return Err(cursor.invalid("expected a scalar UDInt"));
    }
    cursor.vlq_u32()
}

/// The attribute id of the PAOM string in a ServerSessionVersion.
const SESSION_VERSION_PAOM_STRING: u32 = 319;

fn paom_string_at(raw: &[u8], index: usize) -> Option<String> {
    let key = vlq::encode_u32(SESSION_VERSION_PAOM_STRING);
    if raw.get(index..index + key.len())? != key.as_slice() {
        return None;
    }
    let mut cursor = Cursor::at(raw, index + key.len());
    cursor.u8().ok()?;
    if cursor.u8().ok()? != 0x15 {
        return None;
    }
    let length = cursor.vlq_u32().ok()?;
    let text = cursor.bytes(length as usize).ok()?;
    String::from_utf8(text.to_vec()).ok()
}

/// The device string of a ServerSessionVersion, such as `1;6ES7 512-1CK01-0AB0;V2.9`:
/// the first place where a PAOM string element reads.
pub fn session_version_string(raw: &[u8]) -> Option<String> {
    (0..raw.len()).find_map(|i| paom_string_at(raw, i))
}

fn is_ascii_space(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c' | '\x1c'..='\x1f'
    )
}

/// The series digit of the last model number in an order number.
fn model_series(field: &[char]) -> Option<char> {
    let mut found = None;
    for (i, &c) in field.iter().enumerate() {
        if c == '1' || c == '7' {
            let rest: Vec<char> = field[i + 1..]
                .iter()
                .copied()
                .skip_while(|&c| is_ascii_space(c))
                .collect();
            if rest.len() >= 3 && rest[..3].iter().all(|c| c.is_ascii_digit()) {
                found = Some(rest[0]);
            }
        }
    }
    found
}

fn firmware_number(field: &[char]) -> Option<u32> {
    let (&letter, rest) = field.split_first()?;
    if !matches!(letter, 'V' | 'v' | 'S' | 's') {
        return None;
    }
    let major_len = rest.iter().take_while(|c| c.is_ascii_digit()).count();
    let (major, rest) = rest.split_at(major_len);
    let (&dot, minor) = rest.split_first()?;
    if dot != '.'
        || !(1..=2).contains(&major.len())
        || !(1..=4).contains(&minor.len())
        || !minor.iter().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let value = |digits: &[char]| {
        digits
            .iter()
            .fold(0u32, |v, c| 10 * v + (*c as u32 - '0' as u32))
    };
    Some(value(major) * 100 + value(minor))
}

fn parse_paom(text: &str) -> Option<(char, u32)> {
    if text.contains('\n') {
        return None;
    }
    let fields: Vec<&str> = text.split(';').collect();
    if fields.len() < 3 {
        return None;
    }
    let model: Vec<char> = fields[1].chars().collect();
    let firmware: Vec<char> = fields[fields.len() - 1].chars().collect();
    Some((model_series(&model)?, firmware_number(&firmware)?))
}

/// The exchange the firmware of a device string expects, `None` when it does not support
/// legitimation (s7commplus `decide_legitimation_mode`).
pub fn decide_mode(text: &str) -> Option<LegitimationMode> {
    use LegitimationMode::*;
    let (series, firmware) = parse_paom(text)?;
    match series {
        '5' if firmware < 209 => None,
        '5' => Some(if firmware < 301 { Legacy } else { New }),
        '2' if text.to_ascii_uppercase().contains("50-0XB0") => Some(New),
        '2' if firmware < 403 => None,
        '2' => Some(if firmware < 407 { Legacy } else { New }),
        '6' if firmware < 2109 => None,
        '6' => Some(Legacy),
        _ => None,
    }
}

/// The legitimation mode a ServerSessionVersion asks for.
pub fn mode_of_session_version(raw: &[u8]) -> Option<LegitimationMode> {
    decide_mode(&session_version_string(raw)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes() {
        assert_eq!(
            decide_mode("1;6ES7 512-1CK01-0AB0;V2.9"),
            Some(LegitimationMode::Legacy)
        );
        assert_eq!(
            decide_mode("1;6ES7 512-1CK01-0AB0;V3.1"),
            Some(LegitimationMode::New)
        );
        assert_eq!(decide_mode("1;6ES7 214-1AG40-0XB0;V4.2"), None);
        assert_eq!(
            decide_mode("1;6ES7 214-1AG40-0XB0;V4.5"),
            Some(LegitimationMode::Legacy)
        );
    }
}
