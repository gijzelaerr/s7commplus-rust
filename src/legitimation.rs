//! Legitimation codecs, following s7commplus-lean `Legitimation.lean` and
//! `TlsLegitimation.lean`: the challenge and protection-level replies of
//! GetVarSubstreamed, and the legitimation exchange a firmware expects.

use crate::cursor::Cursor;
use crate::{DecodeError, vlq};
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
    if let Some((flags, dt)) = cursor.peek2()
        && !header(flags, dt)
        && flags == 0
    {
        let _ = cursor.skip(1);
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

/// `field` without the upper-case ASCII `prefix`, matched in any case.
fn drop_prefix_any_case<'a>(field: &'a [char], prefix: &str) -> Option<&'a [char]> {
    let n = prefix.len();
    if field.len() < n
        || !field[..n]
            .iter()
            .zip(prefix.chars())
            .all(|(c, p)| c.to_ascii_uppercase() == p)
    {
        return None;
    }
    Some(&field[n..])
}

fn trim_spaces(field: &[char]) -> &[char] {
    let n = field.iter().take_while(|&&c| is_ascii_space(c)).count();
    &field[n..]
}

/// The series digit of an order number as s7commplus `_parse_paom_string` picks it: `5` for
/// a SINUMERIK ONE (`6FC5 5xx`, `6FC5 317`), the `2` or `5` after `6AG2` for a SIPLUS RAIL
/// number, else the last model number's.
fn order_number_series(field: &[char]) -> Option<char> {
    if let Some(rest) = drop_prefix_any_case(field, "6FC5") {
        let rest = trim_spaces(rest);
        let sinumerik = rest.len() >= 3
            && ((rest[0] == '5' && rest[1].is_ascii_digit() && rest[2].is_ascii_digit())
                || rest[..3] == ['3', '1', '7']);
        if sinumerik {
            return Some('5');
        }
    }
    if let Some(rest) = drop_prefix_any_case(trim_spaces(field), "6AG2") {
        let rest = trim_spaces(rest);
        if rest.len() >= 3
            && matches!(rest[0], '2' | '5')
            && rest[1].is_ascii_digit()
            && rest[2].is_ascii_digit()
        {
            return Some(rest[0]);
        }
    }
    model_series(field)
}

/// Whether an order number is an S7-1200 G2's, as s7commplus `_S7_1200_G2_ORDER_NUMBER`
/// matches it: an S7-1200 number (`21x`) whose second group has a `5` in its fourth place
/// (`6ES7 214-1AH50-0XB0`, `6ES7 216-1AL51-0XB0`, `6AG1 214-1AF50-2XB0`).
fn is_s7_1200_g2(field: &[char]) -> bool {
    let field = trim_spaces(field);
    let Some((&'6', rest)) = field.split_first() else {
        return false;
    };
    let rest = match drop_prefix_any_case(rest, "ES7") {
        Some(rest) => rest,
        None => match drop_prefix_any_case(rest, "AG") {
            Some([d, rest @ ..]) if d.is_ascii_digit() => rest,
            _ => return false,
        },
    };
    let p = trim_spaces(rest);
    p.len() >= 10
        && p[0] == '2'
        && p[1] == '1'
        && p[2].is_ascii_digit()
        && p[3] == '-'
        && p[4].is_ascii_digit()
        && p[5].is_ascii_alphabetic()
        && p[6].is_ascii_alphabetic()
        && p[7] == '5'
        && p[8].is_ascii_digit()
        && p[9] == '-'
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
    Some((order_number_series(&model)?, firmware_number(&firmware)?))
}

/// The exchange the firmware of a device string expects, `None` when it does not support
/// legitimation (s7commplus `decide_legitimation_mode`).
pub fn decide_mode(text: &str) -> Option<LegitimationMode> {
    use LegitimationMode::*;
    let (series, firmware) = parse_paom(text)?;
    match series {
        '5' if firmware < 209 => None,
        '5' => Some(if firmware < 301 { Legacy } else { New }),
        '2' if is_s7_1200_g2(&text.split(';').nth(1)?.chars().collect::<Vec<char>>()) => Some(New),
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

    /// The S7-1200 G2, SIPLUS RAIL and SINUMERIK ONE numbers of TIA Portal V21.1's catalog.
    #[test]
    fn g2_siplus_rail_and_sinumerik_modes() {
        use LegitimationMode::*;
        for (device, mode) in [
            ("1;6ES7 212-1AE50-0XB0 ;V1.0", Some(New)),
            ("1;6ES7 216-1AL51-0XB0;V4.2", Some(New)),
            ("1;6ES7 217-1AM51-0XB0 ;V4.2", Some(New)),
            ("1;6AG1 214-1AH50-7XB0;V4.2", Some(New)),
            ("1;6AG1 214-1AF50-2XB0;V4.2", Some(New)),
            ("1;6AG2 214-1HH50-4XB0;V4.1", Some(New)),
            ("1; 6ag1 214-1ah50-7xb0;V4.2", Some(New)),
            ("1;6AG2 212-1AE40-1XB0;V4.2", None),
            ("1;6AG2 214-1AG40-1XB0;V4.7", Some(New)),
            ("1;6AG2 516-3FP03-4AB0;V3.0", Some(Legacy)),
            ("1;6AG2 516-3FP03-4AB0;V4.2", Some(New)),
            ("1;6AG1 214-1AG40-2XB0;V4.2", None),
            ("1;60S7 212-1AE50-0XB0 ;V1.0", None),
            ("1;6FC5 518-4FP00-5AB1;V3.1", Some(New)),
            ("1;6FC5 317-4AA01-0AB0;V2.9", Some(Legacy)),
            ("1;6FC5 371-0AA30-0AA0;V3.1", None),
        ] {
            assert_eq!(decide_mode(device), mode, "{device}");
        }
    }
}
