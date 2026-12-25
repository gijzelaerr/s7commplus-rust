//! Typed values of PLC tags: per-datatype conversion of a tag's raw bytes, and structs
//! and arrays rebuilt from their browsed leaves, as s7commplus `values.py` does.
//!
//! A tag's raw bytes are what [`crate::Client::read_tags`] returns and
//! [`crate::Client::write_tags`] sends. The layouts follow s7commplus, which read and
//! wrote them on PLCSIM Advanced (CPU 1511, FW V2.9) and an S7-1500 (CPU 1512C-1 PN,
//! FW V2.9); no S7-1200 has been checked. The value ranges are those of the TIA Portal
//! data type documentation, not verified on hardware: DATE 1990-01-01 to 2168-12-31,
//! DATE_AND_TIME 1990 to 2089, LDT and DTL 1970-01-01 to 2262-04-11
//! 23:47:16.854775807, STRING up to 254 and WSTRING up to 16382 characters.
//!
//! Unlike s7commplus, which gives Python `datetime` values truncated to microseconds,
//! dates, times and durations here keep the PLC's full nanosecond precision.

use crate::browse::softdatatype as sdt;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

/// A calendar date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

/// A date and time without a time zone (no PLC type stores one).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanosecond: u32,
}

/// The value of a tag, or of a struct or array of tags.
#[derive(Debug, Clone, PartialEq)]
pub enum TagValue {
    Bool(bool),
    /// Integers, bit strings (BYTE to LWORD) and the system types (HW_*, OB_*, ...).
    Int(i128),
    /// REAL and LREAL.
    Float(f64),
    /// CHAR (Latin-1) and WCHAR (one UTF-16 unit).
    Char(char),
    /// STRING (Latin-1) and WSTRING.
    String(String),
    /// DATE.
    Date(Date),
    /// TIME, LTIME and S5TIME, in nanoseconds.
    Duration(i64),
    /// TIME_OF_DAY and LTOD, in nanoseconds since midnight.
    TimeOfDay(u64),
    /// DATE_AND_TIME, LDT and DTL.
    DateTime(DateTime),
    /// Bytes that are not a valid value of the tag's type, or a type without a
    /// conversion: kept unchanged so no PLC data is lost.
    Raw(Vec<u8>),
    /// A struct, UDT or DTL whose date is invalid: members in catalog order.
    Struct(Vec<(String, TagValue)>),
    /// An array in index order (element 0 is the declared lower bound); nested for
    /// more dimensions.
    Array(Vec<TagValue>),
}

/// Why a value cannot be written to a tag.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValueError {
    /// The value has the wrong kind for the tag.
    Type(String),
    /// The value is out of range for the tag.
    Range(String),
}

impl core::fmt::Display for ValueError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ValueError::Type(m) | ValueError::Range(m) => f.write_str(m),
        }
    }
}

impl core::error::Error for ValueError {}

const STRING_MAX: u32 = 254;
const WSTRING_MAX: u32 = 16382;
const MS_PER_DAY: u64 = 86_400_000;
const NS_PER_DAY: u64 = 86_400_000_000_000;
const NS_PER_MS: i64 = 1_000_000;
/// Days from 1970-01-01 to 1990-01-01.
const DAYS_1990: i64 = 7305;
/// D#2168-12-31, in days since 1990-01-01.
const DATE_MAX_DAYS: i64 = 65378;
const LDT_MAX_NS: i64 = i64::MAX;
const S5_BASES_MS: [i64; 4] = [10, 100, 1000, 10000];
const DTL_MEMBERS: [&str; 8] = [
    "YEAR",
    "MONTH",
    "DAY",
    "WEEKDAY",
    "HOUR",
    "MINUTE",
    "SECOND",
    "NANOSECOND",
];

/// Byte size and signedness of the integer-like datatypes.
fn int_format(code: u8) -> Option<(usize, bool)> {
    Some(match code {
        sdt::BYTE | sdt::USINT | 200 => (1, false),
        sdt::SINT => (1, true),
        sdt::WORD | sdt::UINT => (2, false),
        144..=156 | 168..=170 | 173..=175 | 208..=210 => (2, false),
        sdt::INT | 160..=164 | 192 | 193 | 195..=197 => (2, true),
        sdt::DWORD | sdt::UDINT | 128..=130 | 134 | 171 | 201 => (4, false),
        sdt::DINT => (4, true),
        sdt::LWORD | sdt::ULINT => (8, false),
        sdt::LINT => (8, true),
        _ => return None,
    })
}

fn be_unsigned(raw: &[u8]) -> u64 {
    raw.iter().fold(0, |acc, b| acc << 8 | u64::from(*b))
}

fn be_signed(raw: &[u8]) -> i64 {
    let shift = 64 - 8 * raw.len() as u32;
    ((be_unsigned(raw) << shift) as i64) >> shift
}

fn bcd(byte: u8) -> Option<u8> {
    let (high, low) = (byte >> 4, byte & 0x0f);
    (high <= 9 && low <= 9).then_some(high * 10 + low)
}

fn to_bcd(value: u32) -> u8 {
    (((value / 10) << 4) | (value % 10)) as u8
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's algorithm).
pub fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date `days` after 1970-01-01.
pub fn civil_from_days(days: i64) -> Date {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    Date {
        year: (yoe + era * 400 + i64::from(month <= 2)) as i32,
        month,
        day,
    }
}

fn valid_date(year: i32, month: u8, day: u8) -> bool {
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    day <= days[usize::from(month - 1)]
}

impl DateTime {
    fn valid(&self) -> bool {
        valid_date(self.year, self.month, self.day)
            && self.hour < 24
            && self.minute < 60
            && self.second < 60
            && self.nanosecond < 1_000_000_000
    }

    /// Nanoseconds since 1970-01-01 00:00, or `None` outside the i64 range.
    pub fn unix_nanos(&self) -> Option<i64> {
        let seconds = days_from_civil(self.year, self.month, self.day) * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.minute) * 60
            + i64::from(self.second);
        seconds
            .checked_mul(1_000_000_000)?
            .checked_add(i64::from(self.nanosecond))
    }

    /// The date and time `nanos` nanoseconds after 1970-01-01 00:00.
    pub fn from_unix_nanos(nanos: i64) -> DateTime {
        let seconds = nanos.div_euclid(1_000_000_000);
        let date = civil_from_days(seconds.div_euclid(86_400));
        let of_day = seconds.rem_euclid(86_400);
        DateTime {
            year: date.year,
            month: date.month,
            day: date.day,
            hour: (of_day / 3600) as u8,
            minute: (of_day / 60 % 60) as u8,
            second: (of_day % 60) as u8,
            nanosecond: nanos.rem_euclid(1_000_000_000) as u32,
        }
    }

    /// 1 = Sunday, as the PLC counts.
    fn weekday(&self) -> u8 {
        ((days_from_civil(self.year, self.month, self.day) + 4).rem_euclid(7) + 1) as u8
    }
}

fn latin1(raw: &[u8]) -> String {
    raw.iter().map(|b| char::from(*b)).collect()
}

fn utf16(raw: &[u8]) -> Option<String> {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect();
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .ok()
}

fn decode_typed(code: u8, raw: &[u8]) -> Option<TagValue> {
    if code == sdt::BOOL || code == sdt::BBOOL {
        return (raw.len() == 1).then(|| TagValue::Bool(raw[0] != 0));
    }
    if let Some((size, signed)) = int_format(code) {
        if raw.len() != size {
            return None;
        }
        return Some(TagValue::Int(if signed {
            i128::from(be_signed(raw))
        } else {
            i128::from(be_unsigned(raw))
        }));
    }
    let n = raw.len();
    match code {
        sdt::REAL if n == 4 => Some(TagValue::Float(f64::from(f32::from_bits(
            be_unsigned(raw) as u32
        )))),
        sdt::LREAL if n == 8 => Some(TagValue::Float(f64::from_bits(be_unsigned(raw)))),
        sdt::CHAR if n == 1 => Some(TagValue::Char(char::from(raw[0]))),
        sdt::WCHAR if n == 2 => utf16(raw)
            .and_then(|s| s.chars().next())
            .map(TagValue::Char),
        sdt::STRING => {
            let (maximum, length) = (*raw.first()?, *raw.get(1)?);
            if u32::from(maximum) > STRING_MAX || length > maximum || 2 + usize::from(length) > n {
                return None;
            }
            Some(TagValue::String(latin1(&raw[2..2 + usize::from(length)])))
        }
        sdt::WSTRING => {
            if n < 4 {
                return None;
            }
            let maximum = u32::from(u16::from_be_bytes([raw[0], raw[1]]));
            let length = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
            if maximum > WSTRING_MAX || length as u32 > maximum || 4 + 2 * length > n {
                return None;
            }
            utf16(&raw[4..4 + 2 * length]).map(TagValue::String)
        }
        sdt::DATE if n == 2 => {
            let days = be_unsigned(raw) as i64;
            (days <= DATE_MAX_DAYS).then(|| TagValue::Date(civil_from_days(DAYS_1990 + days)))
        }
        sdt::TIME if n == 4 => Some(TagValue::Duration(be_signed(raw) * NS_PER_MS)),
        sdt::LTIME if n == 8 => Some(TagValue::Duration(be_signed(raw))),
        sdt::TIMEOFDAY if n == 4 => {
            let ms = be_unsigned(raw);
            (ms < MS_PER_DAY).then(|| TagValue::TimeOfDay(ms * 1_000_000))
        }
        sdt::LTOD if n == 8 => {
            let ns = be_unsigned(raw);
            (ns < NS_PER_DAY).then_some(TagValue::TimeOfDay(ns))
        }
        sdt::LDT if n == 8 => {
            let ns = be_signed(raw);
            (ns >= 0).then(|| TagValue::DateTime(DateTime::from_unix_nanos(ns)))
        }
        sdt::DATEANDTIME if n == 8 => {
            // BCD: year, month, day, hour, minute, second, two and a half bytes of
            // milliseconds, then the weekday nibble (1 = Sunday).
            let mut fields = [0u8; 6];
            for (field, byte) in fields.iter_mut().zip(raw) {
                *field = bcd(*byte)?;
            }
            if raw[7] >> 4 > 9 {
                return None;
            }
            let ms = u32::from(bcd(raw[6])?) * 10 + u32::from(raw[7] >> 4);
            let year = i32::from(fields[0]) + if fields[0] >= 90 { 1900 } else { 2000 };
            let value = DateTime {
                year,
                month: fields[1],
                day: fields[2],
                hour: fields[3],
                minute: fields[4],
                second: fields[5],
                nanosecond: ms * 1_000_000,
            };
            value.valid().then_some(TagValue::DateTime(value))
        }
        sdt::S5TIME if n == 2 => {
            let word = be_unsigned(raw) as u16;
            let base = S5_BASES_MS[usize::from((word >> 12) & 0x3)];
            let count = i64::from(bcd(((word >> 8) & 0x0f) as u8)?) * 100
                + i64::from(bcd((word & 0xff) as u8)?);
            Some(TagValue::Duration(count * base * NS_PER_MS))
        }
        _ => None,
    }
}

/// The value of a tag's raw bytes, or [`TagValue::Raw`] when they are not a valid value
/// of its software datatype (wrong length, out of range) or it has no conversion.
pub fn decode(softdatatype: u8, raw: &[u8]) -> TagValue {
    decode_typed(softdatatype, raw).unwrap_or_else(|| TagValue::Raw(raw.to_vec()))
}

fn type_error(name: &str, wanted: &str, value: &TagValue) -> ValueError {
    ValueError::Type(format!("{name} takes {wanted}, got {value:?}"))
}

fn range_error(value: impl core::fmt::Debug, name: &str) -> ValueError {
    ValueError::Range(format!("{value:?} does not fit a {name}"))
}

fn pack_int(value: i128, size: usize, signed: bool, name: &str) -> Result<Vec<u8>, ValueError> {
    let bits = 8 * size as u32;
    let fits = if signed {
        let limit = 1i128 << (bits - 1);
        (-limit..limit).contains(&value)
    } else {
        (0..1i128 << bits).contains(&value)
    };
    if !fits {
        return Err(range_error(value, name));
    }
    Ok((value as u64).to_be_bytes()[8 - size..].to_vec())
}

fn name_of(code: u8) -> String {
    crate::browse::softdatatype_name(code).map_or_else(|| code.to_string(), String::from)
}

/// The raw bytes of `value` for a tag of `softdatatype`; see the type mapping on
/// [`TagValue`]. BOOL also takes the integers 0 and 1, REAL and LREAL an integer, and
/// the time types an integer in their own unit (milliseconds for TIME, TIME_OF_DAY and
/// S5TIME, nanoseconds for LTIME, LTOD and LDT). `string_length` is the declared length
/// of a STRING (1 to 254) or WSTRING (1 to 16382), as the tag catalog gives it: the
/// header and zero padding are built from it, so 0 (unknown) is refused for these two.
pub fn encode(
    softdatatype: u8,
    value: &TagValue,
    string_length: u32,
) -> Result<Vec<u8>, ValueError> {
    let name = name_of(softdatatype);
    let name = name.as_str();
    if softdatatype == sdt::BOOL || softdatatype == sdt::BBOOL {
        return match value {
            TagValue::Bool(b) => Ok(vec![u8::from(*b)]),
            TagValue::Int(v @ (0 | 1)) => Ok(vec![*v as u8]),
            TagValue::Int(v) => Err(ValueError::Range(format!(
                "{name} takes a bool, 0 or 1, got {v}"
            ))),
            other => Err(type_error(name, "a bool", other)),
        };
    }
    if let Some((size, signed)) = int_format(softdatatype) {
        return match value {
            TagValue::Int(v) => pack_int(*v, size, signed, name),
            other => Err(type_error(name, "an integer", other)),
        };
    }
    match softdatatype {
        sdt::REAL | sdt::LREAL => {
            let v = match value {
                TagValue::Float(v) => *v,
                TagValue::Int(v) => *v as f64,
                other => return Err(type_error(name, "a float", other)),
            };
            if softdatatype == sdt::LREAL {
                return Ok(v.to_bits().to_be_bytes().to_vec());
            }
            if v.is_finite() && v.abs() > f64::from(f32::MAX) {
                return Err(range_error(v, name));
            }
            Ok((v as f32).to_bits().to_be_bytes().to_vec())
        }
        sdt::CHAR | sdt::WCHAR => {
            let c = match value {
                TagValue::Char(c) => *c,
                TagValue::String(s) if s.chars().count() == 1 => s.chars().next().unwrap_or('\0'),
                other => return Err(type_error(name, "one character", other)),
            };
            let code = u32::from(c);
            if softdatatype == sdt::CHAR {
                if code > 0xff {
                    return Err(range_error(c, name));
                }
                Ok(vec![code as u8])
            } else {
                if code > 0xffff {
                    return Err(range_error(c, name));
                }
                Ok((code as u16).to_be_bytes().to_vec())
            }
        }
        sdt::STRING | sdt::WSTRING => {
            let TagValue::String(text) = value else {
                return Err(type_error(name, "a string", value));
            };
            let wide = softdatatype == sdt::WSTRING;
            let limit = if wide { WSTRING_MAX } else { STRING_MAX };
            if string_length == 0 {
                // A guessed maximum would not match a shorter declaration: PLCSIM Advanced
                // V8 (CPU 1511) refused a STRING[10] written with a maximum length of 254.
                return Err(ValueError::Range(format!(
                    "A {name} is written with its declared length, which is unknown (string_length 0)"
                )));
            }
            if !(1..=limit).contains(&string_length) {
                return Err(ValueError::Range(format!(
                    "A {name} is declared with 1 to {limit} characters, got {string_length}"
                )));
            }
            let maximum = string_length as usize;
            let mut chars = Vec::new();
            for c in text.chars() {
                let code = u32::from(c);
                if wide {
                    let mut units = [0u16; 2];
                    for unit in c.encode_utf16(&mut units) {
                        chars.extend_from_slice(&unit.to_be_bytes());
                    }
                } else if code <= 0xff {
                    chars.push(code as u8);
                } else {
                    return Err(ValueError::Range(format!(
                        "{text:?} cannot be stored in a {name}"
                    )));
                }
            }
            let length = if wide { chars.len() / 2 } else { chars.len() };
            if length > maximum {
                return Err(ValueError::Range(format!(
                    "{name}[{maximum}] holds at most {maximum} characters, got {length}"
                )));
            }
            // Padded to the declared length: an element of an Array of String is
            // rejected otherwise (PLCSIM Advanced, CPU 1511, FW V2.9).
            let mut out = Vec::new();
            if wide {
                out.extend_from_slice(&(maximum as u16).to_be_bytes());
                out.extend_from_slice(&(length as u16).to_be_bytes());
            } else {
                out.push(maximum as u8);
                out.push(length as u8);
            }
            out.extend_from_slice(&chars);
            out.resize(out.len() + (maximum - length) * if wide { 2 } else { 1 }, 0);
            Ok(out)
        }
        sdt::DATE => {
            let TagValue::Date(d) = value else {
                return Err(type_error(name, "a date", value));
            };
            let days = if valid_date(d.year, d.month, d.day) {
                days_from_civil(d.year, d.month, d.day) - DAYS_1990
            } else {
                -1
            };
            if !(0..=DATE_MAX_DAYS).contains(&days) {
                return Err(ValueError::Range(format!(
                    "DATE holds 1990-01-01 to 2168-12-31, got {d:?}"
                )));
            }
            Ok((days as u16).to_be_bytes().to_vec())
        }
        sdt::TIME | sdt::LTIME | sdt::S5TIME => {
            let amount = match value {
                TagValue::Duration(ns) if softdatatype == sdt::LTIME => i128::from(*ns),
                TagValue::Duration(ns) => {
                    if ns % NS_PER_MS != 0 {
                        return Err(ValueError::Range(format!(
                            "{name} holds whole milliseconds, got {ns} ns"
                        )));
                    }
                    i128::from(ns / NS_PER_MS)
                }
                TagValue::Int(v) => *v,
                other => return Err(type_error(name, "a duration or an integer", other)),
            };
            match softdatatype {
                sdt::TIME => pack_int(amount, 4, true, name),
                sdt::LTIME => pack_int(amount, 8, true, name),
                _ => {
                    for (index, base) in S5_BASES_MS.iter().enumerate() {
                        let base = i128::from(*base);
                        if amount >= 0 && amount % base == 0 && amount / base <= 999 {
                            let count = (amount / base) as u32;
                            let word = (index as u16) << 12
                                | ((count / 100) as u16) << 8
                                | u16::from(to_bcd(count % 100));
                            return Ok(word.to_be_bytes().to_vec());
                        }
                    }
                    Err(ValueError::Range(format!(
                        "S5TIME cannot hold {amount} ms (0 to 9990 s, in steps of its time base)"
                    )))
                }
            }
        }
        sdt::TIMEOFDAY | sdt::LTOD => {
            let nanos = softdatatype == sdt::LTOD;
            let amount = match value {
                TagValue::TimeOfDay(ns) if nanos => i128::from(*ns),
                TagValue::TimeOfDay(ns) => {
                    if ns % 1_000_000 != 0 {
                        return Err(ValueError::Range(format!(
                            "TIME_OF_DAY holds whole milliseconds, got {ns} ns"
                        )));
                    }
                    i128::from(ns / 1_000_000)
                }
                TagValue::Int(v) => *v,
                other => return Err(type_error(name, "a time of day or an integer", other)),
            };
            let day = i128::from(if nanos { NS_PER_DAY } else { MS_PER_DAY });
            if !(0..day).contains(&amount) {
                return Err(ValueError::Range(format!(
                    "{name} must be within one day, got {amount}"
                )));
            }
            Ok(if nanos {
                (amount as u64).to_be_bytes().to_vec()
            } else {
                (amount as u32).to_be_bytes().to_vec()
            })
        }
        sdt::LDT => {
            let amount = match value {
                TagValue::DateTime(dt) if dt.valid() => dt.unix_nanos().map_or(-1, i128::from),
                TagValue::DateTime(dt) => {
                    return Err(ValueError::Range(format!(
                        "{dt:?} is not a valid date and time"
                    )));
                }
                TagValue::Int(v) => *v,
                other => return Err(type_error(name, "a date and time or an integer", other)),
            };
            if !(0..=i128::from(LDT_MAX_NS)).contains(&amount) {
                return Err(ValueError::Range(format!(
                    "LDT holds 1970-01-01 to 2262-04-11 23:47:16.854775807, got {value:?}"
                )));
            }
            Ok((amount as i64).to_be_bytes().to_vec())
        }
        sdt::DATEANDTIME => {
            let TagValue::DateTime(dt) = value else {
                return Err(type_error(name, "a date and time", value));
            };
            if !dt.valid() {
                return Err(ValueError::Range(format!(
                    "{dt:?} is not a valid date and time"
                )));
            }
            if !(1990..=2089).contains(&dt.year) {
                return Err(ValueError::Range(format!(
                    "DATE_AND_TIME holds 1990 to 2089, got {}",
                    dt.year
                )));
            }
            if dt.nanosecond % 1_000_000 != 0 {
                return Err(ValueError::Range(format!(
                    "DATE_AND_TIME holds whole milliseconds, got {} ns",
                    dt.nanosecond
                )));
            }
            let ms = dt.nanosecond / 1_000_000;
            let fields = [
                dt.year.rem_euclid(100) as u32,
                u32::from(dt.month),
                u32::from(dt.day),
                u32::from(dt.hour),
                u32::from(dt.minute),
                u32::from(dt.second),
                ms / 10,
            ];
            let mut out: Vec<u8> = fields.iter().map(|f| to_bcd(*f)).collect();
            out.push(((ms % 10) as u8) << 4 | dt.weekday());
            Ok(out)
        }
        _ => Err(ValueError::Type(format!(
            "Writing {name} values is not supported"
        ))),
    }
}

// --- Structs and arrays from catalog leaves --------------------------------------------

/// One step of a member path: a member name or an array index (one per dimension).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    Member(String),
    Index(Vec<i64>),
}

fn render(path: &[Step]) -> String {
    let mut out = String::new();
    for step in path {
        match step {
            Step::Member(m) => {
                out.push('.');
                out.push_str(m);
            }
            Step::Index(indices) => {
                out.push('[');
                let parts: Vec<String> = indices.iter().map(|i| i.to_string()).collect();
                out.push_str(&parts.join(","));
                out.push(']');
            }
        }
    }
    out
}

/// Whether catalog name `name` lies inside the struct or array `prefix`.
pub fn is_member(prefix: &str, name: &str) -> bool {
    name.len() > prefix.len()
        && name.starts_with(prefix)
        && matches!(name.as_bytes()[prefix.len()], b'.' | b'[')
}

/// The member names and array indices of `name` below `prefix`:
/// `member_path("DB.s", "DB.s.arr[1].x")` is `.arr`, `[1]`, `.x`.
pub fn member_path(prefix: &str, name: &str) -> Result<Vec<Step>, ValueError> {
    let fail = || ValueError::Range(format!("Cannot split {name:?} below {prefix:?}"));
    let rest = name
        .get(prefix.len()..)
        .filter(|_| name.starts_with(prefix))
        .ok_or_else(fail)?;
    let mut path = Vec::new();
    let mut chars = rest.char_indices().peekable();
    while let Some((start, c)) = chars.next() {
        match c {
            '.' => {
                let mut end = rest.len();
                while let Some(&(i, c)) = chars.peek() {
                    if matches!(c, '.' | '[' | ']') {
                        end = i;
                        break;
                    }
                    chars.next();
                }
                if end == start + 1 {
                    return Err(fail());
                }
                path.push(Step::Member(rest[start + 1..end].to_string()));
            }
            '[' => {
                let close = rest[start..].find(']').ok_or_else(fail)? + start;
                let mut indices = Vec::new();
                for part in rest[start + 1..close].split(',') {
                    let digits = part.strip_prefix('-').unwrap_or(part);
                    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(fail());
                    }
                    indices.push(part.parse::<i64>().map_err(|_| fail())?);
                }
                path.push(Step::Index(indices));
                while chars.peek().is_some_and(|&(i, _)| i <= close) {
                    chars.next();
                }
            }
            _ => return Err(fail()),
        }
    }
    Ok(path)
}

enum Node {
    Leaf(TagValue),
    Branch(Vec<(Step, Node)>),
}

fn finish(node: Node) -> TagValue {
    let children = match node {
        Node::Leaf(v) => return v,
        Node::Branch(children) => children,
    };
    if !children.is_empty() && children.iter().all(|(s, _)| matches!(s, Step::Index(_))) {
        let elements = children
            .into_iter()
            .map(|(s, n)| match s {
                Step::Index(i) => (i, finish(n)),
                Step::Member(_) => unreachable!(),
            })
            .collect();
        return nest_indices(elements);
    }
    let members: Vec<(String, TagValue)> = children
        .into_iter()
        .map(|(s, n)| {
            let key = match s {
                Step::Member(m) => m,
                index => render(&[index]),
            };
            (key, finish(n))
        })
        .collect();
    if members.len() == DTL_MEMBERS.len()
        && DTL_MEMBERS
            .iter()
            .all(|m| members.iter().any(|(k, _)| k == m))
        && let Some(dt) = dtl(&members)
    {
        return TagValue::DateTime(dt);
    }
    TagValue::Struct(members)
}

fn dtl(members: &[(String, TagValue)]) -> Option<DateTime> {
    let get = |name: &str| match members.iter().find(|(k, _)| k == name)?.1 {
        TagValue::Int(v) => Some(v),
        _ => None,
    };
    let value = DateTime {
        year: i32::try_from(get("YEAR")?).ok()?,
        month: u8::try_from(get("MONTH")?).ok()?,
        day: u8::try_from(get("DAY")?).ok()?,
        hour: u8::try_from(get("HOUR")?).ok()?,
        minute: u8::try_from(get("MINUTE")?).ok()?,
        second: u8::try_from(get("SECOND")?).ok()?,
        nanosecond: u32::try_from(get("NANOSECOND")?).ok()?,
    };
    (value.valid() && value.year >= 1).then_some(value)
}

fn nest_indices(mut elements: Vec<(Vec<i64>, TagValue)>) -> TagValue {
    if elements.iter().all(|(i, _)| i.len() == 1) {
        elements.sort_by(|a, b| a.0.cmp(&b.0));
        return TagValue::Array(elements.into_iter().map(|(_, v)| v).collect());
    }
    let mut groups: BTreeMap<i64, Vec<(Vec<i64>, TagValue)>> = BTreeMap::new();
    for (index, value) in elements {
        let first = index.first().copied().unwrap_or(0);
        groups
            .entry(first)
            .or_default()
            .push((index[1.min(index.len())..].to_vec(), value));
    }
    TagValue::Array(groups.into_values().map(nest_indices).collect())
}

/// The struct ([`TagValue::Struct`]) or array ([`TagValue::Array`]) at `prefix`, built
/// from its decoded leaves. A struct whose members are exactly a DTL's becomes a
/// [`TagValue::DateTime`]; one with an invalid date stays a struct.
pub fn assemble(prefix: &str, leaves: Vec<(String, TagValue)>) -> Result<TagValue, ValueError> {
    let mut root: Vec<(Step, Node)> = Vec::new();
    for (name, value) in leaves {
        let path = member_path(prefix, &name)?;
        let Some((last, parents)) = path.split_last() else {
            return Err(ValueError::Range(format!(
                "{name:?} is not inside {prefix:?}"
            )));
        };
        let mut node = &mut root;
        for step in parents {
            let position = match node.iter().position(|(s, _)| s == step) {
                Some(p) => p,
                None => {
                    node.push((step.clone(), Node::Branch(Vec::new())));
                    node.len() - 1
                }
            };
            node = match &mut node[position].1 {
                Node::Branch(children) => children,
                Node::Leaf(_) => {
                    return Err(ValueError::Range(format!(
                        "{name:?} nests below the leaf {step:?}"
                    )));
                }
            };
        }
        if node.iter().any(|(s, _)| s == last) {
            return Err(ValueError::Range(format!(
                "{name:?} names a leaf twice or below another leaf"
            )));
        }
        node.push((last.clone(), Node::Leaf(value)));
    }
    Ok(finish(Node::Branch(root)))
}

fn dtl_members(value: &DateTime) -> Result<Vec<(String, TagValue)>, ValueError> {
    let nanos = if value.valid() {
        value.unix_nanos()
    } else {
        None
    };
    if !nanos.is_some_and(|n| n >= 0) {
        return Err(ValueError::Range(format!(
            "DTL holds 1970-01-01 to 2262-04-11 23:47:16.854775807, got {value:?}"
        )));
    }
    let fields = [
        i128::from(value.year),
        i128::from(value.month),
        i128::from(value.day),
        i128::from(value.weekday()),
        i128::from(value.hour),
        i128::from(value.minute),
        i128::from(value.second),
        i128::from(value.nanosecond),
    ];
    Ok(DTL_MEMBERS
        .iter()
        .zip(fields)
        .map(|(n, v)| (String::from(*n), TagValue::Int(v)))
        .collect())
}

/// Maps `value` for the struct or array at `prefix` onto its leaf names: the inverse of
/// [`assemble`]. A struct may give only some members (the others are not written) but
/// no unknown ones; an array must give every element (nested arrays for more
/// dimensions). A [`TagValue::DateTime`] is accepted for a DTL, and only for a DTL.
pub fn split(
    prefix: &str,
    value: &TagValue,
    leaf_names: &[String],
) -> Result<Vec<(String, TagValue)>, ValueError> {
    let mut paths = Vec::with_capacity(leaf_names.len());
    let mut children: BTreeMap<Vec<Step>, Vec<Step>> = BTreeMap::new();
    for name in leaf_names {
        let path = member_path(prefix, name)?;
        for depth in 0..path.len() {
            let known = children.entry(path[..depth].to_vec()).or_default();
            if !known.contains(&path[depth]) {
                known.push(path[depth].clone());
            }
        }
        paths.push((name, path));
    }
    let mut checked: Vec<Vec<Step>> = Vec::new();
    let mut result = Vec::new();
    'leaves: for (name, path) in paths {
        let mut node: TagValue = value.clone();
        for (depth, step) in path.iter().enumerate() {
            let here = &path[..depth];
            let allowed = &children[here];
            let where_ = || format!("{prefix}{}", render(here));
            if let TagValue::DateTime(dt) = &node {
                let is_dtl = allowed.len() == DTL_MEMBERS.len()
                    && DTL_MEMBERS
                        .iter()
                        .all(|m| allowed.contains(&Step::Member(String::from(*m))));
                if is_dtl {
                    node = TagValue::Struct(dtl_members(dt)?);
                }
            }
            node = match (node, step) {
                (TagValue::Struct(members), _) => {
                    if !checked.iter().any(|c| c == here) {
                        for (key, _) in &members {
                            if !allowed.iter().any(|s| step_key(s) == *key) {
                                return Err(ValueError::Range(format!(
                                    "{} has no member or element {key:?}",
                                    where_()
                                )));
                            }
                        }
                        checked.push(here.to_vec());
                    }
                    match members.into_iter().find(|(k, _)| *k == step_key(step)) {
                        Some((_, v)) => v,
                        None => continue 'leaves,
                    }
                }
                (TagValue::Array(elements), Step::Index(index)) => {
                    element(elements, index, allowed, &where_())?
                }
                (other, Step::Index(_)) => {
                    return Err(ValueError::Type(format!(
                        "{} is an array; give an Array, got {other:?}",
                        where_()
                    )));
                }
                (other, Step::Member(_)) => {
                    return Err(ValueError::Type(format!(
                        "{} is a struct; give a Struct, got {other:?}",
                        where_()
                    )));
                }
            };
        }
        result.push((name.clone(), node));
    }
    Ok(result)
}

fn step_key(step: &Step) -> String {
    match step {
        Step::Member(m) => m.clone(),
        index => render(core::slice::from_ref(index)),
    }
}

fn element(
    mut node: Vec<TagValue>,
    index: &[i64],
    indices: &[Step],
    where_: &str,
) -> Result<TagValue, ValueError> {
    for (dimension, wanted) in index.iter().enumerate() {
        let mut values: Vec<i64> = indices
            .iter()
            .filter_map(|s| match s {
                Step::Index(full)
                    if full.len() > dimension && full[..dimension] == index[..dimension] =>
                {
                    Some(full[dimension])
                }
                _ => None,
            })
            .collect();
        values.sort_unstable();
        values.dedup();
        if node.len() != values.len() {
            return Err(ValueError::Range(format!(
                "{where_} dimension {} has {} elements, got {}",
                dimension + 1,
                values.len(),
                node.len()
            )));
        }
        let position = values.iter().position(|v| v == wanted).unwrap_or(0);
        let picked = node.swap_remove(position);
        if dimension + 1 == index.len() {
            return Ok(picked);
        }
        node = match picked {
            TagValue::Array(inner) => inner,
            other => {
                return Err(ValueError::Type(format!(
                    "{where_} dimension {} must be an Array, got {other:?}",
                    dimension + 2
                )));
            }
        };
    }
    Err(ValueError::Range(format!("{where_} has an empty index")))
}

impl core::fmt::Display for TagValue {
    /// A plain text form for logs and the command-line client: strings unquoted at the
    /// top level, durations in nanoseconds, dates as `YYYY-MM-DD`, times with nine
    /// fractional digits, raw bytes in hex.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TagValue::Bool(v) => write!(f, "{v}"),
            TagValue::Int(v) => write!(f, "{v}"),
            TagValue::Float(v) => write!(f, "{v}"),
            TagValue::Char(c) => write!(f, "{c}"),
            TagValue::String(s) => f.write_str(s),
            TagValue::Date(d) => write!(f, "{:04}-{:02}-{:02}", d.year, d.month, d.day),
            TagValue::Duration(ns) => write!(f, "{ns}ns"),
            TagValue::TimeOfDay(ns) => {
                let seconds = ns / 1_000_000_000;
                write!(
                    f,
                    "{:02}:{:02}:{:02}.{:09}",
                    seconds / 3600,
                    seconds / 60 % 60,
                    seconds % 60,
                    ns % 1_000_000_000
                )
            }
            TagValue::DateTime(dt) => write!(
                f,
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:09}",
                dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, dt.nanosecond
            ),
            TagValue::Raw(bytes) => bytes.iter().try_for_each(|b| write!(f, "{b:02x}")),
            TagValue::Struct(members) => {
                f.write_str("{")?;
                for (i, (name, value)) in members.iter().enumerate() {
                    write!(f, "{}{name}: {value}", if i == 0 { "" } else { ", " })?;
                }
                f.write_str("}")
            }
            TagValue::Array(elements) => {
                f.write_str("[")?;
                for (i, value) in elements.iter().enumerate() {
                    write!(f, "{}{value}", if i == 0 { "" } else { ", " })?;
                }
                f.write_str("]")
            }
        }
    }
}
