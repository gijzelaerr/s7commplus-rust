//! Fills the tokens of alarm texts, such as `@1%5.2f@`, as s7commplus
//! `alarm._interpolate_associated_values` does.

use crate::text_library::TextLists;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// How deep texts of text lists may use other text lists, and how many texts one alarm text
/// may look up.
const MAX_TEXT_LIST_DEPTH: usize = 8;
const MAX_TEXT_LIST_LOOKUPS: usize = 1000;

/// A value a token names.
#[derive(Debug, Clone)]
enum Shown {
    Int(i128),
    Bool(bool),
    Float(f64),
    Text(String),
    /// An integer or packed values read with an element type, as in `@5W%d@`.
    Bytes(Vec<u8>),
}

fn big_endian(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |n, b| n << 8 | u64::from(*b))
}

/// An associated value by its softdatatype (s7commplus `_decode_associated_value`).
fn associated(root: u32, v: &[u8]) -> Option<Shown> {
    let be = |n: usize| (v.len() == n).then(|| big_endian(v));
    let int = |v: i128| Some(Shown::Int(v));
    let utf16 = |data: &[u8]| {
        let units: Vec<u16> = data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u16::from_be_bytes(*p))
            .collect();
        Some(Shown::Text(String::from_utf16_lossy(&units)))
    };
    match root {
        r if r == 0x0200_0013 || (0x020a_0000..=0x020a_ffff).contains(&r) => {
            let end = (2 + usize::from(*v.get(1)?)).min(v.len());
            Some(Shown::Text(latin1(v.get(2..end)?)))
        }
        r if r == 0x0200_003e || (0x020b_0000..=0x020b_ffff).contains(&r) => {
            let size = usize::from(u16::from_be_bytes([*v.get(2)?, *v.get(3)?]));
            utf16(v.get(4..(4 + 2 * size).min(v.len()))?)
        }
        0x0200_0001 => Some(Shown::Bool(*v.first()? != 0)),
        0x0200_0002 | 0x0200_0034 => int((*v.first()?).into()),
        0x0200_0003 => Some(Shown::Text(latin1(v.get(..1)?))),
        0x0200_0037 => int((be(1)? as i8).into()),
        0x0200_0004 | 0x0200_0035 => int(be(2)?.into()),
        0x0200_0005 => int((be(2)? as i16).into()),
        0x0200_0006 | 0x0200_0036 => int(be(4)?.into()),
        0x0200_0007 => int((be(4)? as i32).into()),
        0x0200_0008 => Some(Shown::Float(f32::from_bits(be(4)? as u32).into())),
        0x0200_0030 => Some(Shown::Float(f64::from_bits(be(8)?))),
        0x0200_003d => utf16(v.get(..2)?),
        _ => None,
    }
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|b| char::from(*b)).collect()
}

/// The size of an element type a token can name.
fn element_size(element: Option<char>) -> Option<usize> {
    match element? {
        'B' | 'C' | 'Y' => Some(1),
        'W' | 'I' => Some(2),
        'D' | 'X' | 'R' => Some(4),
        'O' => Some(8),
        _ => None,
    }
}

/// Up to nine digits at the start of a text, and the rest.
fn leading_index(text: &str) -> Option<(usize, &str)> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 9 {
        return None;
    }
    Some((text[..digits].parse().ok()?, &text[digits..]))
}

/// A token `@<index><element type><conversion>@` at the start of a text.
struct Token<'a> {
    index: usize,
    element: Option<char>,
    conversion: &'a str,
    length: usize,
}

fn token(text: &str) -> Option<Token<'_>> {
    let (index, rest) = leading_index(text.strip_prefix('@')?)?;
    let element = rest.chars().next().filter(|c| "BCDIORTWXY".contains(*c));
    let rest = &rest[element.map_or(0, char::len_utf8)..];
    let conversion = &rest[..rest.find('@')?];
    if conversion.len() < 2 || !conversion.starts_with('%') {
        return None;
    }
    let length = text.len() - rest.len() + conversion.len() + 1;
    Some(Token {
        index,
        element,
        conversion,
        length,
    })
}

/// Fills the tokens of one alarm text. An alarm of a Program_Alarm has one typed value per
/// number, as in `@1%d@`. A system diagnostics alarm has one block of bytes instead: untyped
/// BLOBs, of which the second holds them, and `@3W%d@` is its third word.
struct Filler<'a> {
    values: &'a [(u32, Vec<u8>)],
    packed: Option<&'a [u8]>,
    lists: Option<&'a TextLists>,
    language: u32,
    lookups: usize,
}

/// Replaces the tokens of a text by the associated values they name, and with `lists` those
/// that name a text list by its text, which may hold tokens itself: `@1%t#280K@` uses list
/// 280, `@1W%t#7W@` the list whose number is in word 7 and `@1%t#Name@` a named one. A token
/// that cannot be filled in stays as it is.
pub(crate) fn fill(
    text: &str,
    values: &[(u32, Vec<u8>)],
    lists: Option<&TextLists>,
    language: u32,
) -> String {
    let packed = match values {
        [_, (_, data), ..] if values.iter().all(|(root, _)| *root == 0) => Some(data.as_slice()),
        _ => None,
    };
    let mut filler = Filler {
        values,
        packed,
        lists,
        language,
        lookups: 0,
    };
    filler.fill(text, 0)
}

impl Filler<'_> {
    fn fill(&mut self, text: &str, depth: usize) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(start) = rest.find('@') {
            out.push_str(&rest[..start]);
            rest = &rest[start..];
            let Some(token) = token(rest) else {
                out.push('@');
                rest = &rest[1..];
                continue;
            };
            let list = token.conversion[1..]
                .trim_start_matches(|c: char| c.is_ascii_digit())
                .strip_prefix("t#")
                .filter(|name| !name.is_empty());
            let filled = match list {
                Some(name) => self.listed(&token, name, depth),
                None => self
                    .value(token.index, token.element)
                    .and_then(|value| self.show(value, &token)),
            };
            out.push_str(filled.as_deref().unwrap_or(&rest[..token.length]));
            rest = &rest[token.length..];
        }
        out.push_str(rest);
        out
    }

    fn value(&self, index: usize, element: Option<char>) -> Option<Shown> {
        let size = element_size(element);
        if let Some(packed) = self.packed {
            let size = size?;
            let start = index.checked_sub(1)?.checked_mul(size)?;
            return Some(Shown::Bytes(packed.get(start..start + size)?.to_vec()));
        }
        let (root, data) = self.values.get(index)?;
        let value = associated(*root, data)?;
        let number = match value {
            Shown::Int(v) => v as i64,
            Shown::Bool(v) => v.into(),
            _ => return Some(value),
        };
        Some(match size {
            Some(size) => Shown::Bytes(number.to_be_bytes()[8 - size..].to_vec()),
            None => value,
        })
    }

    /// A value as the unsigned number of its bytes; `None` when it is no integer.
    fn unsigned(&self, value: &Shown, index: usize) -> Option<u64> {
        match value {
            Shown::Bytes(bytes) => Some(big_endian(bytes)),
            Shown::Bool(v) => Some((*v).into()),
            Shown::Int(v) => {
                let size = self.values.get(index)?.1.len().min(8);
                let number = *v as u64;
                Some(if *v < 0 && size < 8 {
                    number & ((1 << (8 * size)) - 1)
                } else {
                    number
                })
            }
            Shown::Float(_) | Shown::Text(_) => None,
        }
    }

    fn listed(&mut self, token: &Token, name: &str, depth: usize) -> Option<String> {
        let value = self.unsigned(&self.value(token.index, token.element)?, token.index)?;
        let lists = self.lists?;
        if depth >= MAX_TEXT_LIST_DEPTH || self.lookups >= MAX_TEXT_LIST_LOOKUPS {
            return None;
        }
        self.lookups += 1;
        let number = leading_index(name).and_then(|(number, rest)| match rest {
            "" => Some((number, None)),
            _ if rest.len() == 1 && "BCDIWXYK".contains(rest) => {
                Some((number, rest.chars().next().filter(|c| *c != 'K')))
            }
            _ => None,
        });
        let text = match number {
            Some((number, element)) => {
                let list = match element {
                    Some(_) => self.unsigned(&self.value(number, element)?, number)?,
                    None => number as u64,
                };
                lists.find(u16::try_from(list).ok()?, value, self.language)?
            }
            None => lists.find_named(name, value, self.language)?,
        };
        Some(self.fill(text, depth + 1))
    }

    /// A value as the conversion of a token shows it.
    fn show(&self, value: Shown, token: &Token) -> Option<String> {
        let conversion = Conversion::parse(token.conversion)?;
        let kind = conversion.kind;
        let value = match (self.unsigned(&value, token.index), value) {
            (Some(number), _) if "xXbuo".contains(kind) => {
                if conversion.only_width {
                    // Padded with zeros: system diagnostics texts show a MAC address as
                    // @35Y%2X@-@36Y%2X@.
                    let width = conversion.width;
                    return Some(match kind {
                        'x' => alloc::format!("{number:0width$x}"),
                        'X' => alloc::format!("{number:0width$X}"),
                        'b' => alloc::format!("{number:0width$b}"),
                        _ => return conversion.format(&Shown::Int(number.into())),
                    });
                }
                Shown::Int(number.into())
            }
            (Some(number), Shown::Bytes(_)) if "eEfFgG".contains(kind) => {
                Shown::Float(match token.element? {
                    'O' => f64::from_bits(number),
                    'R' | 'X' | 'D' => f32::from_bits(number as u32).into(),
                    _ => return None,
                })
            }
            (_, Shown::Bytes(bytes)) if kind == 's' => {
                let text: String = latin1(&bytes)
                    .chars()
                    .map(|c| match c as u32 {
                        0..0x20 | 0x7f..=0xa0 | 0xad => ' ',
                        _ => c,
                    })
                    .collect();
                Shown::Text(String::from(text.trim_matches(' ')))
            }
            (Some(number), Shown::Bytes(bytes)) => Shown::Int(if "di".contains(kind) {
                let shift = 64 - 8 * bytes.len() as u32;
                ((number as i64) << shift >> shift).into()
            } else {
                number.into()
            }),
            (_, value) => value,
        };
        conversion.format(&value)
    }
}

/// A printf-style conversion and the text behind it, as Python's `%` operator reads them.
struct Conversion<'a> {
    flags: &'a str,
    width: usize,
    precision: Option<usize>,
    kind: char,
    rest: &'a str,
    /// Nothing but a width of at most three digits.
    only_width: bool,
}

impl<'a> Conversion<'a> {
    /// `None` for what Python refuses, for a second conversion, and for a width or precision
    /// of four digits or more: no alarm text has one, and it would make a text of that size.
    fn parse(text: &'a str) -> Option<Conversion<'a>> {
        let body = text.strip_prefix('%')?;
        let width = body.trim_start_matches(['-', '+', ' ', '#', '0']);
        let flags = &body[..body.len() - width.len()];
        let digits = |text: &'a str| {
            let rest = text.trim_start_matches(|c: char| c.is_ascii_digit());
            (&text[..text.len() - rest.len()], rest)
        };
        let (width, rest) = digits(width);
        let (precision, rest) = match rest.strip_prefix('.') {
            Some(rest) => {
                let (precision, rest) = digits(rest);
                (Some(precision), rest)
            }
            None => (None, rest),
        };
        let number = |text: &str| match text {
            "" => Some(0),
            _ => text.parse().ok(),
        };
        let head = &body[..body.len() - rest.len()];
        if head
            .split(|c: char| !c.is_ascii_digit())
            .any(|run| run.len() > 3)
        {
            return None;
        }
        let mut rest = rest;
        if let Some(after) = rest.strip_prefix(['h', 'l', 'L'])
            && after.starts_with(|c: char| c.is_ascii_alphabetic())
        {
            rest = after;
        }
        let kind = rest.chars().next()?;
        let only_width = head.len() + rest.len() == body.len()
            && rest.len() == 1
            && head.bytes().all(|b| b.is_ascii_digit());
        let known = "diouxXeEfFgGcrsa".contains(kind) || (kind == 'b' && only_width);
        if !known || rest[1..].contains('%') {
            return None;
        }
        Some(Conversion {
            flags,
            width: number(width)?,
            precision: match precision {
                Some(p) => Some(number(p)?),
                None => None,
            },
            kind,
            rest: &rest[1..],
            only_width,
        })
    }

    fn format(&self, value: &Shown) -> Option<String> {
        let (negative, digits, numeric) = match (self.kind, value) {
            ('d' | 'i' | 'u', value) => {
                let number = match value {
                    Shown::Int(v) => *v,
                    Shown::Bool(v) => (*v).into(),
                    Shown::Float(v) if *v > -9.2e18 && *v < 9.2e18 => *v as i128,
                    _ => return None,
                };
                (number < 0, self.integer(number, 10), true)
            }
            (kind @ ('o' | 'x' | 'X'), value) => {
                let number = match value {
                    Shown::Int(v) => *v,
                    Shown::Bool(v) => (*v).into(),
                    _ => return None,
                };
                let radix = if kind == 'o' { 8 } else { 16 };
                (number < 0, self.integer(number, radix), true)
            }
            ('e' | 'E' | 'f' | 'F' | 'g' | 'G', value) => {
                let number = match value {
                    Shown::Int(v) => *v as f64,
                    Shown::Bool(v) => u8::from(*v).into(),
                    Shown::Float(v) => *v,
                    _ => return None,
                };
                let negative = number.is_sign_negative() && !number.is_nan();
                let digits = self.float(if negative { -number } else { number });
                (negative, digits, true)
            }
            ('s' | 'r' | 'a', value) => {
                let mut text = match value {
                    Shown::Int(v) => v.to_string(),
                    Shown::Bool(v) => String::from(if *v { "True" } else { "False" }),
                    Shown::Float(v) => float_repr(*v),
                    Shown::Text(v) if self.kind == 's' => v.clone(),
                    Shown::Text(v) => {
                        alloc::format!("'{}'", v.replace('\\', "\\\\").replace('\'', "\\'"))
                    }
                    Shown::Bytes(_) => return None,
                };
                if let Some(precision) = self.precision {
                    text = text.chars().take(precision).collect();
                }
                (false, text, false)
            }
            ('c', value) => {
                let one = match value {
                    Shown::Int(v) => char::from_u32(u32::try_from(*v).ok()?)?,
                    Shown::Bool(v) => char::from(u8::from(*v)),
                    Shown::Text(v) => {
                        let mut chars = v.chars();
                        chars.next().filter(|_| chars.next().is_none())?
                    }
                    _ => return None,
                };
                (false, String::from(one), false)
            }
            _ => return None,
        };
        let mut sign = String::new();
        if negative {
            sign.push('-');
        } else if numeric && self.flags.contains('+') {
            sign.push('+');
        } else if numeric && self.flags.contains(' ') {
            sign.push(' ');
        }
        if self.flags.contains('#') {
            sign.push_str(match self.kind {
                'x' => "0x",
                'X' => "0X",
                'o' => "0o",
                _ => "",
            });
        }
        let pad = self
            .width
            .saturating_sub(sign.len() + digits.chars().count());
        let fill = |c: char| core::iter::repeat_n(c, pad).collect::<String>();
        let shown = if self.flags.contains('-') {
            sign + &digits + &fill(' ')
        } else if numeric && self.flags.contains('0') {
            sign + &fill('0') + &digits
        } else {
            fill(' ') + &sign + &digits
        };
        Some(shown + self.rest)
    }

    fn integer(&self, number: i128, radix: u32) -> String {
        let (number, width) = (number.unsigned_abs(), self.precision.unwrap_or(0));
        match (radix, self.kind) {
            (10, _) => alloc::format!("{number:0width$}"),
            (8, _) => alloc::format!("{number:0width$o}"),
            (_, 'X') => alloc::format!("{number:0width$X}"),
            _ => alloc::format!("{number:0width$x}"),
        }
    }

    /// A number that is not negative, as `%e`, `%f` or `%g` shows it.
    fn float(&self, number: f64) -> String {
        let precision = self.precision.unwrap_or(6);
        let alternate = self.flags.contains('#');
        let mut text = if number.is_nan() {
            String::from("nan")
        } else if number.is_infinite() {
            String::from("inf")
        } else {
            let mut text = match self.kind {
                'f' | 'F' => alloc::format!("{number:.precision$}"),
                'e' | 'E' => exponent(number, precision).0,
                _ => {
                    let significant = precision.max(1);
                    let (shown, power) = exponent(number, significant - 1);
                    let (mut mantissa, tail) = if (-4..significant as i32).contains(&power) {
                        let decimals = (significant as i32 - 1 - power) as usize;
                        (alloc::format!("{number:.decimals$}"), String::new())
                    } else {
                        let at = shown.find('e').unwrap_or(shown.len());
                        (String::from(&shown[..at]), String::from(&shown[at..]))
                    };
                    if !alternate && mantissa.contains('.') {
                        let kept = mantissa.trim_end_matches('0').trim_end_matches('.');
                        mantissa.truncate(kept.len());
                    }
                    mantissa + &tail
                }
            };
            if alternate && !text.contains('.') {
                text.insert(text.find('e').unwrap_or(text.len()), '.');
            }
            text
        };
        if self.kind.is_ascii_uppercase() {
            text.make_ascii_uppercase();
        }
        text
    }
}

/// A number with an exponent of at least two digits, and the exponent.
fn exponent(number: f64, precision: usize) -> (String, i32) {
    with_python_exponent(&alloc::format!("{number:.precision$e}"))
}

fn with_python_exponent(shown: &str) -> (String, i32) {
    let (mantissa, power) = shown.split_once('e').unwrap_or((shown, "0"));
    let power: i32 = power.parse().unwrap_or(0);
    let sign = if power < 0 { '-' } else { '+' };
    let size = power.unsigned_abs();
    (alloc::format!("{mantissa}e{sign}{size:02}"), power)
}

/// Python's `repr()` of a float: the shortest digits that read back the same, with an exponent
/// below 1e-4 and from 1e16.
fn float_repr(number: f64) -> String {
    let size = if number < 0.0 { -number } else { number };
    if number.is_nan() {
        String::from("nan")
    } else if number.is_infinite() {
        String::from(if number > 0.0 { "inf" } else { "-inf" })
    } else if size != 0.0 && !(1e-4..1e16).contains(&size) {
        with_python_exponent(&alloc::format!("{number:e}")).0
    } else {
        alloc::format!("{number:?}")
    }
}
