//! What a session's ServerSessionVersion and CreateObject reply say about it, as
//! s7commplus `legitimation.extract_session_oms_version` and the `secured_session`
//! property read them.

use crate::cursor::Cursor;
use crate::pvalue::datatype;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;

/// Element 315 of a ServerSessionVersion: the negotiated OMS session version.
pub const SYSTEM_OMS: u32 = 315;
/// Element 316: the version of the loaded project; 0 when none is loaded.
pub const PROJECT_OMS: u32 = 316;
/// The ServerSession.Role bit seen set on secured (SessionKey) PLCs in TIA Portal
/// captures (s7commplus `SERVER_SESSION_ROLE_SECURED_BIT`); not verified against a
/// live PLC.
pub const ROLE_SECURED_BIT: u32 = 0x2000_0000;

/// The UDINT elements of a ServerSessionVersion struct value
/// (`[flags][STRUCT][u32 struct id][key flags type value]...[0]`), walked at element
/// boundaries. The walk stops at the terminator, at an element it cannot size or at
/// damage, keeping what it read; a value that is not a struct gives none.
pub fn struct_uints(raw: &[u8]) -> BTreeMap<u32, u32> {
    let mut elements = BTreeMap::new();
    if raw.len() < 2 || raw[1] != datatype::STRUCT {
        return elements;
    }
    let mut cursor = Cursor::at(raw, 6);
    while cursor.offset() < raw.len() {
        let Ok(key) = cursor.vlq_u32() else { break };
        if key == 0 {
            break;
        }
        let (Ok(flags), Ok(kind)) = (cursor.u8(), cursor.u8()) else {
            break;
        };
        if flags & 0x10 != 0 {
            break;
        }
        match kind {
            datatype::UDINT => {
                let Ok(value) = cursor.vlq_u32() else { break };
                elements.insert(key, value);
            }
            datatype::WSTRING | datatype::BLOB | datatype::S7STRING => {
                let Ok(length) = cursor.vlq_u32() else { break };
                if cursor.bytes(length as usize).is_err() {
                    break;
                }
            }
            _ => break,
        }
    }
    elements
}

/// (SystemOMS, ProjectOMS) of a ServerSessionVersion: `None` without a SystemOMS
/// (the bare UDINT older PLCs send), ProjectOMS `None` when element 316 is absent.
pub fn oms_version(raw: &[u8]) -> Option<(u32, Option<u32>)> {
    let elements = struct_uints(raw);
    Some((
        *elements.get(&SYSTEM_OMS)?,
        elements.get(&PROJECT_OMS).copied(),
    ))
}

/// `V1`..`V7` for the OMS session versions 64..448, `OMS <value>` otherwise.
pub fn oms_version_name(value: u32) -> String {
    if value.is_multiple_of(64) && (64..=448).contains(&value) {
        format!("V{}", value / 64)
    } else {
        format!("OMS {value}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_oms_versions_past_the_device_string() {
        let mut raw = alloc::vec![0x00, datatype::STRUCT, 0, 0, 0, 1];
        raw.extend_from_slice(&[0x82, 0x3f, 0x00, datatype::WSTRING, 3, b'a', b';', b'b']);
        raw.extend_from_slice(&[0x82, 0x3b, 0x00, datatype::UDINT, 0x82, 0x40]); // 315 = 320
        raw.extend_from_slice(&[0x82, 0x3c, 0x00, datatype::UDINT, 0x00]); // 316 = 0
        raw.push(0);
        assert_eq!(oms_version(&raw), Some((320, Some(0))));
        assert_eq!(oms_version(&raw[..raw.len() - 6]), Some((320, None)));
        assert_eq!(oms_version(&[0x00, datatype::UDINT, 0x05]), None);
        assert_eq!(oms_version(&raw[..10]), None);
        assert_eq!(oms_version_name(320), "V5");
        assert_eq!(oms_version_name(65), "OMS 65");
    }
}
