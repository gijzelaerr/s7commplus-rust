//! What a session's ServerSessionVersion and CreateObject reply say about it, as
//! s7commplus `legitimation.extract_session_oms_version` and the `secured_session`
//! property read them.

use crate::cursor::Cursor;
use crate::pvalue::datatype;
use crate::vlq;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Element 315 of a ServerSessionVersion: the negotiated OMS session version.
pub const SYSTEM_OMS: u32 = 315;
/// Element 316: the version of the loaded project; 0 when none is loaded.
pub const PROJECT_OMS: u32 = 316;
/// The ServerSession.Role bit seen set on secured (SessionKey) PLCs in TIA Portal
/// captures (s7commplus `SERVER_SESSION_ROLE_SECURED_BIT`); not verified against a
/// live PLC.
pub const ROLE_SECURED_BIT: u32 = 0x2000_0000;

/// One element of a struct value: its key, flags and datatype, and where its value
/// starts and ends in the struct's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructElement {
    /// The element's key (attribute id).
    pub key: u32,
    /// The element's datatype.
    pub datatype: u8,
    /// The offset of the value, after the flags and datatype bytes.
    pub value_start: usize,
    /// The offset just past the value.
    pub end: usize,
}

/// The elements of a struct value (`[flags][STRUCT][u32 struct id][key flags type
/// value]...[0]`), walked at element boundaries: UDINT values and length-prefixed
/// strings and blobs. The walk stops at the terminator, at an element it cannot size or
/// at damage, keeping what it read; a value that is not a struct gives none
/// (s7commplus `legitimation.iter_struct_elements`).
pub fn struct_elements(raw: &[u8]) -> Vec<StructElement> {
    let mut elements = Vec::new();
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
        let value_start = cursor.offset();
        match kind {
            datatype::UDINT => {
                if cursor.vlq_u32().is_err() {
                    break;
                }
            }
            datatype::WSTRING | datatype::BLOB | datatype::S7STRING => {
                let Ok(length) = cursor.vlq_u32() else { break };
                if cursor.bytes(length as usize).is_err() {
                    break;
                }
            }
            _ => break,
        }
        elements.push(StructElement {
            key,
            datatype: kind,
            value_start,
            end: cursor.offset(),
        });
    }
    elements
}

/// The UDINT elements of a ServerSessionVersion struct value, by key (see
/// [`struct_elements`]).
pub fn struct_uints(raw: &[u8]) -> BTreeMap<u32, u32> {
    struct_elements(raw)
        .into_iter()
        .filter(|e| e.datatype == datatype::UDINT)
        .filter_map(|e| {
            Cursor::at(raw, e.value_start)
                .vlq_u32()
                .ok()
                .map(|value| (e.key, value))
        })
        .collect()
}

/// The ServerSessionVersion elements 315-318 as an S7-1500 sends them (VLQ UDINTs
/// 512, 512, 0x2041, 0x2041), from the S7-1500 session setup in bonk-dev/HarpoS7
/// `HarpoS7.PoC/Packets/SetMultiVarsRequest.cs` (`S71500Data`), as s7commplus
/// `_PLCSIM_SERVER_SESSION_VERSION_REWRITES` cites it.
const PLCSIM_REWRITES: [(u32, &[u8]); 4] = [
    (315, &[0x84, 0x00]),
    (316, &[0x84, 0x00]),
    (317, &[0x84, 0x81, 0x82, 0x40]),
    (318, &[0x84, 0x81, 0x82, 0x40]),
];

/// The ServerSessionVersion a PLCSIM session echoes in its setup: elements 315-318
/// rewritten to the S7-1500 values. PLCSIM Advanced accepts the session with its own
/// values but then refuses the password legitimation (s7commplus
/// `_patch_plcsim_server_session_version`, verified there against PLCSIM Advanced V8).
/// Only whole elements are rewritten; the bytes after the last one the walk sizes are
/// copied as they are.
pub fn patch_plcsim_server_session_version(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 8);
    let mut copied = 0;
    for element in struct_elements(raw) {
        let Some((_, replacement)) = PLCSIM_REWRITES.iter().find(|(key, _)| *key == element.key)
        else {
            continue;
        };
        out.extend_from_slice(&raw[copied..element.value_start]);
        out.extend_from_slice(replacement);
        copied = element.end;
    }
    out.extend_from_slice(&raw[copied..]);
    out
}

/// The SystemOMS an older engineering tool echoes (s7commplus `LEGACY_SYSTEM_OMS`).
pub const LEGACY_SYSTEM_OMS: u32 = 704;

/// The ServerSessionVersion a V1 SessionKey session with a password echoes: a SystemOMS
/// (element 315) above [`LEGACY_SYSTEM_OMS`] lowered to it, every other byte kept (s7commplus
/// `_downgrade_system_oms_in_session_version`). A CPU 1214C on FW V4.7 reports 897 and
/// refuses the password of a session that echoes it (gijzelaerr/s7commplus-python#353, seen
/// on that CPU only).
pub fn legacy_system_oms_echo(raw: &[u8]) -> Vec<u8> {
    let element = struct_elements(raw)
        .into_iter()
        .find(|e| e.key == SYSTEM_OMS);
    let reported = element
        .filter(|e| e.datatype == datatype::UDINT)
        .and_then(|e| Some((e, Cursor::at(raw, e.value_start).vlq_u32().ok()?)));
    match reported {
        Some((e, value)) if value > LEGACY_SYSTEM_OMS => {
            let mut out = raw[..e.value_start].to_vec();
            vlq::put_u32(&mut out, LEGACY_SYSTEM_OMS);
            out.extend_from_slice(&raw[e.end..]);
            out
        }
        _ => raw.to_vec(),
    }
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

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn plcsim_echo_rewrites_315_to_318_as_s7commplus_does() {
        // Expected bytes from s7commplus `_patch_plcsim_server_session_version`.
        let raw = unhex(
            "001700000001823f001503613b62823b00048240823c000400823d0004818000823e000405823f00040700",
        );
        assert_eq!(
            patch_plcsim_server_session_version(&raw),
            unhex(
                "001700000001823f001503613b62823b00048400823c00048400823d000484818240823e000484818240823f00040700"
            )
        );
        // An element the walk cannot size ends the rewrite; the rest is copied as is.
        let mut damaged = raw[..raw.len() - 1].to_vec();
        damaged.extend_from_slice(&unhex("82400001ff823b00040100"));
        assert_eq!(
            patch_plcsim_server_session_version(&damaged),
            unhex(
                "001700000001823f001503613b62823b00048400823c00048400823d000484818240823e000484818240823f00040782400001ff823b00040100"
            )
        );
        assert_eq!(
            patch_plcsim_server_session_version(&[0x00, 0x04, 0x05]),
            [0x00, 0x04, 0x05]
        );
    }
}
