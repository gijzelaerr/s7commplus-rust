//! Request builders and reply parsers, without I/O. The layouts follow s7commplus
//! (`client.py`, `codec.py`, `_handshake.py`, `_session_core.py`), the behavioural
//! reference, and lean-s7commplus (`Message.lean`, `Session.lean`, `Reads.lean`,
//! `Write.lean`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::cursor::Reader;
use crate::protocol::{datatype as dt, element, function, ids, opcode, version};
use crate::pvalue;
use crate::{vlq, DecodeError};

/// The 14-byte request header.
pub fn request_header(
    out: &mut Vec<u8>,
    function_code: u16,
    sequence: u16,
    session_id: u32,
    transport_flags: u8,
) {
    out.push(opcode::REQUEST);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&function_code.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.push(transport_flags);
}

/// The 10-byte response header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseHeader {
    pub opcode: u8,
    pub function: u16,
    pub sequence: u16,
    pub transport_flags: u8,
}

pub fn response_header(data: &[u8]) -> Result<ResponseHeader, DecodeError> {
    let mut r = Reader::new(data);
    let opcode = r.u8()?;
    r.skip(2)?;
    let function = r.u16()?;
    r.skip(2)?;
    let sequence = r.u16()?;
    let transport_flags = r.u8()?;
    Ok(ResponseHeader {
        opcode,
        function,
        sequence,
        transport_flags,
    })
}

/// A decoded 64-bit return value (s7commplus `ReturnValue`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReturnValue {
    pub raw: u64,
}

impl ReturnValue {
    /// Bit 63: the request failed.
    pub fn failed(self) -> bool {
        self.raw >> 63 != 0
    }
    /// Bits 39..32: the subsystem that answered, 0 for OMS.
    pub fn source(self) -> u8 {
        (self.raw >> 32) as u8
    }
    /// Bits 46..40: the generic category.
    pub fn generic(self) -> u8 {
        ((self.raw >> 40) & 0x7f) as u8
    }
    /// The signed code: the low 16 bits for source 0, the low 32 bits otherwise.
    pub fn code(self) -> i64 {
        if self.source() != 0 {
            i64::from(self.raw as u32 as i32)
        } else {
            i64::from(self.raw as u16 as i16)
        }
    }
}

/// Service results this crate names (s7commplus `ServiceResult`).
pub mod service_result {
    pub const SERVICE_TLS_ONLY: i64 = -520;
    pub const SERVICE_TOO_MANY_SESSIONS: i64 = -113;
    pub const SERVICE_ACCESS_DENIED: i64 = -100;
    pub const OBJECT_NOT_FOUND: i64 = -12;
    pub const SESSION_PRE_LEGITIMIZED: i64 = 17;
    pub const SERVICE_EXECUTED_WITH_PARTIAL_ERROR: i64 = 19;
}

impl core::fmt::Display for ReturnValue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "0x{:016X} (code {}, generic {}, source {})",
            self.raw,
            self.code(),
            self.generic(),
            self.source()
        )
    }
}

/// The ObjectQualifier that ends GetMultiVariables and SetMultiVariables requests.
/// V1 sessions send the key qualifier as a fixed UInt32; others as a VLQ and a zero byte.
pub fn object_qualifier(out: &mut Vec<u8>, key_qualifier: u32, protocol_version: u8) {
    out.extend_from_slice(&ids::OBJECT_QUALIFIER.to_be_bytes());
    vlq::encode_u32_into(out, ids::PARENT_RID);
    out.extend_from_slice(&[0x00, dt::RID, 0, 0, 0, 0]);
    vlq::encode_u32_into(out, ids::COMPOSITION_AID);
    out.extend_from_slice(&[0x00, dt::AID]);
    vlq::encode_u32_into(out, 0);
    vlq::encode_u32_into(out, ids::KEY_QUALIFIER);
    out.extend_from_slice(&[0x00, dt::UDINT]);
    if protocol_version == version::V1 {
        out.extend_from_slice(&key_qualifier.to_be_bytes());
    } else {
        vlq::encode_u32_into(out, key_qualifier);
        out.push(0x00);
    }
}

/// An item address: symbol CRC, access area, LID count, access sub-area and LIDs.
/// Returns the number of fields it counts in the request's field count.
pub fn item_address(
    out: &mut Vec<u8>,
    area: u32,
    sub_area: u32,
    lids: &[u32],
    symbol_crc: u32,
) -> u32 {
    vlq::encode_u32_into(out, symbol_crc);
    vlq::encode_u32_into(out, area);
    vlq::encode_u32_into(out, lids.len() as u32 + 1);
    vlq::encode_u32_into(out, sub_area);
    for lid in lids {
        vlq::encode_u32_into(out, *lid);
    }
    4 + lids.len() as u32
}

/// The access area of a data block.
pub fn db_area(db_number: u16) -> u32 {
    ids::DB_ACCESS_AREA_BASE + u32::from(db_number)
}

/// The sub-area an access area reads from: DB values for data blocks, controller area
/// values for the native areas.
pub fn sub_area_of(area: u32) -> u32 {
    if area >= 0x8a0e_0000 {
        ids::DB_VALUE_ACTUAL
    } else {
        ids::CONTROLLER_AREA_VALUE_ACTUAL
    }
}

/// One variable address: an access area, its LIDs and a symbol CRC (0 for none). A byte
/// range of a data block or memory area is the LIDs `[3, start, size]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub area: u32,
    pub lids: Vec<u32>,
    pub symbol_crc: u32,
}

impl Address {
    /// `size` bytes from `start` of an access area, in classic-blob form.
    pub fn bytes(area: u32, start: u32, size: u32) -> Self {
        Address {
            area,
            lids: alloc::vec![ids::LID_OMS_STB_CLASSIC_BLOB, start, size],
            symbol_crc: 0,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) -> u32 {
        item_address(
            out,
            self.area,
            sub_area_of(self.area),
            &self.lids,
            self.symbol_crc,
        )
    }
}

/// A value to write: a typed PValue, already encoded with its flags and datatype bytes.
pub type EncodedValue = Vec<u8>;

/// A GetMultiVariables payload (after the request header).
pub fn get_multi_variables(addresses: &[Address], protocol_version: u8) -> Vec<u8> {
    let mut encoded = Vec::new();
    let mut fields = 0;
    for address in addresses {
        fields += address.encode(&mut encoded);
    }
    let mut out = Vec::with_capacity(encoded.len() + 40);
    out.extend_from_slice(&[0, 0, 0, 0]);
    vlq::encode_u32_into(&mut out, addresses.len() as u32);
    vlq::encode_u32_into(&mut out, fields);
    out.extend_from_slice(&encoded);
    object_qualifier(&mut out, 0, protocol_version);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// A SetMultiVariables payload: the addresses, then each value with its item number.
pub fn set_multi_variables(items: &[(Address, EncodedValue)], protocol_version: u8) -> Vec<u8> {
    let mut encoded = Vec::new();
    let mut fields = 0;
    for (address, _) in items {
        fields += address.encode(&mut encoded);
    }
    let mut out = Vec::with_capacity(encoded.len() + 40);
    out.extend_from_slice(&[0, 0, 0, 0]);
    vlq::encode_u32_into(&mut out, items.len() as u32);
    vlq::encode_u32_into(&mut out, fields);
    out.extend_from_slice(&encoded);
    for (number, (_, value)) in items.iter().enumerate() {
        vlq::encode_u32_into(&mut out, number as u32 + 1);
        out.extend_from_slice(value);
    }
    out.push(0x00);
    object_qualifier(&mut out, 0, protocol_version);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// The answer to one item of a read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemResult {
    Value(Vec<u8>),
    Error(u64),
}

/// The S7-1200 single-byte scalar reply suffix (s7commplus `_SCALAR_RESPONSE_SUFFIX`).
const SCALAR_RESPONSE_SUFFIX: [u8; 6] = [0x00, 0x04, 0x00, 0x00, 0x00, 0x00];

fn read_items(r: &mut Reader<'_>, expected: usize) -> Result<Vec<ItemResult>, DecodeError> {
    let mut results: Vec<Option<ItemResult>> = alloc::vec![None; expected];
    while !r.is_empty() {
        let number = r.vlq_u32()? as usize;
        if number == 0 {
            break;
        }
        let mut value = Vec::new();
        pvalue::read_to_bytes(r, &mut value)?;
        let slot = results
            .get_mut(number.wrapping_sub(1))
            .ok_or(DecodeError::Invalid)?;
        if slot.is_some() {
            return Err(DecodeError::Invalid);
        }
        *slot = Some(ItemResult::Value(value));
    }
    while !r.is_empty() {
        let number = r.vlq_u32()? as usize;
        if number == 0 {
            break;
        }
        let error = r.vlq_u64()?;
        let slot = results
            .get_mut(number.wrapping_sub(1))
            .ok_or(DecodeError::Invalid)?;
        // An empty value next to an error is how a PLC answers a missing DB (s7commplus #130).
        match slot {
            Some(ItemResult::Value(v)) if v.is_empty() => {}
            Some(_) => return Err(DecodeError::Invalid),
            None => {}
        }
        *slot = Some(ItemResult::Error(error));
    }
    results
        .into_iter()
        .map(|r| r.ok_or(DecodeError::Invalid))
        .collect()
}

/// A GetMultiVariables reply payload for `expected` items. A reply with a non-zero
/// return value that still answers every item and names at least one failed item is
/// returned per item (a partial error); any other non-zero return value refuses the
/// whole request and is returned as `Err(Ok(return value))`.
pub fn parse_read_reply(
    payload: &[u8],
    expected: usize,
) -> Result<Vec<ItemResult>, Result<ReturnValue, DecodeError>> {
    if expected == 1
        && payload.len() == 8
        && payload.ends_with(&SCALAR_RESPONSE_SUFFIX)
        && payload[1] == 0
    {
        return Ok(alloc::vec![ItemResult::Value(alloc::vec![payload[0]])]);
    }
    let mut r = Reader::new(payload);
    let return_value = r.vlq_u64().map_err(Err)?;
    if return_value == 0 {
        return read_items(&mut r, expected).map_err(Err);
    }
    match read_items(&mut r, expected) {
        Ok(items) if items.iter().any(|i| matches!(i, ItemResult::Error(_))) => Ok(items),
        _ => Err(Ok(ReturnValue { raw: return_value })),
    }
}

/// The per-item errors of a SetMultiVariables reply, by item number (1-based). A partial
/// error (code 19) with a readable item list is returned per item; any other non-zero
/// return value refuses the request as a whole (`Err(Ok(return value))`).
pub fn parse_write_reply(
    payload: &[u8],
    expected: usize,
) -> Result<Vec<(usize, u64)>, Result<ReturnValue, DecodeError>> {
    let mut r = Reader::new(payload);
    let return_value = r.vlq_u64().map_err(Err)?;
    let list = |r: &mut Reader<'_>| -> Result<Vec<(usize, u64)>, DecodeError> {
        let mut errors: Vec<(usize, u64)> = Vec::new();
        while !r.is_empty() {
            let number = r.vlq_u32()? as usize;
            if number == 0 {
                break;
            }
            let error = r.vlq_u64()?;
            if number > expected || errors.iter().any(|(n, _)| *n == number) {
                return Err(DecodeError::Invalid);
            }
            errors.push((number, error));
        }
        Ok(errors)
    };
    if return_value == 0 {
        return list(&mut r).map_err(Err);
    }
    let result = ReturnValue { raw: return_value };
    if result.source() != 0 || result.code() != service_result::SERVICE_EXECUTED_WITH_PARTIAL_ERROR
    {
        return Err(Ok(result));
    }
    match list(&mut r) {
        Ok(errors) if !errors.is_empty() => Ok(errors),
        _ => Err(Ok(result)),
    }
}

/// The leading return value of a reply, with the offset after it.
pub fn return_value(payload: &[u8]) -> Result<(ReturnValue, usize), DecodeError> {
    let (raw, read) = vlq::decode_u64(payload)?;
    Ok((ReturnValue { raw }, read))
}

/// The CreateObject request that opens a session (s7commplus `_encode_create_object`):
/// a NullServerSession with a TIA-Portal-style identification and a subscription
/// container. The caller frames it as V1.
pub fn create_object_request(sequence: u16, client_name: &str) -> Vec<u8> {
    fn wstring_attribute(out: &mut Vec<u8>, id: u32, text: &str) {
        out.push(element::ATTRIBUTE);
        vlq::encode_u32_into(out, id);
        out.extend_from_slice(&[0x00, dt::WSTRING]);
        vlq::encode_u32_into(out, text.len() as u32);
        out.extend_from_slice(text.as_bytes());
    }
    let mut out = Vec::with_capacity(256);
    request_header(
        &mut out,
        function::CREATE_OBJECT,
        sequence,
        ids::OBJECT_NULL_SERVER_SESSION,
        0x36,
    );
    out.extend_from_slice(&ids::OBJECT_SERVER_SESSION_CONTAINER.to_be_bytes());
    out.extend_from_slice(&[0x00, dt::UDINT]);
    vlq::encode_u32_into(&mut out, 0);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.push(element::START_OF_OBJECT);
    out.extend_from_slice(&ids::GET_NEW_RID_ON_SERVER.to_be_bytes());
    vlq::encode_u32_into(&mut out, ids::CLASS_SERVER_SESSION);
    vlq::encode_u32_into(&mut out, 0);
    vlq::encode_u32_into(&mut out, 0);
    wstring_attribute(&mut out, 233, client_name);
    let mut interface = String::from("1:::6.0::");
    interface.push_str(client_name);
    wstring_attribute(&mut out, 289, &interface);
    wstring_attribute(&mut out, 296, client_name);
    wstring_attribute(&mut out, 297, "");
    wstring_attribute(&mut out, 298, client_name);
    out.push(element::ATTRIBUTE);
    vlq::encode_u32_into(&mut out, 299);
    out.extend_from_slice(&[0x00, dt::UDINT]);
    vlq::encode_u32_into(&mut out, 1);
    out.push(element::ATTRIBUTE);
    vlq::encode_u32_into(&mut out, ids::SERVER_SESSION_CLIENT_RID);
    out.extend_from_slice(&[0x00, dt::RID, 0x80, 0xc3, 0xc9, 0x01]);
    wstring_attribute(&mut out, 301, "");
    out.push(element::START_OF_OBJECT);
    out.extend_from_slice(&ids::GET_NEW_RID_ON_SERVER.to_be_bytes());
    vlq::encode_u32_into(&mut out, ids::CLASS_SUBSCRIPTIONS);
    vlq::encode_u32_into(&mut out, 0);
    vlq::encode_u32_into(&mut out, 0);
    wstring_attribute(&mut out, 233, "SubscriptionContainer");
    out.push(element::TERMINATING_OBJECT);
    out.push(element::TERMINATING_OBJECT);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// What a CreateObject reply establishes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CreateObjectReply {
    pub return_value: u64,
    pub object_ids: Vec<u32>,
    /// The raw typed value of attribute 306, echoed back in the session setup.
    pub server_session_version: Option<Vec<u8>>,
    /// `FF:HHHHHHHHHHHHHHHH`, the public key a V1 SessionKey session uses.
    pub public_key_fingerprint: Option<String>,
    /// The 20-byte challenge of a V1 SessionKey session (attribute 303).
    pub session_challenge: Option<Vec<u8>>,
    pub server_session_role: Option<u32>,
    pub server_session_roles: Option<u32>,
}

/// Parses a CreateObject reply's application data (from its opcode). The attributes are
/// found by walking the object tree as s7commplus `parse_create_object_attributes` does.
pub fn parse_create_object_reply(data: &[u8]) -> Result<CreateObjectReply, DecodeError> {
    let mut r = Reader::new(data);
    r.skip(10)?;
    let mut reply = CreateObjectReply {
        return_value: r.vlq_u64()?,
        ..Default::default()
    };
    let count = r.u8()?;
    for _ in 0..count {
        reply.object_ids.push(r.vlq_u32()?);
    }
    scan_session_attributes(r.rest(), &mut reply);
    Ok(reply)
}

fn scan_session_attributes(payload: &[u8], reply: &mut CreateObjectReply) {
    let mut r = Reader::new(payload);
    while let Some(tag) = r.peek() {
        r.skip(1).ok();
        match tag {
            element::ATTRIBUTE => {
                let Ok(id) = r.vlq_u32() else { return };
                let header = (r.u8(), r.u8());
                let (Ok(flags), Ok(datatype)) = header else {
                    return;
                };
                let start = r.pos() - 2;
                match id {
                    ids::SERVER_SESSION_VERSION => {
                        if pvalue::skip_body(&mut r, datatype, flags).is_err() {
                            return;
                        }
                        reply.server_session_version = Some(payload[start..r.pos()].to_vec());
                    }
                    ids::OBJECT_VARIABLE_TYPE_NAME if datatype == dt::WSTRING => {
                        let Ok(length) = r.vlq_u32() else { return };
                        let Ok(raw) = r.bytes(length as usize) else {
                            return;
                        };
                        if let Ok(text) = core::str::from_utf8(raw) {
                            if text.chars().count() == 19 && text.as_bytes().get(2) == Some(&b':') {
                                reply.public_key_fingerprint = Some(String::from(text));
                            }
                        }
                    }
                    ids::SERVER_SESSION_REQUEST if reply.session_challenge.is_none() => {
                        if flags & 0x10 != 0 && datatype == dt::USINT {
                            let Ok(count) = r.vlq_u32() else { return };
                            let Ok(raw) = r.bytes(count as usize) else {
                                return;
                            };
                            reply.session_challenge = Some(raw.to_vec());
                        } else if pvalue::skip_body(&mut r, datatype, flags).is_err() {
                            return;
                        }
                    }
                    ids::SERVER_SESSION_ROLE | ids::SERVER_SESSION_ROLES
                        if flags & 0x70 == 0 && datatype == dt::UDINT =>
                    {
                        let Ok(value) = r.vlq_u32() else { return };
                        if id == ids::SERVER_SESSION_ROLE {
                            reply.server_session_role = Some(value);
                        } else {
                            reply.server_session_roles = Some(value);
                        }
                    }
                    _ => {
                        if pvalue::skip_body(&mut r, datatype, flags).is_err() {
                            return;
                        }
                    }
                }
            }
            element::START_OF_OBJECT => {
                if r.skip(4).is_err() {
                    return;
                }
                for _ in 0..3 {
                    if r.vlq_u32().is_err() {
                        return;
                    }
                }
            }
            _ => {}
        }
    }
}

/// The ServerSessionVersion with its device string (element 319) emptied, as TIA Portal
/// echoes it (s7commplus `_strip_paom_string_in_session_version`).
pub fn strip_paom_string(value: &[u8]) -> Vec<u8> {
    let needle = [0x82, 0x3f, 0x00, dt::WSTRING];
    let Some(index) = value.windows(4).position(|w| w == needle) else {
        return value.to_vec();
    };
    let after = index + 4;
    let Ok((length, read)) = vlq::decode_u32(&value[after..]) else {
        return value.to_vec();
    };
    let end = after + read + length as usize;
    if end > value.len() {
        return value.to_vec();
    }
    let mut out = value[..after].to_vec();
    out.push(0x00);
    out.extend_from_slice(&value[end..]);
    out
}

/// The SetMultiVariables that echoes the ServerSessionVersion back (s7commplus
/// `_build_session_setup_frame`), application data only; it is always framed as V2.
/// `security_key` is the SecurityKey struct of a V1 SessionKey session.
pub fn session_setup_request(
    session_id: u32,
    sequence: u16,
    server_session_version: &[u8],
    protocol_version: u8,
    security_key: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(server_session_version.len() + 64);
    request_header(
        &mut out,
        function::SET_MULTI_VARIABLES,
        sequence,
        session_id,
        0x34,
    );
    out.extend_from_slice(&session_id.to_be_bytes());
    match security_key {
        Some(key) => {
            vlq::encode_u32_into(&mut out, 2);
            vlq::encode_u32_into(&mut out, 2);
            vlq::encode_u32_into(&mut out, 1830);
            vlq::encode_u32_into(&mut out, ids::SERVER_SESSION_VERSION);
            vlq::encode_u32_into(&mut out, 1);
            out.extend_from_slice(key);
            vlq::encode_u32_into(&mut out, 2);
        }
        None => {
            vlq::encode_u32_into(&mut out, 1);
            vlq::encode_u32_into(&mut out, 1);
            vlq::encode_u32_into(&mut out, ids::SERVER_SESSION_VERSION);
            vlq::encode_u32_into(&mut out, 1);
        }
    }
    out.extend_from_slice(&strip_paom_string(server_session_version));
    out.push(0x00);
    object_qualifier(&mut out, 0, protocol_version);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// The DeleteObject that closes the session, application data only.
pub fn delete_session_request(session_id: u32, sequence: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(18);
    request_header(
        &mut out,
        function::DELETE_OBJECT,
        sequence,
        session_id,
        0x34,
    );
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// An EXPLORE payload for an object and attribute list (s7commplus
/// `_build_explore_request`). Its last five bytes are the fill the IntegrityId goes before.
pub fn explore_request(explore_id: u32, attributes: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 5 * attributes.len());
    out.extend_from_slice(&explore_id.to_be_bytes());
    vlq::encode_u32_into(&mut out, 0);
    out.extend_from_slice(&[1, 1, 0, 0]);
    vlq::encode_u32_into(&mut out, attributes.len() as u32);
    for id in attributes {
        vlq::encode_u32_into(&mut out, *id);
    }
    out.extend_from_slice(&[0, 0, 0, 0, 0]);
    out
}

/// The return value a SystemEvent carries, if any (s7commplus
/// `_system_event_return_value`). A negative one is fatal.
pub fn system_event_return_value(payload: &[u8]) -> Result<Option<i64>, DecodeError> {
    if payload.len() < 16 {
        return Err(DecodeError::Invalid);
    }
    if payload.len() == 16 {
        return Ok(None);
    }
    if payload.len() < 20
        || u32::from_be_bytes([payload[16], payload[17], payload[18], payload[19]])
            != u32::from(dt::STRUCT)
    {
        return Ok(None);
    }
    if payload.len() < 24 {
        return Err(DecodeError::Invalid);
    }
    let mut r = Reader::at(payload, 24);
    while r.remaining() >= 4 {
        let member = r.u32()?;
        if member == 0 {
            break;
        }
        let header = r.bytes(4)?;
        let (flags, datatype) = (header[1], header[3]);
        if flags != 0 {
            return Err(DecodeError::Invalid);
        }
        let size = match datatype {
            dt::BOOL | dt::USINT | dt::SINT | dt::BYTE => 1,
            dt::UINT | dt::INT | dt::WORD => 2,
            dt::UDINT | dt::DINT | dt::DWORD | dt::REAL | dt::RID | dt::AID => 4,
            dt::ULINT | dt::LINT | dt::LWORD | dt::LREAL | dt::TIMESTAMP | dt::TIMESPAN => 8,
            _ => return Err(DecodeError::Invalid),
        };
        let value = r.bytes(size)?;
        if member == 40305 {
            if datatype != dt::LINT {
                return Err(DecodeError::Invalid);
            }
            let mut a = [0u8; 8];
            a.copy_from_slice(value);
            return Ok(Some(i64::from_be_bytes(a)));
        }
    }
    Err(DecodeError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn read_reply_with_partial_error() {
        // Return value 0, item 1 = BLOB [1,2], no item 2 value; error list item 2.
        let payload = [
            0x00,
            0x01,
            0x00,
            dt::BLOB,
            0x00,
            0x02,
            1,
            2,
            0x00,
            0x02,
            0x05,
            0x00,
        ];
        assert_eq!(
            parse_read_reply(&payload, 2),
            Ok(vec![ItemResult::Value(vec![1, 2]), ItemResult::Error(5)])
        );
        assert!(parse_read_reply(&payload, 1).is_err());
    }

    #[test]
    fn strips_the_device_string() {
        let value = [
            0x00,
            dt::STRUCT,
            0,
            0,
            1,
            0x3a,
            0x82,
            0x3f,
            0x00,
            0x15,
            0x03,
            b'a',
            b'b',
            b'c',
            0x00,
        ];
        assert_eq!(
            strip_paom_string(&value),
            [
                0x00,
                dt::STRUCT,
                0,
                0,
                1,
                0x3a,
                0x82,
                0x3f,
                0x00,
                0x15,
                0x00,
                0x00
            ]
        );
    }
}
