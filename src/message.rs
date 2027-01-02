//! Frames, message headers and the request payloads of a session, following
//! s7commplus-lean `Frame.lean`, `Message.lean`, `Fragments.lean`, `Session.lean`,
//! `Access.lean` and `Write.lean` (s7commplus `_session_core.py`, `client.py`).

use crate::cursor::Cursor;
use crate::pvalue::{PValue, datatype};
use crate::tree::{Frame, Item, Value, decode_item, decode_tree, step};
use crate::{DecodeError, vlq};
use alloc::string::String;
use alloc::vec::Vec;

/// The first byte of every frame and of its trailer.
pub const PROTOCOL_ID: u8 = 0x72;

/// Frame versions.
pub mod version {
    pub const V1: u8 = 0x01;
    pub const V2: u8 = 0x02;
    pub const V3: u8 = 0x03;
    pub const SYSTEM_EVENT: u8 = 0xfe;
}

/// Opcodes.
pub mod opcode {
    pub const REQUEST: u8 = 0x31;
    pub const RESPONSE: u8 = 0x32;
    /// Seen on some older firmware.
    pub const RESPONSE2: u8 = 0x02;
    pub const NOTIFICATION: u8 = 0x33;
}

/// Function codes.
pub mod function {
    pub const ERROR: u16 = 0x04b1;
    pub const EXPLORE: u16 = 0x04bb;
    pub const CREATE_OBJECT: u16 = 0x04ca;
    pub const DELETE_OBJECT: u16 = 0x04d4;
    pub const SET_VARIABLE: u16 = 0x04f2;
    pub const GET_VARIABLE: u16 = 0x04fc;
    pub const GET_LINK: u16 = 0x0524;
    pub const SET_MULTI_VARIABLES: u16 = 0x0542;
    pub const GET_MULTI_VARIABLES: u16 = 0x054c;
    pub const BEGIN_SEQUENCE: u16 = 0x0556;
    pub const END_SEQUENCE: u16 = 0x0560;
    pub const INVOKE: u16 = 0x056b;
    pub const SET_VAR_SUBSTREAMED: u16 = 0x057c;
    pub const GET_VAR_SUBSTREAMED: u16 = 0x0586;
    pub const INIT_SSL: u16 = 0x05b3;
}

/// Object, class and attribute ids.
pub mod ids {
    pub const NULL_SERVER_SESSION: u32 = 288;
    pub const SERVER_SESSION_CONTAINER: u32 = 285;
    pub const GET_NEW_RID_ON_SERVER: u32 = 211;
    pub const CLASS_SERVER_SESSION: u32 = 287;
    pub const CLASS_SUBSCRIPTIONS: u32 = 255;
    pub const OBJECT_VARIABLE_TYPE_NAME: u32 = 233;
    pub const SERVER_SESSION_CLIENT_RID: u32 = 300;
    pub const SERVER_SESSION_REQUEST: u32 = 303;
    pub const SERVER_SESSION_RESPONSE: u32 = 304;
    pub const SERVER_SESSION_VERSION: u32 = 306;
    /// ServerSession.Role.
    pub const SERVER_SESSION_ROLE: u32 = 299;
    /// ServerSession.Roles.
    pub const SERVER_SESSION_ROLES: u32 = 305;
    pub const THE_PLC_PROGRAM: u32 = 3;
    pub const BLOCK_NUMBER: u32 = 2521;
    pub const DB_CLASS: u32 = 2574;
    pub const EFFECTIVE_PROTECTION_LEVEL: u32 = 1842;
    pub const LEGITIMATE: u32 = 1846;
    pub const TYPE_INFO_CONTAINER: u32 = 537;
    pub const OBJECT_QUALIFIER: u32 = 1256;
    pub const PARENT_RID: u32 = 1257;
    pub const COMPOSITION_AID: u32 = 1258;
    pub const KEY_QUALIFIER: u32 = 1259;
    /// The access area of data block 0; a data block's is this plus its number.
    pub const DB_ACCESS_AREA_BASE: u32 = 0x8a0e_0000;
    /// The sub-area of a data block's actual values.
    pub const DB_VALUE_ACTUAL: u32 = 2550;
    /// The sub-area of the I, Q and M areas' actual values.
    pub const CONTROLLER_AREA_VALUE_ACTUAL: u32 = 3736;
    pub const NATIVE_THE_I_AREA: u32 = 80;
    pub const NATIVE_THE_Q_AREA: u32 = 81;
    pub const NATIVE_THE_M_AREA: u32 = 82;
}

/// Appends a frame around `data`: header, data and trailer.
pub fn encode_frame(version: u8, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 8);
    out.extend_from_slice(&[PROTOCOL_ID, version]);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&[PROTOCOL_ID, version, 0, 0]);
    out
}

/// A 14-byte request header.
pub fn request_header(function: u16, sequence: u16, session: u32, transport_flags: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(14);
    out.push(opcode::REQUEST);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&function.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&session.to_be_bytes());
    out.push(transport_flags);
    out
}

/// A 10-byte response header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseHeader {
    pub opcode: u8,
    pub function: u16,
    pub sequence: u16,
    pub transport_flags: u8,
}

/// Splits a response message into its header and payload.
pub fn split_response(message: &[u8]) -> Result<(ResponseHeader, &[u8]), DecodeError> {
    let mut cursor = Cursor::new(message);
    let op = cursor.u8()?;
    if op != opcode::RESPONSE && op != opcode::RESPONSE2 {
        return Err(DecodeError::Invalid {
            offset: 0,
            what: "not a response opcode",
        });
    }
    cursor.skip(2)?;
    let function = cursor.u16be()?;
    cursor.skip(2)?;
    let sequence = cursor.u16be()?;
    let transport_flags = cursor.u8()?;
    Ok((
        ResponseHeader {
            opcode: op,
            function,
            sequence,
            transport_flags,
        },
        cursor.rest(),
    ))
}

/// The result of looking for a complete message at the start of a byte stream.
#[derive(Debug, PartialEq, Eq)]
pub enum Assembled {
    /// More bytes are needed.
    Incomplete,
    /// A message: its frame version, the data of its fragments joined, and how many
    /// stream bytes it took.
    Complete {
        version: u8,
        data: Vec<u8>,
        /// The length of each fragment's data in `data`, in order.
        fragments: Vec<usize>,
        consumed: usize,
    },
}

/// The most fragments of one message, as in the Python client.
pub const MAX_FRAGMENTS: usize = 4096;

/// Looks for one complete (possibly fragmented) message at the start of `stream`: a
/// fragment is a header and its data; four bytes equal to the trailer end the message,
/// anything else must be the next fragment's header (s7commplus-lean `Fragments.lean`).
pub fn assemble(stream: &[u8]) -> Result<Assembled, DecodeError> {
    let mut offset = 0;
    let mut data = Vec::new();
    let mut fragments = Vec::new();
    let mut version = None;
    let mut events = 0;
    for _ in 0..MAX_FRAGMENTS + MAX_SYSTEM_EVENTS {
        if stream.len() < offset + 4 {
            return Ok(Assembled::Incomplete);
        }
        if stream[offset] != PROTOCOL_ID {
            return Err(DecodeError::Invalid {
                offset,
                what: "expected the S7CommPlus protocol id 0x72",
            });
        }
        let v = stream[offset + 1];
        if v == version::SYSTEM_EVENT && version.is_some_and(|first| first != v) {
            // A SystemEvent between the fragments of a response: passed over when it is
            // skippable, with its own trailer if one follows (s7commplus `_reassemble`).
            let length = usize::from(u16::from_be_bytes([stream[offset + 2], stream[offset + 3]]));
            let end = offset + 4 + length;
            if stream.len() < end + 4 {
                return Ok(Assembled::Incomplete);
            }
            events += 1;
            if !system_event_skippable(&stream[offset + 4..end]) || events > MAX_SYSTEM_EVENTS {
                return Err(DecodeError::Invalid {
                    offset,
                    what: "a SystemEvent between fragments may carry an error",
                });
            }
            offset = if stream[end..end + 4] == [PROTOCOL_ID, v, 0, 0] {
                end + 4
            } else {
                end
            };
            continue;
        }
        match version {
            None => {
                if !matches!(
                    v,
                    version::V1 | version::V2 | version::V3 | version::SYSTEM_EVENT
                ) {
                    return Err(DecodeError::Invalid {
                        offset: offset + 1,
                        what: "unknown frame version",
                    });
                }
                version = Some(v);
            }
            Some(first) if first != v => {
                return Err(DecodeError::Invalid {
                    offset: offset + 1,
                    what: "fragment version differs from the first fragment",
                });
            }
            _ => {}
        }
        let length = usize::from(u16::from_be_bytes([stream[offset + 2], stream[offset + 3]]));
        let end = offset + 4 + length;
        if version == Some(v) && v == version::SYSTEM_EVENT && offset == 0 {
            // A SystemEvent is one frame, with or without its own trailer.
            if stream.len() < end + 4 {
                return Ok(Assembled::Incomplete);
            }
            let trailer = stream[end..end + 4] == [PROTOCOL_ID, v, 0, 0];
            return Ok(Assembled::Complete {
                version: v,
                data: stream[offset + 4..end].to_vec(),
                fragments: alloc::vec![length],
                consumed: if trailer { end + 4 } else { end },
            });
        }
        if stream.len() < end + 4 {
            return Ok(Assembled::Incomplete);
        }
        data.extend_from_slice(&stream[offset + 4..end]);
        fragments.push(length);
        if stream[end..end + 4] == [PROTOCOL_ID, v, 0, 0] {
            return Ok(Assembled::Complete {
                version: v,
                data,
                fragments,
                consumed: end + 4,
            });
        }
        if length == 0 {
            return Err(DecodeError::Invalid {
                offset,
                what: "empty fragment before the last",
            });
        }
        offset = end;
    }
    Err(DecodeError::Invalid {
        offset,
        what: "too many fragments",
    })
}

/// Whether a SystemEvent payload may be passed over while a reply is awaited: one of 16
/// to 19 bytes, or one with no Struct after its 16 fixed bytes (an informational message
/// such as LOGOUT). Any other may carry an error (s7commplus
/// `_system_event_return_value`, s7commplus-lean `systemEventSkippable`).
pub fn system_event_skippable(payload: &[u8]) -> bool {
    payload.len() >= 16 && (payload.len() < 20 || payload[16..20] != [0, 0, 0, 0x17])
}

/// The most skippable SystemEvents one response may carry, as in s7commplus.
pub const MAX_SYSTEM_EVENTS: usize = 16;

/// Drops the skippable SystemEvents (each with its own trailer `72 fe 00 00`, if one
/// follows) before and between the fragments of a received response; the first frame
/// that is no fragment ends the walk and is kept with what follows. A SystemEvent that
/// may carry an error is refused (s7commplus-lean `dropSystemEvents`).
pub fn drop_system_events(buffer: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let mut kept = Vec::with_capacity(buffer.len());
    let mut rest = buffer;
    for _ in 0..MAX_FRAGMENTS + MAX_SYSTEM_EVENTS + 1 {
        let [b0, b1, b2, b3, ..] = *rest else {
            kept.extend_from_slice(rest);
            return Ok(kept);
        };
        let length = usize::from(u16::from_be_bytes([b2, b3]));
        if b0 == PROTOCOL_ID && b1 == version::SYSTEM_EVENT {
            let payload = rest.get(4..4 + length).ok_or(DecodeError::Truncated)?;
            if !system_event_skippable(payload) {
                return Err(DecodeError::Invalid {
                    offset: buffer.len() - rest.len(),
                    what: "a SystemEvent between fragments may carry an error",
                });
            }
            rest = &rest[4 + length..];
            if rest.starts_with(&[PROTOCOL_ID, version::SYSTEM_EVENT, 0, 0]) {
                rest = &rest[4..];
            }
        } else if length == 0 || rest.len() < 4 + length {
            kept.extend_from_slice(rest);
            return Ok(kept);
        } else {
            kept.extend_from_slice(&rest[..4 + length]);
            rest = &rest[4 + length..];
        }
    }
    Err(DecodeError::Invalid {
        offset: buffer.len() - rest.len(),
        what: "too many fragments and SystemEvents",
    })
}

/// Reassembles one whole received message, which must take all of `message`: the
/// skippable SystemEvents in it dropped, its version and its fragments' data joined
/// (s7commplus-lean `reassemble` after `dropSystemEvents`).
pub fn reassemble(message: &[u8]) -> Result<(u8, Vec<u8>), DecodeError> {
    let kept = drop_system_events(message)?;
    match assemble(&kept)? {
        Assembled::Complete {
            version,
            data,
            consumed,
            ..
        } if consumed == kept.len() => Ok((version, data)),
        Assembled::Complete { consumed, .. } => Err(DecodeError::Invalid {
            offset: consumed,
            what: "bytes after the message",
        }),
        Assembled::Incomplete => Err(DecodeError::Truncated),
    }
}

/// What to do with a message that arrives while the client waits for a reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Incoming {
    /// The reply (or a message too short for a response header, which its check refuses).
    Reply,
    /// A reply to an earlier request, to skip.
    Stale,
    /// A subscription or alarm notification, to queue.
    Notification,
}

/// The application data of an unsealed frame's first fragment: the data after its
/// header, and after the integrity digest of a V3 frame (s7commplus-lean `incomingMessage`).
pub fn incoming_message(frame: &[u8]) -> Result<&[u8], DecodeError> {
    let [PROTOCOL_ID, frame_version, b2, b3, ..] = *frame else {
        return Err(DecodeError::Invalid {
            offset: 0,
            what: "not an S7CommPlus frame",
        });
    };
    let length = usize::from(u16::from_be_bytes([b2, b3]));
    let data = &frame[4..frame.len().min(4 + length)];
    v3_application_data(frame_version, data)
}

/// The application data of a message: after the integrity digest when it is a V3 one
/// that no SessionKey opened.
pub fn v3_application_data(frame_version: u8, data: &[u8]) -> Result<&[u8], DecodeError> {
    if frame_version != version::V3 || data.is_empty() {
        return Ok(data);
    }
    let skip = 1 + usize::from(data[0]);
    if data.len() <= skip {
        return Err(DecodeError::Invalid {
            offset: 0,
            what: "truncated V3 integrity envelope",
        });
    }
    Ok(&data[skip..])
}

/// Sorts a message that arrives while the client waits for the reply with sequence
/// number `expected`: a notification, a reply to one of the 32767 requests before it, or
/// the reply; any other opcode is an error (s7commplus `_sort_incoming`, s7commplus-lean
/// `sortIncoming`).
pub fn sort_incoming(message: &[u8], expected: u16) -> Result<Incoming, DecodeError> {
    if message.len() < 10 {
        return Ok(Incoming::Reply);
    }
    match message[0] {
        opcode::NOTIFICATION => Ok(Incoming::Notification),
        opcode::RESPONSE | opcode::RESPONSE2 => {
            let sequence = u16::from_be_bytes([message[7], message[8]]);
            let distance = expected.wrapping_sub(sequence);
            Ok(if distance != 0 && distance < 0x8000 {
                Incoming::Stale
            } else {
                Incoming::Reply
            })
        }
        _ => Err(DecodeError::Invalid {
            offset: 0,
            what: "unexpected opcode while waiting for a reply",
        }),
    }
}

/// How the KeyQualifier of an object qualifier is written: a fixed word (V1 sessions)
/// or a VLQ and a `0x00` byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QualifierForm {
    Fixed,
    Vlq,
}

/// Appends the object qualifier.
pub fn put_object_qualifier(out: &mut Vec<u8>, form: QualifierForm, key_qualifier: u32) {
    out.extend_from_slice(&ids::OBJECT_QUALIFIER.to_be_bytes());
    vlq::put_u32(out, ids::PARENT_RID);
    out.extend_from_slice(&[0x00, datatype::RID, 0, 0, 0, 0]);
    vlq::put_u32(out, ids::COMPOSITION_AID);
    out.extend_from_slice(&[0x00, datatype::AID]);
    vlq::put_u32(out, 0);
    vlq::put_u32(out, ids::KEY_QUALIFIER);
    out.extend_from_slice(&[0x00, datatype::UDINT]);
    match form {
        QualifierForm::Fixed => out.extend_from_slice(&key_qualifier.to_be_bytes()),
        QualifierForm::Vlq => {
            vlq::put_u32(out, key_qualifier);
            out.push(0);
        }
    }
}

/// The address of a variable: symbol CRC, access area, sub-area and LIDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemAddress {
    pub symbol_crc: u32,
    pub access_area: u32,
    pub access_sub_area: u32,
    pub lids: Vec<u32>,
}

impl ItemAddress {
    /// `size` bytes at `start` of data block `db`.
    pub fn db(db: u16, start: u32, size: u32) -> Self {
        ItemAddress {
            symbol_crc: 0,
            access_area: ids::DB_ACCESS_AREA_BASE + u32::from(db),
            access_sub_area: ids::DB_VALUE_ACTUAL,
            lids: alloc::vec![3, start, size],
        }
    }

    /// `size` bytes at `start` of the I, Q or M area (access area 80, 81 or 82).
    pub fn area(area: u32, start: u32, size: u32) -> Self {
        ItemAddress {
            symbol_crc: 0,
            access_area: area,
            access_sub_area: ids::CONTROLLER_AREA_VALUE_ACTUAL,
            lids: alloc::vec![3, start, size],
        }
    }

    /// A variable by its access area and LID path, without a layout check.
    pub fn symbolic(access_area: u32, lids: Vec<u32>) -> Self {
        ItemAddress {
            symbol_crc: 0,
            access_area,
            access_sub_area: if access_area >= ids::DB_ACCESS_AREA_BASE {
                ids::DB_VALUE_ACTUAL
            } else {
                ids::CONTROLLER_AREA_VALUE_ACTUAL
            },
            lids,
        }
    }

    pub fn field_count(&self) -> usize {
        4 + self.lids.len()
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        vlq::put_u32(out, self.symbol_crc);
        vlq::put_u32(out, self.access_area);
        vlq::put_u32(out, self.lids.len() as u32 + 1);
        vlq::put_u32(out, self.access_sub_area);
        for lid in &self.lids {
            vlq::put_u32(out, *lid);
        }
    }
}

fn put_addresses(out: &mut Vec<u8>, addresses: &[ItemAddress]) {
    out.extend_from_slice(&[0, 0, 0, 0]);
    vlq::put_u32(out, addresses.len() as u32);
    vlq::put_u32(
        out,
        addresses
            .iter()
            .map(ItemAddress::field_count)
            .sum::<usize>() as u32,
    );
    for a in addresses {
        a.encode(out);
    }
}

/// A GetMultiVariables payload, with four fill bytes (the IntegrityId goes before them).
pub fn read_payload(addresses: &[ItemAddress], form: QualifierForm) -> Vec<u8> {
    let mut out = Vec::new();
    put_addresses(&mut out, addresses);
    put_object_qualifier(&mut out, form, 0);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// A SetMultiVariables payload, with four fill bytes.
pub fn write_payload(addresses: &[ItemAddress], values: &[Value], form: QualifierForm) -> Vec<u8> {
    let mut out = Vec::new();
    put_addresses(&mut out, addresses);
    for (index, value) in values.iter().enumerate() {
        vlq::put_u32(&mut out, index as u32 + 1);
        value.encode(&mut out);
    }
    out.push(0);
    put_object_qualifier(&mut out, form, 0);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// A GetMultiVariables reply up to the end of its error list.
#[derive(Debug, Clone, PartialEq)]
pub struct ReadReply {
    pub return_value: u64,
    pub values: Vec<(u32, Value)>,
    pub errors: Vec<(u32, u64)>,
}

fn decode_errors(cursor: &mut Cursor) -> Result<Vec<(u32, u64)>, DecodeError> {
    let mut errors = Vec::new();
    loop {
        let item = cursor.vlq_u32()?;
        if item == 0 {
            return Ok(errors);
        }
        errors.push((item, cursor.vlq_u64()?));
    }
}

/// Decodes a GetMultiVariables reply payload.
pub fn decode_read_reply(payload: &[u8]) -> Result<ReadReply, DecodeError> {
    let mut cursor = Cursor::new(payload);
    let return_value = cursor.vlq_u64()?;
    let mut values = Vec::new();
    loop {
        let item = cursor.vlq_u32()?;
        if item == 0 {
            break;
        }
        values.push((item, crate::tree::decode_value(&mut cursor)?));
    }
    let errors = decode_errors(&mut cursor)?;
    Ok(ReadReply {
        return_value,
        values,
        errors,
    })
}

impl ReadReply {
    /// Whether the PLC refused the request as a whole: a non-zero return value and no
    /// item errors (s7commplus-lean `ReadReply.refused`).
    pub fn refused(&self) -> bool {
        self.return_value != 0 && self.errors.is_empty()
    }

    /// One result per requested item: every item fails with the return value when the
    /// request was [refused](Self::refused) as a whole, else as [`results`](Self::results)
    /// (s7commplus-lean `ReadReply.itemResults`).
    pub fn item_results(&self, count: usize) -> Result<Vec<Result<Value, u64>>, DecodeError> {
        if self.refused() {
            return Ok(alloc::vec![Err(self.return_value); count]);
        }
        self.results(count)
    }

    /// One result per requested item, in order: its value or its PLC error. A NULL
    /// value next to an error counts as that error. A reply that names an item twice,
    /// outside the request, or leaves one unanswered is refused.
    pub fn results(&self, count: usize) -> Result<Vec<Result<Value, u64>>, DecodeError> {
        let bad = DecodeError::Invalid {
            offset: 0,
            what: "read reply does not answer every item exactly once",
        };
        let in_range = |n: u32| n >= 1 && (n as usize) <= count;
        let mut seen_v = alloc::vec![false; count + 1];
        let mut seen_e = alloc::vec![false; count + 1];
        for (n, _) in &self.values {
            if !in_range(*n) || core::mem::replace(&mut seen_v[*n as usize], true) {
                return Err(bad);
            }
        }
        for (n, _) in &self.errors {
            if !in_range(*n) || core::mem::replace(&mut seen_e[*n as usize], true) {
                return Err(bad);
            }
        }
        (1..=count as u32)
            .map(|n| {
                let value = self.values.iter().find(|(i, _)| *i == n).map(|(_, v)| v);
                let error = self.errors.iter().find(|(i, _)| *i == n).map(|(_, e)| *e);
                match (value, error) {
                    (None, Some(e)) | (Some(Value::Scalar(PValue::Null)), Some(e)) => Ok(Err(e)),
                    (Some(v), None) => Ok(Ok(v.clone())),
                    _ => Err(bad),
                }
            })
            .collect()
    }
}

/// A SetMultiVariables reply: the return value and the item errors.
#[derive(Debug, Clone, PartialEq)]
pub struct WriteReply {
    pub return_value: u64,
    pub errors: Vec<(u32, u64)>,
}

/// Decodes a SetMultiVariables reply payload.
pub fn decode_write_reply(payload: &[u8]) -> Result<WriteReply, DecodeError> {
    let mut cursor = Cursor::new(payload);
    let return_value = cursor.vlq_u64()?;
    // A reply may end right after the return value.
    let errors = if cursor.is_empty() {
        Vec::new()
    } else {
        decode_errors(&mut cursor)?
    };
    Ok(WriteReply {
        return_value,
        errors,
    })
}

/// SERVICE_EXECUTED_WITH_PARTIAL_ERROR: source byte 0 and code 19 (s7commplus
/// `ReturnValue.from_int`).
fn partial_error(return_value: u64) -> bool {
    (return_value >> 32) & 0xff == 0 && return_value & 0xffff == 19
}

impl WriteReply {
    /// Whether the reply answers item by item: a zero return value, or a partial error
    /// that lists items. Any other reply refuses the request as a whole (s7commplus
    /// `_write_errors_or_refusal`, s7commplus-lean `WriteReply.perItem`).
    pub fn per_item(&self) -> bool {
        self.return_value == 0 || (partial_error(self.return_value) && !self.errors.is_empty())
    }

    /// The PLC error of each of `count` written items, `None` for one it accepted; every
    /// item fails with the return value when the request was refused as a whole. A list
    /// that names an item twice or outside the request is refused (s7commplus-lean
    /// `WriteReply.itemErrors`).
    pub fn item_errors(&self, count: usize) -> Result<Vec<Option<u64>>, DecodeError> {
        if !self.per_item() {
            return Ok(alloc::vec![Some(self.return_value); count]);
        }
        let mut errors = alloc::vec![None; count];
        for (item, error) in &self.errors {
            let slot = (*item as usize)
                .checked_sub(1)
                .and_then(|index| errors.get_mut(index))
                .filter(|slot| slot.is_none())
                .ok_or(DecodeError::Invalid {
                    offset: 0,
                    what: "write reply names an item twice or outside the request",
                })?;
            *slot = Some(*error);
        }
        Ok(errors)
    }
}

/// The leading return value of a reply payload.
pub fn return_value(payload: &[u8]) -> Result<u64, DecodeError> {
    Cursor::new(payload).vlq_u64()
}

/// An EXPLORE payload for the attributes of an object's children, with five fill bytes.
pub fn explore_payload(explore_id: u32, attributes: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&explore_id.to_be_bytes());
    vlq::put_u32(&mut out, 0);
    out.extend_from_slice(&[1, 1, 0, 0]);
    vlq::put_u32(&mut out, attributes.len() as u32);
    for a in attributes {
        vlq::put_u32(&mut out, *a);
    }
    out.extend_from_slice(&[0, 0, 0, 0, 0]);
    out
}

/// The object trees of an EXPLORE reply. A controller follows the return value with
/// the ExploreId and, in a session with IntegrityIds, an IntegrityId; the emulator
/// starts the objects right away. Trees are read while the next byte starts one.
pub fn explore_trees(payload: &[u8]) -> Result<Vec<Vec<Item>>, DecodeError> {
    let mut cursor = Cursor::new(payload);
    let rv = cursor.vlq_u64()?;
    if rv != 0 {
        return Err(DecodeError::Remote(rv));
    }
    if cursor.peek().is_some() && cursor.peek() != Some(0xa1) {
        cursor.u32be()?;
        if cursor.peek().is_some() && cursor.peek() != Some(0xa1) {
            cursor.vlq_u32()?;
        }
    }
    let mut trees = Vec::new();
    while cursor.peek() == Some(0xa1) {
        trees.push(decode_tree(&mut cursor)?);
    }
    Ok(trees)
}

fn wstring_attribute(out: &mut Vec<u8>, id: u32, text: &str) {
    Item::Attribute(id, Value::Scalar(PValue::WString(text.as_bytes().to_vec()))).encode(out);
}

/// The CreateObject payload that opens a session: the ServerSession object tree the
/// Python client sends. `role` is the ServerSession.Role to ask for, when any.
pub fn create_object_payload(role: Option<u32>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&ids::SERVER_SESSION_CONTAINER.to_be_bytes());
    PValue::UDInt(0).encode(&mut out);
    out.extend_from_slice(&[0, 0, 0, 0]);
    let start = |class_id| Item::ObjectStart {
        relation_id: ids::GET_NEW_RID_ON_SERVER,
        class_id,
        class_flags: 0,
        attribute_id: 0,
        attribute_flags: 0,
    };
    start(ids::CLASS_SERVER_SESSION).encode(&mut out);
    let client = "s7commplus";
    wstring_attribute(&mut out, ids::OBJECT_VARIABLE_TYPE_NAME, client);
    wstring_attribute(&mut out, 289, "1:::6.0::s7commplus");
    wstring_attribute(&mut out, 296, client);
    wstring_attribute(&mut out, 297, "");
    wstring_attribute(&mut out, 298, client);
    if let Some(role) = role {
        Item::Attribute(ids::SERVER_SESSION_ROLE, Value::Scalar(PValue::UDInt(role)))
            .encode(&mut out);
    }
    Item::Attribute(
        ids::SERVER_SESSION_CLIENT_RID,
        Value::Scalar(PValue::Rid(0x80c3_c901)),
    )
    .encode(&mut out);
    wstring_attribute(&mut out, 301, "");
    start(ids::CLASS_SUBSCRIPTIONS).encode(&mut out);
    wstring_attribute(
        &mut out,
        ids::OBJECT_VARIABLE_TYPE_NAME,
        "SubscriptionContainer",
    );
    Item::ObjectEnd.encode(&mut out);
    Item::ObjectEnd.encode(&mut out);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// What a CreateObject reply carries.
#[derive(Debug, Clone, PartialEq)]
pub struct CreateObjectReply {
    pub return_value: u64,
    pub session_id: u32,
    pub subscription_container_id: u32,
    /// The encoded value of attribute 306, echoed back in the session setup.
    pub server_session_version: Option<Vec<u8>>,
    /// A SessionKey controller's public-key fingerprint (attribute 233), `FF:HHHH…`.
    pub fingerprint: Option<String>,
    /// A SessionKey controller's session challenge (attribute 303).
    pub challenge: Option<Vec<u8>>,
    /// ServerSession.Role (attribute 299).
    pub role: Option<u32>,
    /// ServerSession.Roles, the mask of every role the session may take (attribute 305).
    pub roles: Option<u32>,
}

/// Decodes a CreateObject reply payload: return value, object ids, then the tree.
pub fn decode_create_object_reply(payload: &[u8]) -> Result<CreateObjectReply, DecodeError> {
    let mut cursor = Cursor::new(payload);
    let return_value = cursor.vlq_u64()?;
    let count = cursor.u8()?;
    if count == 0 {
        return Err(DecodeError::Remote(return_value));
    }
    let mut object_ids = Vec::new();
    for _ in 0..count {
        object_ids.push(cursor.vlq_u32()?);
    }
    let mut reply = CreateObjectReply {
        return_value,
        session_id: object_ids[0],
        subscription_container_id: object_ids.get(1).copied().unwrap_or(0),
        server_session_version: None,
        fingerprint: None,
        challenge: None,
        role: None,
        roles: None,
    };
    // Walk the tree item by item, keeping the bytes of attribute 306 (the last one).
    let data = cursor.data();
    let mut stack: Vec<Frame> = Vec::new();
    let mut version_start: Option<(usize, usize)> = None; // (start, depth of its struct)
    loop {
        let top = stack.last().copied().unwrap_or(Frame::Object);
        let item_start = cursor.offset();
        let item = decode_item(top, &mut cursor)?;
        if !step(&mut stack, &item) {
            return Err(cursor.invalid("object tree element out of place"));
        }
        match &item {
            Item::Attribute(ids::SERVER_SESSION_VERSION, _) => {
                let value_start = value_offset(data, item_start)?;
                reply.server_session_version = Some(data[value_start..cursor.offset()].to_vec());
            }
            Item::AttributeStruct(ids::SERVER_SESSION_VERSION, _) => {
                let value_start = value_offset(data, item_start)?;
                version_start = Some((value_start, stack.len() - 1));
            }
            Item::StructEnd => {
                if let Some((start, depth)) = version_start
                    && stack.len() == depth
                {
                    reply.server_session_version = Some(data[start..cursor.offset()].to_vec());
                    version_start = None;
                }
            }
            Item::Attribute(
                ids::OBJECT_VARIABLE_TYPE_NAME,
                Value::Scalar(PValue::WString(text)),
            ) => {
                if let Ok(text) = core::str::from_utf8(text) {
                    // A full key id `FF:HHHHHHHHHHHHHHHH`, or only the key family `FF`, as
                    // older PLCs advertise it (s7commplus `parse_family_identifier`).
                    let full = text.chars().count() == 19 && text.chars().nth(2) == Some(':');
                    let family_only =
                        text.len() == 2 && text.bytes().all(|b| b.is_ascii_hexdigit());
                    if reply.fingerprint.is_none() && (full || family_only) {
                        reply.fingerprint = Some(String::from(text));
                    }
                }
            }
            Item::Attribute(
                ids::SERVER_SESSION_REQUEST,
                Value::Array {
                    datatype: datatype::USINT,
                    elements,
                },
            ) if reply.challenge.is_none() => {
                reply.challenge = Some(elements.clone());
            }
            Item::Attribute(ids::SERVER_SESSION_ROLE, Value::Scalar(PValue::UDInt(role))) => {
                reply.role = Some(*role);
            }
            Item::Attribute(ids::SERVER_SESSION_ROLES, Value::Scalar(PValue::UDInt(roles))) => {
                reply.roles = Some(*roles);
            }
            _ => {}
        }
        if stack.is_empty() {
            break;
        }
    }
    Ok(reply)
}

/// Where the value of the attribute item at `item_start` starts: after its tag and id.
fn value_offset(data: &[u8], item_start: usize) -> Result<usize, DecodeError> {
    let mut cursor = Cursor::at(data, item_start + 1);
    cursor.vlq_u32()?;
    Ok(cursor.offset())
}

/// Empties the WString of element 319 (the device's order string) in a
/// ServerSessionVersion, which V1 SessionKey controllers refuse to get back.
pub fn strip_paom_string(version: &[u8]) -> Vec<u8> {
    let needle = [0x82, 0x3f, 0x00, 0x15];
    let Some(index) = version.windows(4).position(|w| w == needle) else {
        return version.to_vec();
    };
    let after = index + 4;
    match vlq::decode_u32(&version[after..]) {
        Ok((length, read)) => {
            let end = after + read + length as usize;
            if end > version.len() {
                return version.to_vec();
            }
            let mut out = version[..after].to_vec();
            out.push(0);
            out.extend_from_slice(&version[end..]);
            out
        }
        Err(_) => version.to_vec(),
    }
}

/// The SetupSession payload: SetMultiVariables on the session object, writing the
/// ServerSessionVersion back to attribute 306.
pub fn setup_session_payload(
    session_id: u32,
    server_session_version: &[u8],
    form: QualifierForm,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&session_id.to_be_bytes());
    vlq::put_u32(&mut out, 1);
    vlq::put_u32(&mut out, 1);
    vlq::put_u32(&mut out, ids::SERVER_SESSION_VERSION);
    vlq::put_u32(&mut out, 1);
    out.extend_from_slice(&strip_paom_string(server_session_version));
    out.push(0);
    put_object_qualifier(&mut out, form, 0);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// GetVarSubstreamed of one address of an object, with four fill bytes.
pub fn get_var_substreamed_payload(object_id: u32, address: u32) -> Vec<u8> {
    get_var_substreamed_path(object_id, &[address])
}

fn put_address(out: &mut Vec<u8>, object_id: u32, address: &[u32]) {
    out.extend_from_slice(&object_id.to_be_bytes());
    put_udint_array(out, address);
}

/// Appends an array of UDINTs with the flags of an address array.
pub(crate) fn put_udint_array(out: &mut Vec<u8>, values: &[u32]) {
    out.extend_from_slice(&[0x20, datatype::UDINT]);
    vlq::put_u32(out, values.len() as u32);
    for v in values {
        vlq::put_u32(out, *v);
    }
}

/// [`get_var_substreamed_payload`] for an address that goes on below the variable, as TIA
/// Portal reads the values of a data block.
pub fn get_var_substreamed_path(object_id: u32, address: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    put_address(&mut out, object_id, address);
    put_object_qualifier(&mut out, QualifierForm::Vlq, 0);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// SetVarSubstreamed of an encoded value to such an address, with four fill bytes.
pub fn set_var_substreamed_path(object_id: u32, address: &[u32], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_address(&mut out, object_id, address);
    put_object_qualifier(&mut out, QualifierForm::Vlq, 0);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(value);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// SetVariable of an encoded value to an address of an object, with four fill bytes.
pub fn set_variable_payload(object_id: u32, address: u32, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&object_id.to_be_bytes());
    vlq::put_u32(&mut out, 1);
    vlq::put_u32(&mut out, address);
    out.extend_from_slice(value);
    put_object_qualifier(&mut out, QualifierForm::Vlq, 0);
    out.push(0);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// Decodes the items of one object at the cursor and returns them, for callers that
/// walk replies that are not trees from their first byte.
pub fn decode_object(cursor: &mut Cursor) -> Result<Vec<Item>, DecodeError> {
    decode_tree(cursor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_object_asks_for_a_role_only_when_given_one() {
        let role = |payload: &[u8]| {
            payload
                .windows(6)
                .find(|w| w.starts_with(&[0xa3, 0x82, 0x2b]))
                .map(|w| w.to_vec())
        };
        assert_eq!(role(&create_object_payload(None)), None);
        assert_eq!(
            role(&create_object_payload(Some(2))),
            Some(alloc::vec![0xa3, 0x82, 0x2b, 0x00, 0x04, 0x02])
        );
    }

    #[test]
    fn assembles_fragments() {
        let mut stream = alloc::vec![
            0x72, 1, 0, 2, 0xaa, 0xbb, 0x72, 1, 0, 1, 0xcc, 0x72, 1, 0, 0, 0x72
        ];
        assert_eq!(
            assemble(&stream),
            Ok(Assembled::Complete {
                version: 1,
                data: alloc::vec![0xaa, 0xbb, 0xcc],
                fragments: alloc::vec![2, 1],
                consumed: 15
            })
        );
        stream.truncate(12);
        assert_eq!(assemble(&stream), Ok(Assembled::Incomplete));
    }

    #[test]
    fn create_object_reply_from_emulator_shape() {
        // return value 0, two ids, an object with a struct attribute 306
        let mut payload = alloc::vec![0x00, 0x02, 0x81, 0x00, 0x05];
        let items = alloc::vec![
            Item::ObjectStart {
                relation_id: 1,
                class_id: 287,
                class_flags: 0,
                attribute_id: 0,
                attribute_flags: 0
            },
            Item::AttributeStruct(306, 314),
            Item::Member(
                319,
                Value::Scalar(PValue::WString(b"1;6ES7 512-1CK01-0AB0;V2.9".to_vec()))
            ),
            Item::Member(315, Value::Scalar(PValue::UDInt(320))),
            Item::Member(316, Value::Scalar(PValue::UDInt(0))),
            Item::StructEnd,
            Item::Attribute(299, Value::Scalar(PValue::UDInt(0x2000_0001))),
            Item::Attribute(305, Value::Scalar(PValue::UDInt(3))),
            Item::ObjectEnd,
        ];
        crate::tree::encode_items(&items, &mut payload);
        let reply = decode_create_object_reply(&payload).unwrap();
        assert_eq!(reply.session_id, 128);
        assert_eq!(reply.subscription_container_id, 5);
        assert_eq!((reply.role, reply.roles), (Some(0x2000_0001), Some(3)));
        let version = reply.server_session_version.unwrap();
        assert_eq!(crate::session::oms_version(&version), Some((320, Some(0))));
        assert_eq!(&version[..2], &[0x00, 0x17]);
        assert_eq!(*version.last().unwrap(), 0x00);
        let stripped = strip_paom_string(&version);
        assert!(stripped.len() < version.len());
    }

    #[test]
    fn short_system_events_are_skipped() {
        assert!(system_event_skippable(&[0; 17]));
        assert!(system_event_skippable(&[0; 19]));
        let mut struct_event = alloc::vec![0; 20];
        struct_event[19] = 0x17;
        assert!(!system_event_skippable(&struct_event));
    }

    #[test]
    fn system_events_between_fragments_are_dropped() {
        let mut stream = alloc::vec![0x72, 1, 0, 2, 0xaa, 0xbb];
        stream.extend_from_slice(&[0x72, 0xfe, 0, 16]);
        stream.extend_from_slice(&[0; 16]);
        stream.extend_from_slice(&[0x72, 1, 0, 1, 0xcc, 0x72, 1, 0, 0]);
        match assemble(&stream) {
            Ok(Assembled::Complete { version, data, .. }) => {
                assert_eq!((version, data), (1, alloc::vec![0xaa, 0xbb, 0xcc]));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_refused_read_fails_every_item() {
        let reply = ReadReply {
            return_value: 0x8104,
            values: alloc::vec![],
            errors: alloc::vec![],
        };
        assert!(reply.refused());
        assert_eq!(
            reply.item_results(2),
            Ok(alloc::vec![Err(0x8104), Err(0x8104)])
        );
    }
}
