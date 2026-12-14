//! Session state and the request path, without I/O (s7commplus `SessionCore`): sequence
//! numbers, IntegrityIds, framing a request and checking its reply.

use alloc::vec::Vec;

use crate::frame::encode_frame;
use crate::message::{request_header, response_header, ResponseHeader};
use crate::protocol::{function, opcode, version};
use crate::{vlq, DecodeError};

/// A request that was framed and awaits its reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub function: u16,
    pub sequence: u16,
    /// Which IntegrityId counter the request used: `Some(true)` read, `Some(false)` write.
    pub reads: Option<bool>,
}

/// Why a reply does not answer the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplyError {
    TooShort,
    Opcode(u8),
    Function { expected: u16, got: u16 },
    Sequence { expected: u16, got: u16 },
}

/// The state of one session.
#[derive(Debug, Clone)]
pub struct Session {
    pub session_id: u32,
    pub sequence: u16,
    /// The version CreateObject negotiated; V2 after TLS.
    pub protocol_version: u8,
    pub with_integrity_id: bool,
    pub integrity_id_read: u32,
    pub integrity_id_write: u32,
}

impl Default for Session {
    fn default() -> Self {
        Session {
            session_id: 0,
            sequence: 1,
            protocol_version: version::V1,
            with_integrity_id: false,
            integrity_id_read: 0,
            integrity_id_write: 0,
        }
    }
}

impl Session {
    pub fn next_sequence(&mut self) -> u16 {
        let sequence = self.sequence;
        self.sequence = self.sequence.wrapping_add(1);
        sequence
    }

    fn uses_integrity_id(&self) -> bool {
        self.with_integrity_id && self.protocol_version >= version::V2
    }

    /// Numbers and frames a request. The IntegrityId, when the session uses one, goes
    /// just before the payload's last `integrity_tail` bytes (4 for the multi-variable
    /// requests, 5 for EXPLORE).
    pub fn encode_request(
        &mut self,
        function_code: u16,
        payload: &[u8],
        integrity_tail: usize,
    ) -> (Vec<u8>, Pending) {
        let sequence = self.next_sequence();
        let flags = if function::uses_flags_34(function_code) {
            0x34
        } else {
            0x36
        };
        let mut request = Vec::with_capacity(payload.len() + 20);
        request_header(
            &mut request,
            function_code,
            sequence,
            self.session_id,
            flags,
        );
        let mut reads = None;
        if self.uses_integrity_id() {
            let read = function::is_read(function_code);
            reads = Some(read);
            let id = if read {
                self.integrity_id_read
            } else {
                self.integrity_id_write
            };
            let mut encoded = Vec::with_capacity(5);
            vlq::encode_u32_into(&mut encoded, id);
            if payload.len() >= integrity_tail {
                let split = payload.len() - integrity_tail;
                request.extend_from_slice(&payload[..split]);
                request.extend_from_slice(&encoded);
                request.extend_from_slice(&payload[split..]);
            } else {
                request.extend_from_slice(&encoded);
                request.extend_from_slice(payload);
            }
        } else {
            request.extend_from_slice(payload);
        }
        let frame = encode_frame(self.protocol_version, &request);
        (
            frame,
            Pending {
                function: function_code,
                sequence,
                reads,
            },
        )
    }

    /// Advances the IntegrityId counter a sent request used.
    pub fn request_sent(&mut self, pending: &Pending) {
        match pending.reads {
            Some(true) => self.integrity_id_read = self.integrity_id_read.wrapping_add(1),
            Some(false) => self.integrity_id_write = self.integrity_id_write.wrapping_add(1),
            None => {}
        }
    }
}

/// Checks that application data answers `pending` and returns its header. A PLC may
/// answer any request with the generic ERROR function, keeping its sequence number.
pub fn check_reply(data: &[u8], pending: &Pending) -> Result<ResponseHeader, ReplyError> {
    let header = response_header(data).map_err(|_: DecodeError| ReplyError::TooShort)?;
    if header.opcode != opcode::RESPONSE && header.opcode != opcode::RESPONSE2 {
        return Err(ReplyError::Opcode(header.opcode));
    }
    if header.function != pending.function && header.function != function::ERROR {
        return Err(ReplyError::Function {
            expected: pending.function,
            got: header.function,
        });
    }
    if header.sequence != pending.sequence {
        return Err(ReplyError::Sequence {
            expected: pending.sequence,
            got: header.sequence,
        });
    }
    Ok(header)
}

/// Whether a reply's 16-bit sequence number precedes the expected one: a stale reply
/// to an earlier request.
pub fn is_stale(sequence: u16, expected: u16) -> bool {
    let distance = expected.wrapping_sub(sequence);
    0 < distance && distance < 0x8000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integrity_id_goes_before_the_fill() {
        let mut session = Session {
            session_id: 0x1234,
            protocol_version: version::V2,
            with_integrity_id: true,
            ..Default::default()
        };
        session.integrity_id_read = 0x80;
        let (frame, pending) =
            session.encode_request(function::GET_MULTI_VARIABLES, &[9, 9, 0, 0, 0, 0], 4);
        assert_eq!(pending.reads, Some(true));
        assert_eq!(
            &frame[4 + 14..frame.len() - 4],
            &[9, 9, 0x81, 0x00, 0, 0, 0, 0]
        );
        session.request_sent(&pending);
        assert_eq!(session.integrity_id_read, 0x81);
    }

    #[test]
    fn stale_sequences() {
        assert!(is_stale(1, 2));
        assert!(is_stale(0xffff, 1));
        assert!(!is_stale(2, 2));
        assert!(!is_stale(3, 2));
    }
}
