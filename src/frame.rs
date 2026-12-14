//! Frames: the protocol id `0x72`, a version byte, the big-endian length of the data,
//! the data, and a trailer of the protocol id, the same version byte and a zero word
//! (lean-s7commplus `Frame.lean`). A controller splits a large reply over several
//! fragments and sends the trailer only after the last one (`Fragments.lean`);
//! [`Reassembler`] joins them. SystemEvents (version `0xfe`) have no trailer.

use alloc::vec::Vec;

use crate::protocol::{version, PROTOCOL_ID};
use crate::DecodeError;

/// A frame around `data`: header, data and trailer.
pub fn encode_frame(frame_version: u8, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 8);
    out.extend_from_slice(&[PROTOCOL_ID, frame_version]);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&[PROTOCOL_ID, frame_version, 0, 0]);
    out
}

/// Strictly decodes one complete single-fragment frame: header, exactly `length` data
/// bytes, and a trailer with the same version and a zero word, with nothing after it.
pub fn decode_frame(frame: &[u8]) -> Result<(u8, &[u8]), DecodeError> {
    if frame.len() < 8 {
        return Err(DecodeError::Truncated);
    }
    if frame[0] != PROTOCOL_ID
        || !matches!(
            frame[1],
            version::V1 | version::V2 | version::V3 | version::SYSTEM_EVENT
        )
    {
        return Err(DecodeError::Invalid);
    }
    let length = usize::from(u16::from_be_bytes([frame[2], frame[3]]));
    if frame.len() < 8 + length {
        return Err(DecodeError::Truncated);
    }
    if frame.len() > 8 + length || frame[4 + length..] != [PROTOCOL_ID, frame[1], 0, 0] {
        return Err(DecodeError::Invalid);
    }
    Ok((frame[1], &frame[4..4 + length]))
}

/// One message read from the stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// A SystemEvent's data.
    SystemEvent(Vec<u8>),
    /// The joined data of every fragment of a frame, with its version. Each fragment's
    /// data has passed the reassembler's fragment check (the V3 HMAC, when keyed).
    Frame { version: u8, data: Vec<u8> },
}

/// Why the reassembler refused the stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// A byte where a fragment header must start is not `0x72`.
    BadHeader,
    /// A fragment changed the frame version.
    VersionChanged { from: u8, to: u8 },
    /// The reply exceeds the size or fragment limits.
    TooLarge,
    /// The fragment check refused a fragment.
    Fragment(&'static str),
}

/// Limits on one reassembled message, as s7commplus `_MAX_REASSEMBLED_BYTES` and
/// `_MAX_REASSEMBLED_FRAGMENTS`.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_FRAGMENTS: usize = 4096;

/// Joins the fragments of frames from a byte stream (the payloads of COTP data
/// transfers, or the plaintext of TLS records). Feed it bytes with [`Reassembler::push`]
/// and take messages with [`Reassembler::next_message`].
#[derive(Debug, Default)]
pub struct Reassembler {
    buffer: Vec<u8>,
    start: usize,
}

impl Reassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, bytes: &[u8]) {
        if self.start > 0 && self.start == self.buffer.len() {
            self.buffer.clear();
            self.start = 0;
        }
        self.buffer.extend_from_slice(bytes);
    }

    /// Whether bytes of a next message are buffered.
    pub fn has_buffered(&self) -> bool {
        self.start < self.buffer.len()
    }

    /// The next complete message, `Ok(None)` when more bytes are needed. `check` gets each
    /// fragment's version and data and returns the application data to keep (for a keyed
    /// session it verifies and strips the HMAC).
    pub fn next_message<F>(&mut self, mut check: F) -> Result<Option<Message>, FrameError>
    where
        F: FnMut(u8, &[u8], bool) -> Result<Vec<u8>, &'static str>,
    {
        let buf = &self.buffer[self.start..];
        if buf.len() < 4 {
            return Ok(None);
        }
        if buf[0] != PROTOCOL_ID {
            return Err(FrameError::BadHeader);
        }
        let first_version = buf[1];
        if first_version == version::SYSTEM_EVENT {
            let length = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
            if buf.len() < 4 + length {
                return Ok(None);
            }
            let event = buf[4..4 + length].to_vec();
            self.start += 4 + length;
            return Ok(Some(Message::SystemEvent(event)));
        }
        // First find whether the whole message is buffered, without consuming it.
        let mut pos = 0;
        let mut fragments: Vec<(usize, usize)> = Vec::new();
        let mut total = 0usize;
        loop {
            if buf.len() < pos + 4 {
                return Ok(None);
            }
            if buf[pos] != PROTOCOL_ID {
                return Err(FrameError::BadHeader);
            }
            let fragment_version = buf[pos + 1];
            if fragment_version != first_version {
                return Err(FrameError::VersionChanged {
                    from: first_version,
                    to: fragment_version,
                });
            }
            let length = usize::from(u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]));
            pos += 4;
            if length == 0 {
                break; // a standalone trailer
            }
            if buf.len() < pos + length {
                return Ok(None);
            }
            fragments.push((pos, length));
            total += length;
            if fragments.len() > MAX_FRAGMENTS || total > MAX_MESSAGE_BYTES {
                return Err(FrameError::TooLarge);
            }
            pos += length;
            if buf.len() < pos + 4 {
                return Ok(None);
            }
            if buf[pos..pos + 4] == [PROTOCOL_ID, first_version, 0, 0] {
                pos += 4;
                break;
            }
        }
        let mut data = Vec::with_capacity(total);
        let count = fragments.len();
        for (index, (offset, length)) in fragments.into_iter().enumerate() {
            let kept = check(
                first_version,
                &buf[offset..offset + length],
                index + 1 == count,
            )
            .map_err(FrameError::Fragment)?;
            data.extend_from_slice(&kept);
        }
        self.start += pos;
        if self.start == self.buffer.len() {
            self.buffer.clear();
            self.start = 0;
        }
        Ok(Some(Message::Frame {
            version: first_version,
            data,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn pass(_: u8, data: &[u8], _: bool) -> Result<Vec<u8>, &'static str> {
        Ok(data.to_vec())
    }

    #[test]
    fn frame_round_trip() {
        let frame = encode_frame(version::V1, &[1, 2, 3]);
        assert_eq!(frame, [0x72, 1, 0, 3, 1, 2, 3, 0x72, 1, 0, 0]);
        assert_eq!(decode_frame(&frame), Ok((1, &[1u8, 2, 3][..])));
        assert_eq!(decode_frame(&frame[..10]), Err(DecodeError::Truncated));
    }

    #[test]
    fn joins_fragments_fed_byte_by_byte() {
        let stream = [
            0x72, 2, 0, 2, 1, 2, 0x72, 2, 0, 1, 3, 0x72, 2, 0, 0, 0x72, 0xfe, 0, 1, 9,
        ];
        let mut r = Reassembler::new();
        let mut messages = vec![];
        for byte in stream {
            r.push(&[byte]);
            while let Some(m) = r.next_message(pass).unwrap() {
                messages.push(m);
            }
        }
        assert_eq!(
            messages,
            vec![
                Message::Frame {
                    version: 2,
                    data: vec![1, 2, 3]
                },
                Message::SystemEvent(vec![9])
            ]
        );
    }

    #[test]
    fn refuses_a_changed_version() {
        let mut r = Reassembler::new();
        r.push(&[0x72, 2, 0, 1, 1, 0x72, 3, 0, 1, 2]);
        assert_eq!(
            r.next_message(pass),
            Err(FrameError::VersionChanged { from: 2, to: 3 })
        );
    }
}
