//! A bounded reader over a byte slice, as s7-lean's `Cursor`: every read checks the
//! remaining length first and never indexes past the input.

use crate::{DecodeError, vlq};

/// A position in a byte slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    /// A cursor at the start of `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Cursor { data, offset: 0 }
    }

    /// A cursor at `offset` in `data` (clamped to its end).
    pub fn at(data: &'a [u8], offset: usize) -> Self {
        Cursor {
            data,
            offset: offset.min(data.len()),
        }
    }

    /// The bytes read so far.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// The whole input.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// The bytes not read yet.
    pub fn rest(&self) -> &'a [u8] {
        &self.data[self.offset..]
    }

    /// How many bytes are left.
    pub fn remaining(&self) -> usize {
        self.data.len() - self.offset
    }

    /// Whether every byte has been read.
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// The next byte without reading it.
    pub fn peek(&self) -> Option<u8> {
        self.data.get(self.offset).copied()
    }

    /// The byte after the next one without reading either.
    pub fn peek2(&self) -> Option<(u8, u8)> {
        Some((
            *self.data.get(self.offset)?,
            *self.data.get(self.offset + 1)?,
        ))
    }

    /// An error at the current offset.
    pub fn invalid(&self, what: &'static str) -> DecodeError {
        DecodeError::Invalid {
            offset: self.offset,
            what,
        }
    }

    /// Reads `n` bytes.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.remaining() < n {
            return Err(DecodeError::Truncated);
        }
        let out = &self.data[self.offset..self.offset + n];
        self.offset += n;
        Ok(out)
    }

    /// Reads `N` bytes into an array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.bytes(N)?);
        Ok(out)
    }

    /// Skips `n` bytes.
    pub fn skip(&mut self, n: usize) -> Result<(), DecodeError> {
        self.bytes(n).map(|_| ())
    }

    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u16be(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub fn u32be(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub fn u64be(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub fn vlq_u32(&mut self) -> Result<u32, DecodeError> {
        let (value, read) = vlq::decode_u32(self.rest())?;
        self.offset += read;
        Ok(value)
    }

    pub fn vlq_u64(&mut self) -> Result<u64, DecodeError> {
        let (value, read) = vlq::decode_u64(self.rest())?;
        self.offset += read;
        Ok(value)
    }

    pub fn vlq_i32(&mut self) -> Result<i32, DecodeError> {
        let (value, read) = vlq::decode_i32(self.rest())?;
        self.offset += read;
        Ok(value)
    }

    pub fn vlq_i64(&mut self) -> Result<i64, DecodeError> {
        let (value, read) = vlq::decode_i64(self.rest())?;
        self.offset += read;
        Ok(value)
    }
}
