//! A bounded reader over a byte slice. Every read checks the bounds and returns
//! `DecodeError::Truncated` instead of panicking.

use crate::{vlq, DecodeError};

#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    pub fn at(data: &'a [u8], pos: usize) -> Self {
        Reader { data, pos }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn rest(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or(&[])
    }

    pub fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    pub fn bytes(&mut self, count: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(count).ok_or(DecodeError::Truncated)?;
        let out = self.data.get(self.pos..end).ok_or(DecodeError::Truncated)?;
        self.pos = end;
        Ok(out)
    }

    pub fn skip(&mut self, count: usize) -> Result<(), DecodeError> {
        self.bytes(count).map(|_| ())
    }

    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        let b = self.bytes(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    pub fn vlq_u32(&mut self) -> Result<u32, DecodeError> {
        let (value, read) = vlq::decode_u32(self.rest())?;
        self.pos += read;
        Ok(value)
    }

    pub fn vlq_u64(&mut self) -> Result<u64, DecodeError> {
        let (value, read) = vlq::decode_u64(self.rest())?;
        self.pos += read;
        Ok(value)
    }

    pub fn vlq_i32(&mut self) -> Result<i32, DecodeError> {
        let (value, read) = vlq::decode_i32(self.rest())?;
        self.pos += read;
        Ok(value)
    }

    pub fn vlq_i64(&mut self) -> Result<i64, DecodeError> {
        let (value, read) = vlq::decode_i64(self.rest())?;
        self.pos += read;
        Ok(value)
    }
}
