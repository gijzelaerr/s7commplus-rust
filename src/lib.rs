//! Unofficial S7CommPlus (S7-1200 and S7-1500).
//!
//! The codecs are checked against the lean-s7commplus conformance corpus. The core is
//! `no_std`; the client, when added, will live behind the `std` feature.
#![no_std]
#![forbid(unsafe_code)]

pub mod vlq;

/// Why a decoder refused its input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The input ends inside the value.
    Truncated,
    /// The value has more groups than its type allows.
    TooLong,
    /// The value does not fit its type.
    Range,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            DecodeError::Truncated => "input ends inside the value",
            DecodeError::TooLong => "more groups than the type allows",
            DecodeError::Range => "value does not fit the type",
        })
    }
}
