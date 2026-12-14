//! Unofficial S7CommPlus client for Siemens S7-1200 and S7-1500 PLCs.
//!
//! The codecs (VLQs, PValues, frames, requests and replies) are `no_std` with `alloc`
//! and checked against the lean-s7commplus conformance corpus. The client, behind the
//! default `std` feature, talks to a PLC over TCP.
//!
//! This is not a Siemens product and has no safety certification. Test only against an
//! isolated, non-safety-critical controller.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod cursor;
pub mod frame;
pub mod message;
pub mod protocol;
pub mod pvalue;
pub mod session;
pub mod vlq;

#[cfg(feature = "std")]
pub mod client;
#[cfg(feature = "std")]
pub mod error;
#[cfg(feature = "std")]
pub mod transport;

#[cfg(feature = "std")]
pub use client::{BatchLimits, Client, ConnectOptions};
#[cfg(feature = "std")]
pub use error::Error;

/// Why a decoder refused its input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The input ends inside the value.
    Truncated,
    /// The value has more groups than its type allows.
    TooLong,
    /// The value does not fit its type.
    Range,
    /// A field holds a value the decoder does not accept.
    Invalid,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            DecodeError::Truncated => "input ends inside the value",
            DecodeError::TooLong => "more groups than the type allows",
            DecodeError::Range => "value does not fit the type",
            DecodeError::Invalid => "a field holds a value that is not accepted",
        })
    }
}
