//! Unofficial S7CommPlus (S7-1200 and S7-1500).
//!
//! The codecs are checked against the lean-s7commplus conformance corpus. The codec core
//! is `no_std` with `alloc`; the client lives behind the `std` feature.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod alarm;
pub mod blob;
pub mod block_properties;
pub mod browse;
pub mod catalog;
#[cfg(feature = "std")]
pub mod client;
pub mod comments;
#[cfg(feature = "std")]
pub mod crypto;
pub mod cursor;
pub mod device;
pub mod devices;
#[cfg(feature = "std")]
pub mod error;
#[cfg(feature = "std")]
pub mod keyed;
pub mod legitimation;
pub mod message;
pub mod notification;
pub mod program;
pub mod pvalue;
pub mod session;
#[cfg(feature = "std")]
pub mod session_key;
pub mod subscription;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "std")]
pub mod transport;
pub mod tree;
pub mod typeinfo;
pub mod values;
pub mod vlq;

#[cfg(feature = "std")]
pub use client::{Client, ConnectOptions};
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
    Invalid {
        /// Where the field starts.
        offset: usize,
        /// What is wrong.
        what: &'static str,
    },
    /// The PLC answered with a nonzero return value.
    Remote(u64),
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DecodeError::Truncated => f.write_str("input ends inside the value"),
            DecodeError::TooLong => f.write_str("more groups than the type allows"),
            DecodeError::Range => f.write_str("value does not fit the type"),
            DecodeError::Invalid { offset, what } => write!(f, "{what} at offset {offset}"),
            DecodeError::Remote(code) => write!(f, "PLC return value {code:#x}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for DecodeError {}
