//! An unofficial client for the Siemens S7CommPlus protocol, which S7-1200 and S7-1500
//! PLCs speak.
//!
//! This is the package `s7commplus-rust`; its library is imported as `s7commplus`.
//! It is not affiliated with Siemens. Test it only against an isolated controller that
//! is not safety-critical.
//!
//! # Connecting
//!
//! [`Client::connect`] opens a session with the options in [`ConnectOptions`]. Without
//! TLS it speaks S7CommPlus V1 and runs the V1 SessionKey handshake when the PLC asks
//! for one (S7-1200, S7-1500 and S7-PLCSIM keys). With [`ConnectOptions::tls`] set it runs TLS inside COTP (V2/V3), as
//! S7-1200 FW ≥ V4.3 and S7-1500 FW ≥ V2.9 with secure communication require.
//!
//! ```no_run
//! use s7commplus::{Client, ConnectOptions};
//!
//! let mut client = Client::connect("192.168.0.10", &ConnectOptions::default())?;
//! let bytes = client.db_read(1, 0, 4)?;
//! client.db_write(1, 0, &[1, 2, 3, 4])?;
//! client.disconnect();
//! # Ok::<(), s7commplus::Error>(())
//! ```
//!
//! A PLC protected by a password needs [`ConnectOptions::password`] (and
//! [`ConnectOptions::username`] for a UMAC user). The client chooses the legitimation
//! the firmware supports: the legacy SHA-1 challenge, the AES/OMS exchange over TLS, or
//! the V1 SessionKey legitimation.
//!
//! ```no_run
//! use s7commplus::tls::TlsOptions;
//! use s7commplus::{Client, ConnectOptions};
//!
//! let options = ConnectOptions::new()
//!     .tls(TlsOptions::new().certificate_sha256([0; 32])) // the PLC certificate's SHA-256
//!     .password("secret");
//! let mut client = Client::connect("192.168.0.10", &options)?;
//! # Ok::<(), s7commplus::Error>(())
//! ```
//!
//! # Reading and writing
//!
//! - By address: [`Client::db_read`], [`Client::db_write`], [`Client::db_read_multi`],
//!   [`Client::area_read`] and [`Client::area_write`] for the I, Q and M areas. Batches
//!   are split to the PLC's request limits.
//! - By name: [`Client::browse`] lists the symbolic tags of the program. Then
//!   [`Client::read_value`] and [`Client::write_value`] read and write a tag, struct or
//!   array as a [`values::TagValue`], and [`Client::read_tag`] and
//!   [`Client::write_tag`] read and write its raw bytes.
//!   [`Client::refresh_caches_if_program_changed`] notices a download.
//!
//! ```no_run
//! # use s7commplus::{Client, ConnectOptions};
//! # let mut client = Client::connect("192.168.0.10", &ConnectOptions::default())?;
//! use s7commplus::values::TagValue;
//!
//! let speed = client.read_value("Motor.speed")?;
//! client.write_value("Motor.setpoint", &TagValue::Float(1450.0))?;
//! # Ok::<(), s7commplus::Error>(())
//! ```
//!
//! # Subscriptions and alarms
//!
//! [`Client::create_subscription`] has the PLC send the values of the items it lists
//! when they change. Read them with [`Client::receive_subscription_notification`] or
//! [`Client::subscription_notifications`], or register
//! [`Client::add_subscription_callback`]. The client replenishes the notification
//! credits itself. [`Client::create_alarm_subscription`],
//! [`Client::receive_alarm_notification`] and [`Client::read_alarms`] cover alarms.
//!
//! # The PLC and its program
//!
//! - **Program:** [`Client::list_datablocks`], [`Client::program_objects`],
//!   [`Client::block_properties`], and [`Client::get_comments`] (the comments typed
//!   in TIA Portal). [`Client::program_structure`] has the folders of the blocks,
//!   [`Client::text_lists`] and [`Client::alarm_texts`] the texts.
//! - **CPU:** [`Client::get_cpu_state`] and its STOP and RUN requests,
//!   [`Client::get_plc_time`] and its setter, [`Client::read_identification`]
//!   (I&M data), [`Client::device_info`], [`Client::station_name`],
//!   [`Client::network_parameters`], [`Client::cycle_time`],
//!   [`Client::memory_usage`] and [`Client::communication_limits`].
//! - **Data block snapshots:** [`Client::take_snapshot`], [`Client::load_snapshot`] and
//!   [`Client::reset_to_start_values`].
//! - **Experimental:** trace jobs ([`Client::traces`], [`Client::create_trace`]) and the
//!   values inside a running block ([`Client::create_block_watch`]).
//! - **Connection:** [`Client::reconnect`], [`Client::resubscribe`] and
//!   [`ConnectOptions::auto_reconnect`] recover a lost connection. Reads are retried
//!   once; writes never are.
//!
//! # Features
//!
//! - `std` (default): the client. Without it, only the `no_std` + `alloc` codecs are
//!   built.
//! - `tls` (default): TLS sessions with rustls.
//! - `zlib-dicts`: embeds the zlib preset dictionaries that the PLC uses to compress
//!   the XML metadata behind [`Client::get_comments`], [`Client::block_properties`]
//!   and [`Client::explore_xml`]. They are LGPL-3.0 data from S7CommPlusDriver (see
//!   `zlib_dicts/NOTICE-S7CommPlusDriver`), so this feature is off by default and the
//!   default build is MIT only.
//!
//! # How it is tested
//!
//! - **Codecs:** checked against the language-neutral conformance corpus generated
//!   from the Lean model in [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean).
//! - **Client:** tested against the emulator of the Python
//!   [s7commplus](https://github.com/gijzelaerr/s7commplus-python) package. Its
//!   requests are compared byte for byte with what that package sends.
//! - **Real PLCs:** behaviour that only real PLCs show (fragmented replies, the
//!   SessionKey families, TLS settings) follows what s7commplus verified on them.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod alarm;
mod alarm_text;
pub mod blob;
pub mod block_properties;
pub mod browse;
pub mod catalog;
#[cfg(feature = "std")]
pub mod client;
pub mod comments;
pub mod cpu_usage;
#[cfg(feature = "std")]
pub mod crypto;
pub mod cursor;
pub mod device;
pub mod devices;
#[cfg(feature = "std")]
pub mod error;
mod explored;
pub mod inflate;
#[cfg(feature = "std")]
pub mod keyed;
pub mod legitimation;
pub mod message;
pub mod network;
pub mod notification;
pub mod program;
pub mod program_structure;
pub mod pvalue;
pub mod session;
#[cfg(feature = "std")]
pub mod session_key;
pub mod snapshot;
pub mod subscription;
pub mod text_library;
#[cfg(feature = "tls")]
pub mod tls;
#[cfg(feature = "std")]
pub mod transport;

pub mod trace;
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
#[non_exhaustive]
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

impl core::error::Error for DecodeError {}
