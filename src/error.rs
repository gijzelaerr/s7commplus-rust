//! Errors of the client.

use crate::DecodeError;
use std::fmt;

/// Why a client operation failed.
#[derive(Debug)]
pub enum Error {
    /// A socket error, or the peer closed the connection.
    Io(std::io::Error),
    /// No reply in time; the connection is closed.
    Timeout,
    /// The client is not connected.
    NotConnected,
    /// A reply could not be decoded.
    Decode(DecodeError),
    /// The PLC broke the protocol: a reply out of place, a wrong layout.
    Protocol(String),
    /// The PLC answered with a nonzero return value.
    ReturnValue { what: &'static str, value: u64 },
    /// The PLC refused one item of a read or write with this error.
    Item(u64),
    /// The PLC refused the password.
    Authentication(String),
    /// TLS failed or is required.
    Tls(String),
    /// A sealed frame of a SessionKey session did not open; the session is closed.
    Integrity(String),
    /// An argument is out of range.
    Argument(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "connection error: {e}"),
            Error::Timeout => f.write_str("timed out waiting for the PLC"),
            Error::NotConnected => f.write_str("not connected"),
            Error::Decode(e) => write!(f, "malformed reply: {e}"),
            Error::Protocol(m) => write!(f, "protocol error: {m}"),
            Error::Integrity(m) => write!(f, "integrity check failed: {m}"),
            Error::ReturnValue { what, value } => {
                write!(f, "{what} failed with return value 0x{value:016X}")
            }
            Error::Item(code) => write!(f, "PLC error 0x{code:016X}"),
            Error::Authentication(m) => write!(f, "authentication failed: {m}"),
            Error::Tls(m) => write!(f, "TLS: {m}"),
            Error::Argument(m) => write!(f, "invalid argument: {m}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => Error::Timeout,
            _ => Error::Io(e),
        }
    }
}

impl From<DecodeError> for Error {
    fn from(e: DecodeError) -> Self {
        Error::Decode(e)
    }
}

/// The result of a client operation.
pub type Result<T> = std::result::Result<T, Error>;
