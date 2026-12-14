//! The client's error type.

use std::fmt;
use std::io;

use crate::message::ReturnValue;
use crate::DecodeError;

/// Why an operation failed.
#[derive(Debug)]
pub enum Error {
    /// A socket error.
    Io(io::Error),
    /// The connection could not be made or was lost.
    Connection(String),
    /// A reply or frame did not arrive in time. The session is closed: the stream's
    /// position is unknown.
    Timeout,
    /// The controller sent something this client does not accept.
    Protocol(String),
    /// A reply could not be decoded.
    Decode(DecodeError),
    /// The controller refused the request with this return value.
    Refused {
        operation: String,
        return_value: ReturnValue,
    },
    /// The controller refused some items of a write, by position in the request (0-based)
    /// and their error codes.
    ItemsRefused(Vec<(usize, u64)>),
    /// The caller's arguments are not valid; nothing was sent.
    InvalidArgument(String),
    /// A TLS failure.
    Tls(String),
    /// Password legitimation failed.
    Authentication(String),
    /// The reply of a keyed session failed its integrity check; the session is closed.
    Integrity(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Connection(m) => write!(f, "connection error: {m}"),
            Error::Timeout => f.write_str("timed out"),
            Error::Protocol(m) => write!(f, "protocol error: {m}"),
            Error::Decode(e) => write!(f, "malformed reply: {e}"),
            Error::Refused {
                operation,
                return_value,
            } => write!(f, "{operation} failed: the PLC returned {return_value}"),
            Error::ItemsRefused(items) => {
                f.write_str("the PLC refused ")?;
                for (index, (item, code)) in items.iter().enumerate() {
                    if index > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "item {item} (0x{code:X})")?;
                }
                Ok(())
            }
            Error::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Error::Tls(m) => write!(f, "TLS error: {m}"),
            Error::Authentication(m) => write!(f, "authentication failed: {m}"),
            Error::Integrity(m) => write!(f, "integrity check failed: {m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<DecodeError> for Error {
    fn from(e: DecodeError) -> Self {
        Error::Decode(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
