//! Errors of the client.

use crate::DecodeError;
use std::fmt;

/// What went wrong, in words, and the error that caused it, if there is one.
///
/// It displays as the words, which already include the cause's own.
#[derive(Debug)]
pub struct Detail {
    message: String,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl Detail {
    /// `message` alone, without a cause.
    pub fn new(message: impl Into<String>) -> Self {
        Detail {
            message: message.into(),
            source: None,
        }
    }

    /// `message`, caused by `source`.
    pub fn with_source(
        message: impl Into<String>,
        source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Detail {
            message: message.into(),
            source: Some(source.into()),
        }
    }

    /// The words of `source`, which is also the cause.
    pub(crate) fn caused_by(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Detail::with_source(source.to_string(), source)
    }

    /// What went wrong, in words.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Detail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<String> for Detail {
    fn from(message: String) -> Self {
        Detail::new(message)
    }
}

impl From<&str> for Detail {
    fn from(message: &str) -> Self {
        Detail::new(message)
    }
}

/// Why a client operation failed.
///
/// [`source`](std::error::Error::source) gives the error behind it when there is one: the
/// socket error, the [`DecodeError`], the TLS library's error or the
/// [`ValueError`](crate::values::ValueError) of a value that does not fit its tag.
#[derive(Debug)]
#[non_exhaustive]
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
    Protocol(Detail),
    /// The PLC answered with a nonzero return value.
    #[non_exhaustive]
    ReturnValue {
        /// The operation that failed.
        what: &'static str,
        /// The PLC's return value.
        value: u64,
    },
    /// The PLC refused one item of a read or write with this error.
    Item(u64),
    /// The PLC refused the password.
    Authentication(Detail),
    /// TLS failed or is required.
    Tls(Detail),
    /// A sealed frame of a SessionKey session did not open; the session is closed.
    Integrity(Detail),
    /// An argument is out of range.
    Argument(Detail),
    /// Another error and what it means, e.g. what a snapshot that failed to load may have
    /// written.
    #[non_exhaustive]
    Explained {
        /// What failed.
        error: Box<Error>,
        /// What that means.
        explanation: String,
    },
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
            Error::Explained { error, explanation } => write!(f, "{error} ({explanation})"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Decode(e) => Some(e),
            Error::Explained { error, .. } => Some(error.as_ref()),
            Error::Protocol(detail)
            | Error::Authentication(detail)
            | Error::Tls(detail)
            | Error::Integrity(detail)
            | Error::Argument(detail) => match &detail.source {
                Some(e) => Some(e.as_ref()),
                None => None,
            },
            _ => None,
        }
    }
}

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
