//! TCP, RFC 1006 TPKT and ISO 8073 class 0 COTP (s7commplus `transport.py`).

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::error::Error;

/// The calling TSAP of an S7CommPlus client.
pub const LOCAL_TSAP: u16 = 0x0600;

/// The called TSAP names of the client roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConnectionType {
    /// HMI/SCADA-style data client (the default).
    #[default]
    Hmi,
    /// Engineering station.
    Es,
    /// Programming device.
    Pg,
}

impl ConnectionType {
    pub fn remote_tsap(self) -> &'static [u8] {
        match self {
            ConnectionType::Hmi => b"SIMATIC-ROOT-HMI",
            ConnectionType::Es => b"SIMATIC-ROOT-ES",
            ConnectionType::Pg => b"SIMATIC-ROOT-PG",
        }
    }
}

const COTP_CR: u8 = 0xe0;
const COTP_CC: u8 = 0xd0;
const COTP_DR: u8 = 0x80;
const COTP_DT: u8 = 0xf0;

/// A connected ISO-on-TCP transport.
#[derive(Debug)]
pub struct IsoTransport {
    stream: TcpStream,
    dst_ref: u16,
    src_ref: u16,
    /// The negotiated TPDU size.
    pub pdu_size: usize,
}

/// A TPKT frame around `payload`.
pub fn tpkt(payload: &[u8]) -> Result<Vec<u8>, Error> {
    let length = payload.len() + 4;
    if !(7..=65535).contains(&length) {
        return Err(Error::Connection("invalid TPKT length".into()));
    }
    let mut out = Vec::with_capacity(length);
    out.extend_from_slice(&[3, 0]);
    out.extend_from_slice(&(length as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// The COTP connection request with the calling and called TSAPs and a TPDU size code.
pub fn connection_request(
    src_ref: u16,
    local_tsap: u16,
    remote_tsap: &[u8],
    tpdu_size_code: u8,
) -> Vec<u8> {
    let mut parameters = vec![0xc1, 2];
    parameters.extend_from_slice(&local_tsap.to_be_bytes());
    parameters.extend_from_slice(&[0xc2, remote_tsap.len() as u8]);
    parameters.extend_from_slice(remote_tsap);
    parameters.extend_from_slice(&[0xc0, 1, tpdu_size_code]);
    let mut out = vec![(6 + parameters.len()) as u8, COTP_CR, 0, 0];
    out.extend_from_slice(&src_ref.to_be_bytes());
    out.push(0);
    out.extend_from_slice(&parameters);
    out
}

fn timeout_error(e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Error::Timeout,
        io::ErrorKind::UnexpectedEof => Error::Connection("connection closed by peer".into()),
        _ => Error::Io(e),
    }
}

impl IsoTransport {
    /// Connects TCP and runs the COTP handshake within `timeout`.
    pub fn connect(
        host: &str,
        port: u16,
        remote_tsap: &[u8],
        timeout: Duration,
    ) -> Result<Self, Error> {
        let deadline = Instant::now() + timeout;
        let mut last = None;
        let mut stream = None;
        for address in (host, port).to_socket_addrs().map_err(Error::Io)? {
            match TcpStream::connect_timeout(&address, timeout) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let stream = match stream {
            Some(s) => s,
            None => {
                return Err(match last {
                    Some(e) => Error::Connection(format!("TCP connection failed: {e}")),
                    None => Error::Connection("no address for host".into()),
                })
            }
        };
        stream.set_nodelay(true).ok();
        let mut transport = IsoTransport {
            stream,
            dst_ref: 0,
            src_ref: 1,
            pdu_size: 240,
        };
        let request = connection_request(transport.src_ref, LOCAL_TSAP, remote_tsap, 0x0a);
        transport.set_timeout(remaining(deadline)?)?;
        transport
            .stream
            .write_all(&tpkt(&request)?)
            .map_err(timeout_error)?;
        let reply = transport.read_tpkt_payload(deadline)?;
        transport.parse_connection_confirm(&reply)?;
        Ok(transport)
    }

    fn set_timeout(&self, timeout: Duration) -> Result<(), Error> {
        let timeout = timeout.max(Duration::from_millis(1));
        self.stream
            .set_read_timeout(Some(timeout))
            .map_err(Error::Io)?;
        self.stream
            .set_write_timeout(Some(timeout))
            .map_err(Error::Io)
    }

    fn parse_connection_confirm(&mut self, data: &[u8]) -> Result<(), Error> {
        if data.len() < 7 {
            return Err(Error::Connection("invalid COTP CC: too short".into()));
        }
        if data[1] != COTP_CC {
            return Err(Error::Connection(format!(
                "expected COTP CC, got {:#04x}",
                data[1]
            )));
        }
        self.dst_ref = u16::from_be_bytes([data[2], data[3]]);
        let mut parameters = &data[7..];
        while parameters.len() >= 2 {
            let (code, length) = (parameters[0], usize::from(parameters[1]));
            if parameters.len() < 2 + length {
                break;
            }
            let value = &parameters[2..2 + length];
            if code == 0xc0 {
                if length == 1 && (7..=13).contains(&value[0]) {
                    self.pdu_size = 1 << value[0];
                } else if length == 2 {
                    let raw = usize::from(u16::from_be_bytes([value[0], value[1]]));
                    if (128..=8192).contains(&raw) {
                        self.pdu_size = raw;
                    }
                }
            }
            parameters = &parameters[2 + length..];
        }
        Ok(())
    }

    fn read_exact_by(&mut self, buffer: &mut [u8], deadline: Instant) -> Result<(), Error> {
        let mut filled = 0;
        while filled < buffer.len() {
            self.set_timeout(remaining(deadline)?)?;
            match self.stream.read(&mut buffer[filled..]) {
                Ok(0) => return Err(Error::Connection("connection closed by peer".into())),
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(timeout_error(e)),
            }
        }
        Ok(())
    }

    fn read_tpkt_payload(&mut self, deadline: Instant) -> Result<Vec<u8>, Error> {
        let mut header = [0u8; 4];
        self.read_exact_by(&mut header, deadline)?;
        if header[0] != 3 {
            return Err(Error::Connection(format!(
                "invalid TPKT version {}",
                header[0]
            )));
        }
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if length < 7 {
            return Err(Error::Connection("invalid TPKT length".into()));
        }
        let mut payload = vec![0u8; length - 4];
        self.read_exact_by(&mut payload, deadline)?;
        Ok(payload)
    }

    /// Sends `data` in one COTP data transfer.
    pub fn send(&mut self, data: &[u8], timeout: Duration) -> Result<(), Error> {
        let mut cotp = Vec::with_capacity(data.len() + 3);
        cotp.extend_from_slice(&[2, COTP_DT, 0x80]);
        cotp.extend_from_slice(data);
        self.set_timeout(timeout)?;
        self.stream.write_all(&tpkt(&cotp)?).map_err(timeout_error)
    }

    /// Receives the data of the next COTP data transfer by `deadline`.
    pub fn receive(&mut self, deadline: Instant) -> Result<Vec<u8>, Error> {
        let payload = self.read_tpkt_payload(deadline)?;
        if payload.len() < 3 || payload[0] != 2 {
            return Err(Error::Connection("invalid COTP DT header".into()));
        }
        if payload[1] != COTP_DT {
            return Err(Error::Connection(format!(
                "expected COTP DT, got {:#04x}",
                payload[1]
            )));
        }
        if payload[2] & 0x7f != 0 {
            return Err(Error::Connection("invalid class 0 COTP TPDU number".into()));
        }
        Ok(payload[3..].to_vec())
    }

    /// Whether bytes are waiting to be read, without blocking for longer than `wait`.
    pub fn readable(&mut self, wait: Duration) -> bool {
        let mut probe = [0u8; 1];
        if self.set_timeout(wait).is_err() {
            return false;
        }
        matches!(self.stream.peek(&mut probe), Ok(n) if n > 0)
    }

    /// Sends a COTP disconnect request and closes the socket.
    pub fn close(mut self) {
        let mut request = vec![6, COTP_DR];
        request.extend_from_slice(&self.dst_ref.to_be_bytes());
        request.extend_from_slice(&self.src_ref.to_be_bytes());
        request.extend_from_slice(&[0, 0]);
        if let Ok(frame) = tpkt(&request) {
            let _ = self.set_timeout(Duration::from_millis(500));
            let _ = self.stream.write_all(&frame);
        }
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

pub(crate) fn remaining(deadline: Instant) -> Result<Duration, Error> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(Error::Timeout)
    } else {
        Ok(left)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_request_matches_python() {
        // s7commplus ISOTCPConnection._build_cotp_cr with local 0x0600, "SIMATIC-ROOT-HMI", 1024.
        let request = connection_request(1, LOCAL_TSAP, b"SIMATIC-ROOT-HMI", 0x0a);
        let mut expected = vec![0x1f, 0xe0, 0, 0, 0, 1, 0, 0xc1, 2, 6, 0, 0xc2, 16];
        expected.extend_from_slice(b"SIMATIC-ROOT-HMI");
        expected.extend_from_slice(&[0xc0, 1, 0x0a]);
        assert_eq!(request, expected);
    }
}
