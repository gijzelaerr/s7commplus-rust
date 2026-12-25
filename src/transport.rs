//! TCP, RFC 1006 TPKT and ISO 8073 class 0 COTP, as s7commplus `transport.py`.

use crate::error::{Error, Result};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// The calling TSAP of an S7CommPlus client.
pub const LOCAL_TSAP: u16 = 0x0600;
/// The called TSAP of the HMI role.
pub const REMOTE_TSAP: &[u8] = b"SIMATIC-ROOT-HMI";

const COTP_CR: u8 = 0xe0;
const COTP_CC: u8 = 0xd0;
const COTP_DR: u8 = 0x80;
const COTP_DT: u8 = 0xf0;

/// An ISO-on-TCP connection.
pub struct IsoConnection {
    stream: TcpStream,
    dst_ref: u16,
    timeout: Duration,
    /// When the reply being read is late; `None` when the timeout is too long to express.
    deadline: Option<Instant>,
    /// The negotiated TPDU size.
    pub pdu_size: usize,
}

/// The COTP connection request: calling TSAP, called TSAP and TPDU size 1024.
pub fn connection_request(remote_tsap: &[u8]) -> Vec<u8> {
    let mut params = vec![0xc1, 2];
    params.extend_from_slice(&LOCAL_TSAP.to_be_bytes());
    params.extend_from_slice(&[0xc2, remote_tsap.len() as u8]);
    params.extend_from_slice(remote_tsap);
    params.extend_from_slice(&[0xc0, 1, 0x0a]);
    let mut pdu = vec![(6 + params.len()) as u8, COTP_CR, 0, 0, 0, 1, 0];
    pdu.extend_from_slice(&params);
    pdu
}

fn tpkt(payload: &[u8]) -> Result<Vec<u8>> {
    let length = payload.len() + 4;
    if !(7..=65535).contains(&length) {
        return Err(Error::Argument(
            format!("TPKT length {length} out of range").into(),
        ));
    }
    let mut out = vec![3, 0];
    out.extend_from_slice(&(length as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// The first TCP connection an address of `host` accepts within `timeout` in all.
fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let deadline = Instant::now() + timeout;
    let mut failure = None;
    for address in (host, port).to_socket_addrs()? {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&address, left) {
            Ok(stream) => return Ok(stream),
            Err(e) => failure = Some(e),
        }
    }
    Err(match failure {
        Some(e) => e.into(),
        None => Error::Argument(format!("cannot resolve {host}").into()),
    })
}

impl IsoConnection {
    /// Opens TCP and the COTP connection.
    pub fn connect(host: &str, port: u16, timeout: Duration, remote_tsap: &[u8]) -> Result<Self> {
        let stream = connect_tcp(host, port, timeout)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let mut connection = IsoConnection {
            stream,
            dst_ref: 0,
            timeout,
            deadline: Instant::now().checked_add(timeout),
            pdu_size: 240,
        };
        connection.send_raw(&tpkt(&connection_request(remote_tsap))?)?;
        let confirm = connection.receive_tpkt()?;
        connection.parse_connection_confirm(&confirm)?;
        Ok(connection)
    }

    fn parse_connection_confirm(&mut self, data: &[u8]) -> Result<()> {
        if data.len() < 7 || data[1] != COTP_CC {
            return Err(Error::Protocol("expected a COTP connection confirm".into()));
        }
        self.dst_ref = u16::from_be_bytes([data[4], data[5]]);
        let end = (usize::from(data[0]) + 1).min(data.len());
        let mut offset = 7;
        while offset + 2 <= end {
            let (code, length) = (data[offset], usize::from(data[offset + 1]));
            let Some(value) = data.get(offset + 2..offset + 2 + length) else {
                break;
            };
            if code == 0xc0 {
                match value {
                    [exponent] if (7..=13).contains(exponent) => self.pdu_size = 1 << exponent,
                    [high, low] => {
                        let raw = usize::from(u16::from_be_bytes([*high, *low]));
                        if (128..=8192).contains(&raw) {
                            self.pdu_size = raw;
                        }
                    }
                    _ => {}
                }
            }
            offset += 2 + length;
        }
        Ok(())
    }

    /// Sets how long a whole reply may take, however many reads and frames it comes in.
    /// The time runs from this call, and again from each [`IsoConnection::send`].
    pub fn set_timeout(&mut self, timeout: Duration) -> Result<()> {
        self.stream.set_read_timeout(Some(timeout))?;
        self.stream.set_write_timeout(Some(timeout))?;
        self.timeout = timeout;
        self.restart_deadline();
        Ok(())
    }

    fn restart_deadline(&mut self) {
        self.deadline = Instant::now().checked_add(self.timeout);
    }

    /// Fills `buffer` before the deadline; a peer that sends a byte now and then cannot
    /// stretch it.
    fn read_exact(&mut self, buffer: &mut [u8]) -> Result<()> {
        let mut read = 0;
        while read < buffer.len() {
            if let Some(deadline) = self.deadline {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(Error::Timeout);
                }
                // macOS refuses socket options once the peer has closed; a read then does
                // not wait.
                let _ = self
                    .stream
                    .set_read_timeout(Some(left.max(Duration::from_millis(1))));
            }
            match self.stream.read(&mut buffer[read..]) {
                Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into()),
                Ok(n) => read += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Waits up to `timeout` for incoming bytes; false when none arrived. Leaves the
    /// read timeout at `restore`.
    pub fn wait_readable(&self, timeout: Duration, restore: Duration) -> Result<bool> {
        self.stream
            .set_read_timeout(Some(timeout.max(Duration::from_millis(1))))?;
        let mut byte = [0u8; 1];
        let result = self.stream.peek(&mut byte);
        self.stream.set_read_timeout(Some(restore))?;
        match result {
            Ok(0) => Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the PLC closed the connection",
            ))),
            Ok(_) => Ok(true),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(false)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn send_raw(&mut self, data: &[u8]) -> Result<()> {
        self.stream.write_all(data)?;
        Ok(())
    }

    /// Sends data in one COTP data TPDU.
    pub fn send(&mut self, data: &[u8]) -> Result<()> {
        let mut pdu = vec![2, COTP_DT, 0x80];
        pdu.extend_from_slice(data);
        self.send_raw(&tpkt(&pdu)?)?;
        self.restart_deadline();
        Ok(())
    }

    fn receive_tpkt(&mut self) -> Result<Vec<u8>> {
        let mut header = [0u8; 4];
        self.read_exact(&mut header)?;
        if header[0] != 3 {
            return Err(Error::Protocol(
                format!("invalid TPKT version {}", header[0]).into(),
            ));
        }
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if length < 7 {
            return Err(Error::Protocol("invalid TPKT length".into()));
        }
        let mut payload = vec![0u8; length - 4];
        self.read_exact(&mut payload)?;
        Ok(payload)
    }

    /// Receives the data of one COTP data TPDU.
    pub fn receive(&mut self) -> Result<Vec<u8>> {
        let pdu = self.receive_tpkt()?;
        if pdu.len() < 3 || pdu[0] != 2 || pdu[1] != COTP_DT || pdu[2] & 0x7f != 0 {
            return Err(Error::Protocol("expected a class 0 COTP data TPDU".into()));
        }
        Ok(pdu[3..].to_vec())
    }

    /// Sends a COTP disconnect request and closes the socket.
    pub fn close(&mut self) {
        let mut dr = vec![6, COTP_DR];
        dr.extend_from_slice(&self.dst_ref.to_be_bytes());
        dr.extend_from_slice(&1u16.to_be_bytes());
        dr.push(0);
        if let Ok(frame) = tpkt(&dr) {
            let _ = self.stream.write_all(&frame);
        }
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}
