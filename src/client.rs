//! A synchronous S7CommPlus client over TCP (s7commplus `S7CommPlusClient` and
//! `S7CommPlusConnection`).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::frame::{encode_frame, FrameError, Message, Reassembler};
use crate::message::{self, Address, ItemResult, ReturnValue};
use crate::protocol::{function, ids, opcode, version};
use crate::pvalue;
use crate::session::{self, Pending, Session};
use crate::transport::{remaining, ConnectionType, IsoTransport};

/// How to connect.
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    /// Bounds the TCP connect and the session handshake together.
    pub timeout: Duration,
    /// Bounds each reply after the handshake.
    pub request_timeout: Duration,
    /// Bounds an EXPLORE reply, which can be large.
    pub explore_timeout: Duration,
    /// The called TSAP role.
    pub connection_type: ConnectionType,
    /// The name the client gives in its CreateObject request.
    pub client_name: String,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        ConnectOptions {
            timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
            explore_timeout: Duration::from_secs(30),
            connection_type: ConnectionType::Hmi,
            client_name: "s7commplus".into(),
        }
    }
}

/// Request limits, as s7commplus `max_items_per_request` and `max_request_bytes`: a
/// batch larger than these is split over several requests, sent in order.
#[derive(Debug, Clone, Copy)]
pub struct BatchLimits {
    /// Most items in one request; 0 for no limit. A CPU 1215C FW V4.2 refuses 51.
    pub max_items: usize,
    /// Largest request frame in bytes; 0 for no limit. PLCSIM Advanced V8 dropped the
    /// connection on a frame of about 1060 bytes.
    pub max_request_bytes: usize,
}

impl Default for BatchLimits {
    fn default() -> Self {
        BatchLimits {
            max_items: 50,
            max_request_bytes: 900,
        }
    }
}

const MAX_SYSTEM_EVENTS_PER_REPLY: usize = 16;
const MAX_STALE_REPLIES_PER_REQUEST: usize = 16;
const MAX_QUEUED_NOTIFICATIONS: usize = 1024;

/// A connected session.
#[derive(Debug)]
pub struct Client {
    transport: Option<IsoTransport>,
    session: Session,
    reassembler: Reassembler,
    notifications: VecDeque<Vec<u8>>,
    options: ConnectOptions,
    /// Request splitting limits.
    pub limits: BatchLimits,
    create_object: message::CreateObjectReply,
}

impl Client {
    /// Opens a session on `host:port` (102 for a PLC).
    pub fn connect(host: &str, port: u16, options: ConnectOptions) -> Result<Client> {
        let deadline = Instant::now() + options.timeout;
        let transport = IsoTransport::connect(
            host,
            port,
            options.connection_type.remote_tsap(),
            options.timeout,
        )?;
        let mut client = Client {
            transport: Some(transport),
            session: Session::default(),
            reassembler: Reassembler::new(),
            notifications: VecDeque::new(),
            options,
            limits: BatchLimits::default(),
            create_object: message::CreateObjectReply::default(),
        };
        match client.handshake(deadline) {
            Ok(()) => Ok(client),
            Err(e) => {
                client.close_transport();
                Err(e)
            }
        }
    }

    fn handshake(&mut self, deadline: Instant) -> Result<()> {
        // CreateObject, always in a V1 frame.
        let sequence = self.session.next_sequence();
        let request = message::create_object_request(sequence, &self.options.client_name);
        self.send_frame(&encode_frame(version::V1, &request), deadline)?;
        let (frame_version, data) = self.receive_frame(deadline)?;
        let reply = message::parse_create_object_reply(&data)
            .map_err(|e| Error::Protocol(format!("malformed CreateObject reply: {e}")))?;
        let return_value = ReturnValue {
            raw: reply.return_value,
        };
        let Some(&session_id) = reply.object_ids.first() else {
            let mut text = String::from("CreateObject reply has no session object id");
            if reply.return_value != 0 {
                text.push_str(&format!("; the PLC returned {return_value}"));
                if return_value.failed()
                    && return_value.source() == 0
                    && return_value.code() == message::service_result::SERVICE_TLS_ONLY
                {
                    text.push_str(". The PLC accepts only TLS sessions");
                }
            }
            return Err(Error::Connection(text));
        };
        self.session.session_id = session_id;
        self.session.protocol_version = frame_version;
        let Some(server_session_version) = reply.server_session_version.clone() else {
            if return_value.failed() {
                let mut text = format!("the PLC refused the session: it returned {return_value}");
                if return_value.source() == 0
                    && return_value.code() == message::service_result::SERVICE_TOO_MANY_SESSIONS
                {
                    text.push_str(". It has no free connection resources");
                }
                return Err(Error::Connection(text));
            }
            return Err(Error::Connection(
                "the PLC did not provide a ServerSessionVersion; session setup cannot continue"
                    .into(),
            ));
        };
        self.create_object = reply;

        // Session setup: echo the ServerSessionVersion, always in a V2 frame.
        let sequence = self.session.next_sequence();
        let request = message::session_setup_request(
            session_id,
            sequence,
            &server_session_version,
            self.session.protocol_version,
            None,
        );
        self.send_frame(&encode_frame(version::V2, &request), deadline)?;
        let pending = Pending {
            function: function::SET_MULTI_VARIABLES,
            sequence,
            reads: None,
        };
        let data = self.receive_reply(&pending, deadline)?;
        let (setup_result, _) = message::return_value(&data[10..])?;
        if setup_result.raw != 0 {
            return Err(Error::Connection(format!(
                "the PLC rejected the session setup: {setup_result}"
            )));
        }
        match self.session.protocol_version {
            version::V1 => Ok(()),
            version::V2 => Err(Error::Connection(
                "the PLC reports V2, which requires TLS".into(),
            )),
            other => Err(Error::Connection(format!(
                "the PLC reports protocol V{other}, which requires TLS"
            ))),
        }
    }

    /// The session id the PLC assigned.
    pub fn session_id(&self) -> u32 {
        self.session.session_id
    }

    /// The protocol version CreateObject negotiated.
    pub fn protocol_version(&self) -> u8 {
        self.session.protocol_version
    }

    /// The raw ServerSessionVersion value from CreateObject.
    pub fn server_session_version(&self) -> Option<&[u8]> {
        self.create_object.server_session_version.as_deref()
    }

    /// What the CreateObject reply reported.
    pub fn create_object_reply(&self) -> &message::CreateObjectReply {
        &self.create_object
    }

    fn transport(&mut self) -> Result<&mut IsoTransport> {
        self.transport
            .as_mut()
            .ok_or_else(|| Error::Connection("not connected".into()))
    }

    fn close_transport(&mut self) {
        if let Some(transport) = self.transport.take() {
            transport.close();
        }
    }

    fn send_frame(&mut self, frame: &[u8], deadline: Instant) -> Result<()> {
        let timeout = remaining(deadline)?;
        let result = self.transport()?.send(frame, timeout);
        if result.is_err() {
            self.close_transport();
        }
        result
    }

    /// The next message from the stream. On a timeout or a broken stream the session is
    /// closed: the stream's position is no longer known.
    fn receive_message(&mut self, deadline: Instant) -> Result<Message> {
        loop {
            match self
                .reassembler
                .next_message(|_, data, _| Ok(data.to_vec()))
            {
                Ok(Some(message)) => return Ok(message),
                Ok(None) => {}
                Err(e) => {
                    self.close_transport();
                    return Err(Error::Protocol(match e {
                        FrameError::BadHeader => {
                            "expected an S7CommPlus frame header (0x72)".into()
                        }
                        FrameError::VersionChanged { from, to } => {
                            format!("a reply changed fragment version from {from} to {to}")
                        }
                        FrameError::TooLarge => "a reply exceeds the reassembly limits".into(),
                        FrameError::Fragment(m) => m.into(),
                    }));
                }
            }
            let chunk = match self.transport()?.receive(deadline) {
                Ok(chunk) => chunk,
                Err(e) => {
                    self.close_transport();
                    return Err(e);
                }
            };
            self.reassembler.push(&chunk);
        }
    }

    /// The next frame's version and application data, skipping non-fatal SystemEvents.
    fn receive_frame(&mut self, deadline: Instant) -> Result<(u8, Vec<u8>)> {
        let mut events = 0;
        loop {
            match self.receive_message(deadline)? {
                Message::SystemEvent(event) => {
                    check_system_event(&event)?;
                    events += 1;
                    if events > MAX_SYSTEM_EVENTS_PER_REPLY {
                        return Err(Error::Protocol(
                            "too many SystemEvents while waiting for a reply".into(),
                        ));
                    }
                }
                Message::Frame {
                    version: frame_version,
                    data,
                } => {
                    let data = if frame_version == version::V3 {
                        strip_v3_envelope(data)?
                    } else {
                        data
                    };
                    return Ok((frame_version, data));
                }
            }
        }
    }

    /// The application data of the reply to `pending`, queueing notifications and
    /// skipping stale replies on the way.
    fn receive_reply(&mut self, pending: &Pending, deadline: Instant) -> Result<Vec<u8>> {
        let mut stale = 0;
        loop {
            let (_, data) = self.receive_frame(deadline)?;
            if data.first() == Some(&opcode::NOTIFICATION) {
                if self.notifications.len() == MAX_QUEUED_NOTIFICATIONS {
                    self.notifications.pop_front();
                }
                self.notifications.push_back(data);
                continue;
            }
            if let Ok(header) = message::response_header(&data) {
                if session::is_stale(header.sequence, pending.sequence) {
                    stale += 1;
                    if stale > MAX_STALE_REPLIES_PER_REQUEST {
                        return Err(Error::Protocol("too many stale replies".into()));
                    }
                    continue;
                }
            }
            return match session::check_reply(&data, pending) {
                Ok(_) => Ok(data),
                Err(e) => Err(Error::Protocol(format!("{e:?}"))),
            };
        }
    }

    /// Sends one request and returns its reply's payload (after the 10-byte response
    /// header). `integrity_tail` is the number of fill bytes at the end of `payload` that
    /// a V2 IntegrityId goes before.
    pub fn request(
        &mut self,
        function_code: u16,
        payload: &[u8],
        integrity_tail: usize,
    ) -> Result<Vec<u8>> {
        let timeout = if function_code == function::EXPLORE {
            self.options.explore_timeout
        } else {
            self.options.request_timeout
        };
        let (frame, pending) = self
            .session
            .encode_request(function_code, payload, integrity_tail);
        let deadline = Instant::now() + timeout;
        self.send_frame(&frame, deadline)?;
        self.session.request_sent(&pending);
        let data = self.receive_reply(&pending, Instant::now() + timeout)?;
        Ok(data[10..].to_vec())
    }

    /// The notifications that arrived while replies were awaited, oldest first.
    pub fn take_notifications(&mut self) -> Vec<Vec<u8>> {
        self.notifications.drain(..).collect()
    }

    fn overhead(&self) -> usize {
        4 + 14 + if self.session.with_integrity_id { 5 } else { 0 } + 4
    }

    /// Splits `items` into requests within [`BatchLimits`], building each payload.
    fn plan<T: Clone>(
        &self,
        items: &[T],
        build: impl Fn(&[T]) -> Vec<u8>,
    ) -> Result<Vec<(usize, Vec<u8>)>> {
        let cap = if self.limits.max_items == 0 {
            items.len().max(1)
        } else {
            self.limits.max_items
        };
        let budget = if self.limits.max_request_bytes == 0 {
            usize::MAX
        } else {
            self.limits
                .max_request_bytes
                .saturating_sub(self.overhead())
        };
        let mut plans = Vec::new();
        let mut start = 0;
        while start < items.len() {
            let mut end = (start + cap).min(items.len());
            let mut payload = build(&items[start..end]);
            while payload.len() > budget && end - start > 1 {
                // Halve towards a fitting request, then grow back one at a time.
                end = start + (end - start) / 2;
                payload = build(&items[start..end]);
            }
            if payload.len() > budget {
                return Err(Error::InvalidArgument(format!(
                    "item {} alone needs a {}-byte request, over max_request_bytes={}",
                    start + 1,
                    payload.len() + self.overhead(),
                    self.limits.max_request_bytes
                )));
            }
            while end < items.len() && end - start < cap {
                let candidate = build(&items[start..end + 1]);
                if candidate.len() > budget {
                    break;
                }
                payload = candidate;
                end += 1;
            }
            plans.push((end - start, payload));
            start = end;
        }
        Ok(plans)
    }

    /// Reads variables, one result per address. A batch over the limits is split over
    /// several requests. An item the PLC refused is `ItemResult::Error`; a request
    /// refused as a whole fails.
    pub fn read(&mut self, addresses: &[Address]) -> Result<Vec<ItemResult>> {
        let qualifier_version = self.session.protocol_version;
        let plans = self.plan(addresses, |chunk| {
            message::get_multi_variables(chunk, qualifier_version)
        })?;
        let mut results = Vec::with_capacity(addresses.len());
        for (count, payload) in plans {
            let reply = self.request(function::GET_MULTI_VARIABLES, &payload, 4)?;
            match message::parse_read_reply(&reply, count) {
                Ok(items) => results.extend(items),
                Err(Ok(return_value)) => {
                    return Err(Error::Refused {
                        operation: "GetMultiVariables".into(),
                        return_value,
                    });
                }
                Err(Err(e)) => return Err(Error::Decode(e)),
            }
        }
        Ok(results)
    }

    /// Writes variables, each value a typed PValue as [`pvalue::encode_typed`] or
    /// [`pvalue::encode_blob`] builds it. Items the PLC refused are reported together
    /// after the last request, by position.
    pub fn write(&mut self, items: &[(Address, Vec<u8>)]) -> Result<()> {
        let qualifier_version = self.session.protocol_version;
        let plans = self.plan(items, |chunk| {
            message::set_multi_variables(chunk, qualifier_version)
        })?;
        let mut refused = Vec::new();
        let mut done = 0;
        for (count, payload) in plans {
            let reply = self.request(function::SET_MULTI_VARIABLES, &payload, 4)?;
            match message::parse_write_reply(&reply, count) {
                Ok(errors) => refused.extend(
                    errors
                        .into_iter()
                        .map(|(number, code)| (done + number - 1, code)),
                ),
                Err(Ok(return_value)) => {
                    return Err(Error::Refused {
                        operation: "SetMultiVariables".into(),
                        return_value,
                    });
                }
                Err(Err(e)) => return Err(Error::Decode(e)),
            }
            done += count;
        }
        if refused.is_empty() {
            Ok(())
        } else {
            Err(Error::ItemsRefused(refused))
        }
    }

    /// Reads `size` bytes from offset `start` of data block `db`.
    pub fn db_read(&mut self, db: u16, start: u32, size: u32) -> Result<Vec<u8>> {
        self.read_area(message::db_area(db), start, size)
    }

    /// Reads several data block ranges `(db, start, size)`; an item the PLC could not
    /// read is `None`.
    pub fn db_read_multi(&mut self, items: &[(u16, u32, u32)]) -> Result<Vec<Option<Vec<u8>>>> {
        let addresses: Vec<Address> = items
            .iter()
            .map(|&(db, start, size)| Address::bytes(message::db_area(db), start, size))
            .collect();
        Ok(self
            .read(&addresses)?
            .into_iter()
            .map(|item| match item {
                ItemResult::Value(v) => Some(v),
                ItemResult::Error(_) => None,
            })
            .collect())
    }

    /// Writes `data` at offset `start` of data block `db`.
    pub fn db_write(&mut self, db: u16, start: u32, data: &[u8]) -> Result<()> {
        self.write_area(message::db_area(db), start, data)
    }

    /// Writes several data block ranges `(db, start, data)`.
    pub fn db_write_multi(&mut self, items: &[(u16, u32, Vec<u8>)]) -> Result<()> {
        let encoded: Vec<(Address, Vec<u8>)> = items
            .iter()
            .map(|(db, start, data)| {
                let mut value = Vec::new();
                pvalue::encode_blob(&mut value, data);
                (
                    Address::bytes(message::db_area(*db), *start, data.len() as u32),
                    value,
                )
            })
            .collect();
        self.write(&encoded)
    }

    /// Reads `size` bytes from offset `start` of an access area: a data block's
    /// ([`message::db_area`]) or a native area (`ids::NATIVE_THE_M_AREA_RID` and others).
    pub fn read_area(&mut self, area: u32, start: u32, size: u32) -> Result<Vec<u8>> {
        match self.read(&[Address::bytes(area, start, size)])?.pop() {
            Some(ItemResult::Value(v)) => Ok(v),
            Some(ItemResult::Error(code)) => Err(Error::ItemsRefused(vec![(0, code)])),
            None => Err(Error::Protocol("the read returned no item".into())),
        }
    }

    /// Writes `data` at offset `start` of an access area, as an untyped BLOB.
    pub fn write_area(&mut self, area: u32, start: u32, data: &[u8]) -> Result<()> {
        let mut value = Vec::new();
        pvalue::encode_blob(&mut value, data);
        self.write(&[(Address::bytes(area, start, data.len() as u32), value)])
    }

    /// Reads merker (M) bytes.
    pub fn mb_read(&mut self, start: u32, size: u32) -> Result<Vec<u8>> {
        self.read_area(ids::NATIVE_THE_M_AREA_RID, start, size)
    }

    /// Writes merker (M) bytes.
    pub fn mb_write(&mut self, start: u32, data: &[u8]) -> Result<()> {
        self.write_area(ids::NATIVE_THE_M_AREA_RID, start, data)
    }

    /// EXPLOREs an object (0 for the PLC program) for the given attributes (all when
    /// empty) and returns the raw reply payload, starting with its return value.
    pub fn explore(&mut self, explore_id: u32, attributes: &[u32]) -> Result<Vec<u8>> {
        let explore_id = if explore_id == 0 {
            ids::NATIVE_THE_PLC_PROGRAM_RID
        } else {
            explore_id
        };
        let payload = message::explore_request(explore_id, attributes);
        let reply = self.request(function::EXPLORE, &payload, 5)?;
        let (return_value, _) = message::return_value(&reply)?;
        if return_value.raw != 0 {
            return Err(Error::Refused {
                operation: format!("EXPLORE of 0x{explore_id:08X}"),
                return_value,
            });
        }
        Ok(reply)
    }

    /// Ends the session with DeleteObject and closes the connection.
    pub fn disconnect(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        if self.transport.is_some() {
            let sequence = self.session.next_sequence();
            let request = message::delete_session_request(self.session.session_id, sequence);
            let frame = encode_frame(self.session.protocol_version, &request);
            let deadline = Instant::now() + Duration::from_secs(1);
            if self.send_frame(&frame, deadline).is_ok() {
                let _ = self.receive_frame(deadline);
            }
            self.close_transport();
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn check_system_event(event: &[u8]) -> Result<()> {
    match message::system_event_return_value(event) {
        Ok(Some(value)) if value < 0 => Err(Error::Protocol(format!(
            "fatal SystemEvent, return value {value}"
        ))),
        Ok(_) => Ok(()),
        Err(_) => Err(Error::Protocol("malformed SystemEvent".into())),
    }
}

/// The application data of a V3 frame without a session key: after its hash length
/// byte and hash. Nothing verifies the hash.
fn strip_v3_envelope(data: Vec<u8>) -> Result<Vec<u8>> {
    let length = usize::from(
        *data
            .first()
            .ok_or_else(|| Error::Protocol("empty V3 frame".into()))?,
    );
    if data.len() <= 1 + length {
        return Err(Error::Protocol("truncated V3 integrity envelope".into()));
    }
    Ok(data[1 + length..].to_vec())
}
