//! The S7CommPlus client: session setup (plain V1, or V2/V3 over TLS), password
//! legitimation, data-block and area reads and writes, symbolic access and browsing.
//!
//! The order of the handshake and the request layouts follow s7commplus
//! (`connection.py`, `_session_core.py`, `_handshake.py`, `client.py`) and
//! lean-s7commplus (`Session.lean`, `Client.lean`, `TlsLegitimation.lean`).

use crate::cursor::Cursor;
use crate::device::{self, CpuState, OperatingStateRequest, PlcIdentification};
use crate::error::{Error, Result};
use crate::keyed::{self, FragmentVerifier, LegitimationOutcome, SessionKey};
use crate::legitimation::{self, LegitimationMode};
use crate::message::{self, function, ids, version, Assembled, ItemAddress, QualifierForm};
use crate::pvalue::{datatype, PValue};
use crate::session_key::{self, BlobDraws, KeyFamily, LegitimationDraws};
use crate::subscription::{
    self, Registry, SubscriptionDiagnostics, SubscriptionItem, SubscriptionNotification,
    SubscriptionSettings,
};
use crate::transport::{IsoConnection, REMOTE_TSAP};
use crate::tree::{Item, Value};
use crate::typeinfo::VartypeElement;
use std::collections::{BTreeSet, VecDeque};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(feature = "tls")]
use crate::tls::{TlsChannel, TlsOptions};

/// How to connect.
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    /// The TCP port, 102 on a PLC.
    pub port: u16,
    /// Bounds the TCP connect and the handshake together.
    pub timeout: Duration,
    /// Bounds the wait for each reply.
    pub request_timeout: Duration,
    /// Run the session over TLS (required by V2/V3 PLCs, S7-1200 FW >= V4.3 and
    /// S7-1500 FW >= V2.9 with secure communication).
    #[cfg(feature = "tls")]
    pub tls: Option<TlsOptions>,
    /// Legitimate with this password after connecting when the PLC restricts access.
    pub password: Option<String>,
    /// The user name of a UMAC login (new legitimation only).
    pub username: Option<String>,
    /// The public key to use for a V1 SessionKey handshake (`FF:HHHHHHHHHHHHHHHH`) when
    /// the PLC names only its key family, or none (an S7-1500 on FW V1.8). A key id the
    /// PLC names in full wins over this.
    pub session_key_fingerprint: Option<String>,
    /// For tests against an emulator that holds a fixed session key: use this key2 in
    /// the SessionKey blob instead of a random one. Never set it with a real PLC.
    #[doc(hidden)]
    pub test_key2: Option<[u8; 24]>,
    /// Renew the session key of a V1 SessionKey session when it is this old, before the
    /// next request: TIA Portal renews every 30 minutes and the PLC ends a session whose
    /// key expires. `None` never renews.
    pub session_key_renewal: Option<Duration>,
    /// The called TSAP: `SIMATIC-ROOT-HMI` (default), `SIMATIC-ROOT-ES` or similar.
    pub remote_tsap: Vec<u8>,
    /// Most items one multi-item read or write request carries (0: no limit).
    pub max_items_per_request: usize,
    /// Largest request frame a multi-item read or write sends (0: no limit).
    pub max_request_bytes: usize,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        ConnectOptions {
            port: 102,
            timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
            #[cfg(feature = "tls")]
            tls: None,
            password: None,
            username: None,
            session_key_fingerprint: None,
            test_key2: None,
            session_key_renewal: Some(Duration::from_secs(25 * 60)),
            remote_tsap: REMOTE_TSAP.to_vec(),
            max_items_per_request: 50,
            max_request_bytes: 900,
        }
    }
}

/// Protection levels as the PLC reports them; lower is more privileged.
pub mod access_level {
    pub const NO_PROTECTION: u32 = 0;
    pub const FULL_ACCESS: u32 = 1;
    pub const READ_ACCESS: u32 = 2;
    pub const HMI_ACCESS: u32 = 3;
    pub const NO_ACCESS: u32 = 4;
}

/// A data block of the PLC program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataBlock {
    pub relation_id: u32,
    pub name: String,
    pub number: u32,
}

/// One item of a multi-item data-block read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbRange {
    pub db: u16,
    pub start: u32,
    pub size: u32,
}

/// A connected S7CommPlus session.
pub struct Client {
    iso: IsoConnection,
    #[cfg(feature = "tls")]
    tls: Option<TlsChannel>,
    /// Received application bytes not yet assembled into a message.
    stream: Vec<u8>,
    session_id: u32,
    subscription_container_id: u32,
    sequence: u16,
    protocol_version: u8,
    with_integrity_id: bool,
    integrity_id_read: u32,
    integrity_id_write: u32,
    server_session_version: Option<Vec<u8>>,
    protection_level: Option<u32>,
    oms_secret: Option<[u8; 32]>,
    /// The session key of a V1 SessionKey session: every frame is then a sealed V3 frame.
    session_key: Option<SessionKey>,
    /// When the session key was installed, for its renewal.
    session_key_since: Instant,
    session_key_renewal: Option<Duration>,
    test_key2: Option<[u8; 24]>,
    renewing: bool,
    /// The key family (two hex digits) whose bundled keys `connect` should probe.
    probe_family: Option<String>,
    /// The session setup with a SecurityKey is sent and not yet accepted.
    awaiting_key_setup: bool,
    /// The CreateObject reply said the session is already legitimized.
    pre_legitimized: bool,
    /// The last reply payload as received, before a leading IntegrityId was taken off.
    last_raw_payload: Vec<u8>,
    request_timeout: Duration,
    /// Notifications that arrived while a reply was awaited.
    notifications: VecDeque<Vec<u8>>,
    /// Data subscriptions and their queued notifications.
    subscriptions: Registry,
    alarm_subscriptions: BTreeSet<u32>,
    retired_alarm_subscriptions: BTreeSet<u32>,
    /// Alarm notifications met while waiting for a data notification.
    alarm_frames: VecDeque<Vec<u8>>,
    change_counter: u8,
    relation_id: u32,
    /// Most items per multi-item request.
    pub max_items_per_request: usize,
    /// Largest multi-item request frame.
    pub max_request_bytes: usize,
    connected: bool,
}

/// Function codes whose IntegrityId comes from the read counter.
fn reads(function: u16) -> bool {
    matches!(
        function,
        function::GET_MULTI_VARIABLES
            | function::EXPLORE
            | function::GET_VAR_SUBSTREAMED
            | function::GET_LINK
            | function::GET_VARIABLE
    )
}

/// Function codes sent with transport flags 0x34; the rest use 0x36.
fn flags_34(function: u16) -> bool {
    matches!(
        function,
        function::DELETE_OBJECT
            | function::EXPLORE
            | function::GET_MULTI_VARIABLES
            | function::GET_VAR_SUBSTREAMED
            | function::SET_MULTI_VARIABLES
            | function::SET_VARIABLE
            | function::SET_VAR_SUBSTREAMED
            | function::GET_LINK
            | function::GET_VARIABLE
            | function::BEGIN_SEQUENCE
            | function::END_SEQUENCE
            | function::INVOKE
    )
}

/// Whether a SystemEvent payload may be passed over while a reply is awaited: one of 16
/// bytes, or one without a Struct after its 16 fixed bytes (an informational message).
fn system_event_skippable(payload: &[u8]) -> bool {
    payload.len() == 16 || (payload.len() >= 20 && payload[16..20] != [0, 0, 0, 0x17])
}

const MAX_SYSTEM_EVENTS: usize = 16;
const MAX_STALE_REPLIES: usize = 16;
const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// Why one connection attempt failed, for `Client::connect`'s key probing.
struct ConnectFailure {
    error: Error,
    /// The PLC named only this key family.
    probe_family: Option<String>,
    /// The PLC refused (or dropped the session at) the setup with the candidate key.
    candidate_rejected: bool,
}

/// Whether a ServerSessionVersion names an S7-1500: an order number `6ES7 51x-` or the
/// SIPLUS `6AG1 51x-` (s7commplus `_S7_1500_ORDER_NUMBER`). Such a PLC on FW V1.8 sends
/// a challenge without a key id, and accepts a bundled family-00 key (TIA Portal V21
/// capture of 2026-11-30).
fn names_s7_1500(server_session_version: &[u8]) -> bool {
    [b"6ES7 51", b"6AG1 51"].iter().any(|pattern| {
        server_session_version.windows(pattern.len() + 2).any(|w| {
            &w[..pattern.len()] == *pattern
                && w[pattern.len()].is_ascii_digit()
                && w[pattern.len() + 1] == b'-'
        })
    })
}

#[cfg(test)]
mod names_s7_1500_tests {
    #[test]
    fn order_numbers() {
        assert!(super::names_s7_1500(
            b"\x00\x15\x1b1;6ES7 512-1SK01-0AB0 ;V1.8"
        ));
        assert!(super::names_s7_1500(b"1;6AG1 511-1AK02-2AB0 ;V2.9"));
        assert!(!super::names_s7_1500(b"1;6ES7 215-1AG40-0XB0 ;V4.2"));
        assert!(!super::names_s7_1500(b"1;6ES7 51"));
    }
}

/// The 24-byte session key and the SecurityKey struct for a challenge, with fresh
/// random draws (key2 fixed by `test_key2` for the emulator).
fn security_key_for(
    family: KeyFamily,
    public_key: &[u8],
    challenge: &[u8],
    test_key2: Option<[u8; 24]>,
) -> Result<([u8; 24], Vec<u8>)> {
    let (blob, key) = loop {
        let mut draws = BlobDraws::random();
        if let Some(key2) = test_key2 {
            draws.key2 = key2;
        }
        match session_key::build_blob(family, public_key, challenge, &draws) {
            Ok(result) => break result,
            Err(session_key::BlobError::Infinity) => continue,
            Err(e) => {
                return Err(Error::Protocol(format!(
                    "cannot build the SessionKey blob: {e:?}"
                )))
            }
        }
    };
    let security_key = keyed::security_key_struct(family, public_key, &key, &blob);
    Ok((key, security_key))
}

/// A return value's service code: the signed low 16 bits for the OMS source (0), the
/// signed low 32 bits otherwise.
fn return_value_code(value: u64) -> i64 {
    if (value >> 32) as u8 == 0 {
        i64::from(value as u16 as i16)
    } else {
        i64::from(value as u32 as i32)
    }
}

/// The bundled fingerprints of a key family given as two hex digits.
fn family_fingerprints(family: &str) -> Vec<&'static str> {
    let prefix = format!("{}:", family.to_ascii_uppercase());
    session_key::keys::PUBLIC_KEYS
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| name.starts_with(&prefix))
        .collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

impl Client {
    /// Connects and opens a session.
    ///
    /// A V1 SessionKey PLC that names only its key family (or, an S7-1500 on FW V1.8, no
    /// key at all) gets each bundled public key of that family in turn, one session per
    /// candidate, until one is accepted, as s7commplus probes them; pass
    /// `session_key_fingerprint` to name the key instead.
    pub fn connect(host: &str, options: &ConnectOptions) -> Result<Client> {
        let failure = match Client::connect_once(host, options) {
            Ok(client) => return Ok(client),
            Err(failure) => failure,
        };
        let Some(family) = failure
            .probe_family
            .filter(|_| options.session_key_fingerprint.is_none())
        else {
            return Err(failure.error);
        };
        let mut last = failure.error;
        for candidate in family_fingerprints(&family) {
            let mut attempt = options.clone();
            attempt.session_key_fingerprint = Some(candidate.to_string());
            match Client::connect_once(host, &attempt) {
                Ok(client) => return Ok(client),
                Err(failure) if failure.candidate_rejected => last = failure.error,
                Err(failure) => return Err(failure.error),
            }
        }
        Err(match last {
            Error::ReturnValue { value, .. } => Error::ReturnValue {
                what: "SessionSetup (the PLC refused every bundled public key of its family)",
                value,
            },
            other => other,
        })
    }

    fn connect_once(
        host: &str,
        options: &ConnectOptions,
    ) -> std::result::Result<Client, ConnectFailure> {
        let fail = |error| ConnectFailure {
            error,
            probe_family: None,
            candidate_rejected: false,
        };
        let deadline = Instant::now() + options.timeout;
        let iso = IsoConnection::connect(host, options.port, options.timeout, &options.remote_tsap)
            .map_err(fail)?;
        let mut client = Client {
            iso,
            #[cfg(feature = "tls")]
            tls: None,
            stream: Vec::new(),
            session_id: 0,
            subscription_container_id: 0,
            sequence: 0,
            protocol_version: version::V1,
            with_integrity_id: false,
            integrity_id_read: 0,
            integrity_id_write: 0,
            server_session_version: None,
            protection_level: None,
            oms_secret: None,
            session_key: None,
            session_key_since: Instant::now(),
            session_key_renewal: options.session_key_renewal,
            test_key2: options.test_key2,
            renewing: false,
            probe_family: None,
            awaiting_key_setup: false,
            pre_legitimized: false,
            last_raw_payload: Vec::new(),
            request_timeout: options.request_timeout,
            notifications: VecDeque::new(),
            subscriptions: Registry::default(),
            alarm_subscriptions: BTreeSet::new(),
            retired_alarm_subscriptions: BTreeSet::new(),
            alarm_frames: VecDeque::new(),
            change_counter: 1,
            relation_id: subscription::FIRST_RELATION_ID,
            max_items_per_request: options.max_items_per_request,
            max_request_bytes: options.max_request_bytes,
            connected: false,
        };
        let result = client.handshake(host, options, deadline);
        if let Err(error) = result {
            client.connected = false;
            client.iso.close();
            return Err(ConnectFailure {
                error,
                probe_family: client.probe_family.take(),
                candidate_rejected: client.awaiting_key_setup,
            });
        }
        Ok(client)
    }

    fn handshake(&mut self, host: &str, options: &ConnectOptions, deadline: Instant) -> Result<()> {
        let remaining = || {
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1))
        };
        #[cfg(feature = "tls")]
        let use_tls = options.tls.is_some();
        #[cfg(not(feature = "tls"))]
        let use_tls = false;
        let _ = host;

        // InitSSL is sent only when TLS follows: a CPU 1511-1 PN FW V2.9.9 ends a session
        // that sent it without starting TLS (s7commplus#34).
        #[cfg(feature = "tls")]
        if let Some(tls) = &options.tls {
            let sequence = self.next_sequence();
            let mut request = message::request_header(function::INIT_SSL, sequence, 0, 0x30);
            request.extend_from_slice(&[0, 0, 0, 0]);
            self.send_frame(&message::encode_frame(version::V1, &request))?;
            self.iso.set_timeout(remaining())?;
            let (_, data) = self.receive_message()?;
            if data.len() < 10 {
                return Err(Error::Protocol("InitSSL reply too short".into()));
            }
            let channel = TlsChannel::handshake(&mut self.iso, host, tls)?;
            self.oms_secret = channel.oms_secret();
            self.tls = Some(channel);
        }

        // CreateObject, always in a V1 frame.
        let sequence = self.next_sequence();
        let mut request = message::request_header(
            function::CREATE_OBJECT,
            sequence,
            ids::NULL_SERVER_SESSION,
            0x36,
        );
        request.extend_from_slice(&message::create_object_payload());
        self.send_frame(&message::encode_frame(version::V1, &request))?;
        self.iso.set_timeout(remaining())?;
        let (frame_version, data) = self.receive_reply(function::CREATE_OBJECT, sequence)?;
        let payload = &data[10..];
        let reply = message::decode_create_object_reply(payload).map_err(|e| match e {
            crate::DecodeError::Remote(value) => Error::ReturnValue {
                what: "CreateObject (no session id)",
                value,
            },
            other => Error::Decode(other),
        })?;
        self.session_id = reply.session_id;
        self.subscription_container_id = reply.subscription_container_id;
        self.protocol_version = frame_version;
        if use_tls {
            // After CreateObject, data PDUs over TLS use V2 frames.
            self.protocol_version = version::V2;
        }
        let Some(server_session_version) = reply.server_session_version.clone() else {
            return Err(if reply.return_value != 0 {
                Error::ReturnValue {
                    what: "CreateObject (the PLC refused the session)",
                    value: reply.return_value,
                }
            } else {
                Error::Protocol("the PLC sent no ServerSessionVersion".into())
            });
        };
        self.pre_legitimized =
            reply.return_value != 0 && return_value_code(reply.return_value) == 17;
        // A V1 PLC without TLS that sends a challenge wants the SessionKey handshake.
        let pending_key = match (&reply.challenge, use_tls) {
            (Some(challenge), false) => Some(
                self.prepare_session_key(
                    challenge,
                    reply
                        .fingerprint
                        .as_deref()
                        .or_else(|| names_s7_1500(&server_session_version).then_some("00")),
                    options.session_key_fingerprint.as_deref(),
                    options.test_key2,
                )?,
            ),
            _ => None,
        };
        self.server_session_version = Some(server_session_version.clone());
        self.iso.set_timeout(self.request_timeout)?;

        // SessionSetup: echo the ServerSessionVersion in a V2 frame, flags 0x34.
        let sequence = self.next_sequence();
        let mut request = message::request_header(
            function::SET_MULTI_VARIABLES,
            sequence,
            self.session_id,
            0x34,
        );
        match &pending_key {
            Some((_, security_key)) => {
                request.extend_from_slice(&keyed::setup_session_payload(
                    self.session_id,
                    &server_session_version,
                    security_key,
                ));
            }
            None => request.extend_from_slice(&message::setup_session_payload(
                self.session_id,
                &server_session_version,
                self.qualifier_form(),
            )),
        }
        self.awaiting_key_setup = pending_key.is_some();
        self.send_frame(&message::encode_frame(version::V2, &request))?;
        let (_, data) = self.receive_reply(function::SET_MULTI_VARIABLES, sequence)?;
        let rv = message::return_value(&data[10..])?;
        if rv != 0 {
            return Err(Error::ReturnValue {
                what: if pending_key.is_some() {
                    "SessionSetup (the PLC refused the SecurityKey)"
                } else {
                    "SessionSetup"
                },
                value: rv,
            });
        }
        self.awaiting_key_setup = false;
        if let Some((key, _)) = pending_key {
            self.session_key = Some(key);
            self.session_key_since = Instant::now();
            self.with_integrity_id = true;
            self.integrity_id_read = 0;
            self.integrity_id_write = 0;
            self.connected = true;
            self.after_session_key(options.password.as_deref().unwrap_or(""))?;
            // The first sealed reply proves the session key; a PLC that does not report a
            // protection level is fine, a reply that does not open is not.
            match self.read_protection_level() {
                Ok(level) => self.protection_level = Some(level),
                Err(e @ (Error::Integrity(_) | Error::Io(_) | Error::Timeout)) => return Err(e),
                Err(_) => {}
            }
            return Ok(());
        }

        if self.protocol_version == version::V2 {
            if !use_tls {
                return Err(Error::Tls("the PLC reports V2, which requires TLS".into()));
            }
            self.with_integrity_id = true;
            self.integrity_id_read = 0;
            self.integrity_id_write = 0;
        }
        self.connected = true;
        self.protection_level = self.read_protection_level().ok();
        if let Some(password) = options.password.as_deref() {
            self.authenticate(password, options.username.as_deref().unwrap_or(""))?;
        }
        Ok(())
    }

    /// Builds the SecurityKey for a V1 SessionKey handshake: the controller's public key
    /// by the fingerprint it sent (or the configured one), the blob and the session key.
    fn prepare_session_key(
        &mut self,
        challenge: &[u8],
        advertised: Option<&str>,
        configured: Option<&str>,
        test_key2: Option<[u8; 24]>,
    ) -> Result<(SessionKey, Vec<u8>)> {
        let fingerprint = match (advertised, configured) {
            (Some(advertised), _) if advertised.contains(':') => advertised.to_string(),
            (Some(family), Some(configured)) => {
                let wanted = u8::from_str_radix(family, 16).ok().and_then(KeyFamily::from_byte);
                let given = session_key::parse_fingerprint(configured).map(|(f, _)| f);
                if wanted.is_none() || wanted != given {
                    return Err(Error::Argument(format!(
                        "the SessionKey fingerprint {configured} does not belong to the PLC's key family {family}"
                    )));
                }
                configured.to_string()
            }
            (None, Some(configured)) => configured.to_string(),
            (Some(family), None) => {
                self.probe_family = Some(family.to_string());
                return Err(Error::Argument(format!(
                    "the PLC names only its key family {family}; pass one of its public keys as the SessionKey \
                     fingerprint: {}",
                    family_fingerprints(family).join(", ")
                )))
            }
            (None, None) => {
                return Err(Error::Argument(
                    "the PLC asks for a V1 SessionKey handshake but names no public key; pass one as the \
                     SessionKey fingerprint"
                        .into(),
                ))
            }
        };
        let (family, _) = session_key::parse_fingerprint(&fingerprint).ok_or_else(|| {
            Error::Protocol(format!("malformed public key fingerprint {fingerprint:?}"))
        })?;
        if family == KeyFamily::Plcsim {
            return Err(Error::Protocol(
                "SessionKey sessions with S7-PLCSIM (key family 03) are not supported yet".into(),
            ));
        }
        let public_key = session_key::public_key(&fingerprint)
            .ok_or_else(|| Error::Protocol(format!("no bundled public key for {fingerprint}")))?;
        let (key, security_key) = security_key_for(family, &public_key, challenge, test_key2)?;
        Ok((
            SessionKey {
                key,
                family,
                public_key,
                fingerprint,
            },
            security_key,
        ))
    }

    /// Renews the session key of a V1 SessionKey session: reads a fresh challenge (address
    /// 303), writes a new SecurityKey to address 1830 with SetVariable, and seals the
    /// requests after the reply with the new key (s7commplus `_renew_session_key_locked`).
    /// Runs on its own before a request once the key is `session_key_renewal` old.
    pub fn renew_session_key(&mut self) -> Result<()> {
        let Some(current) = self.session_key.clone() else {
            return Err(Error::Argument("not a V1 SessionKey session".into()));
        };
        self.renewing = true;
        let result = self.renew_inner(&current);
        self.renewing = false;
        if result.is_err() {
            // A refused renewal is not retried: the PLC ends the session when the key
            // expires, so the caller has to reconnect before then.
            self.session_key_renewal = None;
        }
        result
    }

    fn renew_inner(&mut self, current: &SessionKey) -> Result<()> {
        let payload =
            message::get_var_substreamed_payload(self.session_id, ids::SERVER_SESSION_REQUEST);
        let reply = self.request(function::GET_VAR_SUBSTREAMED, &payload, 4)?;
        let challenge = legitimation::decode_challenge(&reply).map_err(|e| match e {
            crate::DecodeError::Remote(value) => Error::ReturnValue {
                what: "SessionKey renewal challenge read",
                value,
            },
            other => Error::Decode(other),
        })?;
        if challenge.len() != 20 {
            return Err(Error::Protocol(format!(
                "SessionKey renewal returned a {}-byte challenge",
                challenge.len()
            )));
        }
        let (key, security_key) = security_key_for(
            current.family,
            &current.public_key,
            &challenge,
            self.test_key2,
        )?;
        let payload = message::set_variable_payload(
            self.session_id,
            keyed::SESSION_SETUP_LEGITIMATION,
            &security_key,
        );
        let refused = "SessionKey renewal (the PLC refused the new key)";
        let reply = match self.request(function::SET_VARIABLE, &payload, 4) {
            Ok(reply) => reply,
            Err(Error::ReturnValue { value, .. }) => {
                return Err(Error::ReturnValue {
                    what: refused,
                    value,
                })
            }
            Err(e) => return Err(e),
        };
        let value = message::return_value(&reply)?;
        if value & 0x8000 != 0 {
            return Err(Error::ReturnValue {
                what: refused,
                value,
            });
        }
        if let Some(installed) = &mut self.session_key {
            installed.key = key;
        }
        self.session_key_since = Instant::now();
        Ok(())
    }

    /// What follows an accepted SecurityKey: the activation (S7-1500), the password
    /// legitimation when a password is given, and the S7-1200's IntegrityId skip.
    fn after_session_key(&mut self, password: &str) -> Result<()> {
        let family = self
            .session_key
            .as_ref()
            .map(|k| k.family)
            .ok_or(Error::NotConnected)?;
        if keyed::sends_activation(family) {
            let sequence = self.sequence;
            let payload = keyed::activation_payload(self.session_id, sequence);
            match self.request(function::SET_VARIABLE, &payload, 3) {
                // The emulator has no SetVariable; no PLC is known to need the activation.
                Ok(_) | Err(Error::ReturnValue { .. }) => {}
                Err(e) => return Err(e),
            }
            if family == KeyFamily::S71500 {
                // An S7-1500 expects the next write IntegrityId to follow the activation's
                // key qualifier, its sequence number.
                self.integrity_id_write = u32::from(sequence).wrapping_add(1);
            }
        }
        let legitimate = !password.is_empty() && !self.pre_legitimized;
        if legitimate {
            self.legitimate_v1(password)?;
        }
        if family == KeyFamily::S71200 {
            self.integrity_id_read = self.integrity_id_read.wrapping_add(1);
            if !legitimate {
                self.integrity_id_write = self.integrity_id_write.wrapping_add(1);
            }
        }
        Ok(())
    }

    /// The V1 password legitimation of a SessionKey session: read the challenge, answer it
    /// with the second blob, check the reply.
    fn legitimate_v1(&mut self, password: &str) -> Result<()> {
        let key = self.session_key.clone().ok_or(Error::NotConnected)?;
        let payload = keyed::challenge_read_payload(key.family, self.session_id, self.sequence);
        let reply = self.request(
            function::GET_VAR_SUBSTREAMED,
            &payload,
            keyed::challenge_read_tail(key.family),
        )?;
        let challenge = legitimation::decode_challenge(&reply).map_err(|e| match e {
            crate::DecodeError::Remote(value) => Error::ReturnValue {
                what: "legitimation challenge read",
                value,
            },
            other => Error::Decode(other),
        })?;
        if challenge.len() != 20 {
            return Err(Error::Protocol(format!(
                "expected a 20-byte legitimation challenge, got {}",
                challenge.len()
            )));
        }
        let blob = loop {
            match session_key::legitimation_blob(
                key.family,
                &key.public_key,
                &challenge,
                &key.key,
                password,
                &LegitimationDraws::random(),
            ) {
                Ok(blob) => break blob,
                Err(session_key::BlobError::Infinity) => continue,
                Err(e) => {
                    return Err(Error::Protocol(format!(
                        "cannot build the legitimation answer: {e:?}"
                    )))
                }
            }
        };
        let payload = keyed::legitimation_payload(self.session_id, &blob);
        let reply = self.request(function::SET_VAR_SUBSTREAMED, &payload, 4)?;
        match keyed::legitimation_outcome(&self.last_raw_payload, &reply) {
            LegitimationOutcome::Accepted => Ok(()),
            LegitimationOutcome::WrongPassword(value) => Err(Error::Authentication(format!(
                "the PLC refused the password (return value 0x{value:016X})"
            ))),
            LegitimationOutcome::Refused(value) => Err(Error::ReturnValue {
                what: "legitimation",
                value,
            }),
        }
    }

    /// The public key fingerprint of the V1 SessionKey in use, if any.
    pub fn session_key_fingerprint(&self) -> Option<&str> {
        self.session_key.as_ref().map(|k| k.fingerprint.as_str())
    }

    fn next_sequence(&mut self) -> u16 {
        let sequence = self.sequence;
        self.sequence = self.sequence.wrapping_add(1);
        sequence
    }

    /// The object-qualifier form of this session's requests.
    pub fn qualifier_form(&self) -> QualifierForm {
        if self.protocol_version == version::V1 {
            QualifierForm::Fixed
        } else {
            QualifierForm::Vlq
        }
    }

    fn send_frame(&mut self, frame: &[u8]) -> Result<()> {
        #[cfg(feature = "tls")]
        if let Some(tls) = &mut self.tls {
            return tls.send(&mut self.iso, frame);
        }
        self.iso.send(frame)
    }

    fn receive_chunk(&mut self) -> Result<Vec<u8>> {
        #[cfg(feature = "tls")]
        if let Some(tls) = &mut self.tls {
            return tls.receive(&mut self.iso);
        }
        self.iso.receive()
    }

    /// Receives one (possibly fragmented) message: its frame version and data.
    fn receive_message(&mut self) -> Result<(u8, Vec<u8>)> {
        loop {
            match message::assemble(&self.stream)? {
                Assembled::Complete {
                    version,
                    data,
                    fragments,
                    consumed,
                } => {
                    self.stream.drain(..consumed);
                    let Some(key) = &self.session_key else {
                        return Ok((version, data));
                    };
                    if version == version::SYSTEM_EVENT {
                        return Ok((version, data));
                    }
                    if version != version::V3 {
                        self.connected = false;
                        return Err(Error::Integrity(format!(
                            "a SessionKey session received an unsealed V{version} frame"
                        )));
                    }
                    let mut verifier = FragmentVerifier::new(&key.key);
                    let mut opened = Vec::with_capacity(data.len());
                    let mut start = 0;
                    for length in fragments {
                        match verifier.open(&data[start..start + length]) {
                            Ok(part) => opened.extend_from_slice(part),
                            Err(e) => {
                                self.connected = false;
                                return Err(Error::Integrity(e.0.into()));
                            }
                        }
                        start += length;
                    }
                    return Ok((version, opened));
                }
                Assembled::Incomplete => {
                    if self.stream.len() > MAX_MESSAGE_BYTES {
                        return Err(Error::Protocol("reply exceeds 16 MiB".into()));
                    }
                    let chunk = match self.receive_chunk() {
                        Ok(chunk) => chunk,
                        Err(e) => {
                            self.connected = false;
                            return Err(e);
                        }
                    };
                    self.stream.extend_from_slice(&chunk);
                }
            }
        }
    }

    /// The application data of a received message, or `None` for a skippable
    /// SystemEvent (`events` counts them; too many, or a fatal one, close the session).
    fn application_data(
        &mut self,
        frame_version: u8,
        mut data: Vec<u8>,
        events: &mut usize,
    ) -> Result<Option<Vec<u8>>> {
        if frame_version == version::SYSTEM_EVENT {
            *events += 1;
            if !system_event_skippable(&data) || *events > MAX_SYSTEM_EVENTS {
                self.connected = false;
                return Err(Error::Protocol(format!(
                    "the PLC sent a SystemEvent: {}",
                    hex(&data)
                )));
            }
            return Ok(None);
        }
        if frame_version == version::V3 && self.session_key.is_none() && !data.is_empty() {
            // Without a SessionKey nothing verifies the V3 envelope, but the
            // application data starts after it.
            let skip = 1 + usize::from(data[0]);
            if data.len() <= skip {
                return Err(Error::Protocol("truncated V3 integrity envelope".into()));
            }
            data.drain(..skip);
        }
        Ok(Some(data))
    }

    /// Receives the reply to the request with this function and sequence number,
    /// passing over skippable SystemEvents, queueing notifications and skipping stale
    /// replies.
    fn receive_reply(&mut self, expected_function: u16, sequence: u16) -> Result<(u8, Vec<u8>)> {
        let mut events = 0;
        let mut stale = 0;
        loop {
            let (frame_version, data) = self.receive_message()?;
            let Some(data) = self.application_data(frame_version, data, &mut events)? else {
                continue;
            };
            if data.len() < 10 {
                return Err(Error::Protocol("reply too short".into()));
            }
            if data[0] == message::opcode::NOTIFICATION {
                if self.notifications.len() < 256 {
                    self.notifications.push_back(data);
                }
                continue;
            }
            let (header, _) = message::split_response(&data)?;
            let distance = sequence.wrapping_sub(header.sequence);
            if distance != 0 && distance < 0x8000 {
                stale += 1;
                if stale > MAX_STALE_REPLIES {
                    return Err(Error::Protocol("too many stale replies".into()));
                }
                continue;
            }
            if header.sequence != sequence {
                return Err(Error::Protocol(format!(
                    "reply sequence {} does not answer request {}",
                    header.sequence, sequence
                )));
            }
            if header.function != expected_function && header.function != function::ERROR {
                return Err(Error::Protocol(format!(
                    "reply function 0x{:04x} does not answer 0x{expected_function:04x}",
                    header.function
                )));
            }
            return Ok((frame_version, data));
        }
    }

    /// Sends a request and returns the reply payload (after its 10-byte header).
    /// `integrity_tail` is the number of trailing fill bytes the IntegrityId goes
    /// before in a V2 session.
    pub fn request(
        &mut self,
        function: u16,
        payload: &[u8],
        integrity_tail: usize,
    ) -> Result<Vec<u8>> {
        if !self.connected {
            return Err(Error::NotConnected);
        }
        if let (Some(key), Some(every)) = (&self.session_key, self.session_key_renewal) {
            if !self.renewing
                && keyed::renews_session_key(key.family)
                && self.session_key_since.elapsed() >= every
            {
                self.renew_session_key()?;
            }
        }
        let flags = if self.session_key.is_some() || flags_34(function) {
            0x34
        } else {
            0x36
        };
        let sequence = self.send_request(function, payload, integrity_tail, flags)?;
        let (_, data) = self.receive_reply(function, sequence)?;
        let (header, payload) = message::split_response(&data)?;
        self.last_raw_payload = payload.to_vec();
        let payload = match &self.session_key {
            Some(key) => keyed::reply_body(key.family, function, payload),
            None => payload,
        };
        if header.function == function::ERROR {
            let value = message::return_value(payload).unwrap_or(0);
            return Err(Error::ReturnValue {
                what: "request (generic error reply)",
                value,
            });
        }
        Ok(payload.to_vec())
    }

    /// Numbers, frames and sends a request without waiting for its reply; returns
    /// its sequence number.
    fn send_request(
        &mut self,
        function: u16,
        payload: &[u8],
        integrity_tail: usize,
        flags: u8,
    ) -> Result<u16> {
        let sequence = self.next_sequence();
        let mut request = message::request_header(function, sequence, self.session_id, flags);
        let mut integrity = Vec::new();
        let read = reads(function);
        if self.with_integrity_id {
            let id = if read {
                self.integrity_id_read
            } else {
                self.integrity_id_write
            };
            crate::vlq::put_u32(&mut integrity, id);
        }
        if !integrity.is_empty() && payload.len() >= integrity_tail {
            let split = payload.len() - integrity_tail;
            request.extend_from_slice(&payload[..split]);
            request.extend_from_slice(&integrity);
            request.extend_from_slice(&payload[split..]);
        } else {
            request.extend_from_slice(&integrity);
            request.extend_from_slice(payload);
        }
        let frame = match &self.session_key {
            Some(key) => keyed::seal_v3(&key.key, &request),
            None => message::encode_frame(self.protocol_version, &request),
        };
        self.send_frame(&frame)?;
        if self.with_integrity_id {
            if read {
                self.integrity_id_read = self.integrity_id_read.wrapping_add(1);
            } else {
                self.integrity_id_write = self.integrity_id_write.wrapping_add(1);
            }
        }
        Ok(sequence)
    }

    /// The session id.
    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    /// The subscription container the PLC created with the session.
    pub fn subscription_container_id(&self) -> u32 {
        self.subscription_container_id
    }

    /// The frame version of the session's data requests.
    pub fn protocol_version(&self) -> u8 {
        self.protocol_version
    }

    /// Whether the session runs over TLS.
    pub fn tls_active(&self) -> bool {
        #[cfg(feature = "tls")]
        return self.tls.is_some();
        #[cfg(not(feature = "tls"))]
        false
    }

    /// The SHA-256 of the PLC's TLS certificate, to pin it.
    #[cfg(feature = "tls")]
    pub fn peer_certificate_sha256(&self) -> Option<[u8; 32]> {
        self.tls.as_ref()?.peer_certificate_sha256()
    }

    /// The protection level the PLC reported last.
    pub fn protection_level(&self) -> Option<u32> {
        self.protection_level
    }

    /// The device string of the ServerSessionVersion (`1;6ES7 512-1CK01-0AB0;V2.9`).
    pub fn device_string(&self) -> Option<String> {
        legitimation::session_version_string(self.server_session_version.as_deref()?)
    }

    /// Whether the session is open.
    pub fn is_connected(&self) -> bool {
        self.connected
    }

    /// Takes the next queued notification (the message from its opcode).
    pub fn take_notification(&mut self) -> Option<Vec<u8>> {
        self.notifications.pop_front()
    }

    /// Reads the session's effective protection level (see [`access_level`]).
    pub fn read_protection_level(&mut self) -> Result<u32> {
        let payload =
            message::get_var_substreamed_payload(self.session_id, ids::EFFECTIVE_PROTECTION_LEVEL);
        let reply = self.request(function::GET_VAR_SUBSTREAMED, &payload, 4)?;
        let level = legitimation::decode_protection_level(&reply).map_err(|e| match e {
            crate::DecodeError::Remote(value) => Error::ReturnValue {
                what: "protection level read",
                value,
            },
            other => Error::Decode(other),
        })?;
        self.protection_level = Some(level);
        Ok(level)
    }

    /// Legitimates with a password (and, for a UMAC login, a user name) over TLS. Does
    /// nothing when the PLC already grants full access.
    pub fn authenticate(&mut self, password: &str, username: &str) -> Result<()> {
        if self.session_key.is_some() {
            if !username.is_empty() {
                return Err(Error::Argument(
                    "a V1 SessionKey session has no user names".into(),
                ));
            }
            self.legitimate_v1(password)?;
            self.protection_level = self.read_protection_level().ok();
            return Ok(());
        }
        if !self.tls_active() {
            return Err(Error::Tls("legitimation requires TLS".into()));
        }
        let Some(level_before) = self.protection_level else {
            return Err(Error::Protocol(
                "the PLC does not report a protection level, so legitimation cannot be verified"
                    .into(),
            ));
        };
        if level_before <= access_level::FULL_ACCESS || password.is_empty() {
            return Ok(());
        }
        let mode = self
            .server_session_version
            .as_deref()
            .and_then(legitimation::mode_of_session_version)
            .ok_or_else(|| {
                Error::Protocol("the PLC firmware does not support legitimation".into())
            })?;
        if !username.is_empty() && mode == LegitimationMode::Legacy {
            return Err(Error::Argument(
                "the PLC supports only the legacy legitimation, which has no user name".into(),
            ));
        }
        let payload =
            message::get_var_substreamed_payload(self.session_id, ids::SERVER_SESSION_REQUEST);
        let reply = self.request(function::GET_VAR_SUBSTREAMED, &payload, 4)?;
        let challenge = legitimation::decode_challenge(&reply).map_err(Error::Decode)?;
        let (address, value) = match mode {
            LegitimationMode::Legacy => {
                if challenge.len() != 20 {
                    return Err(Error::Protocol(format!(
                        "unexpected legacy challenge length {}",
                        challenge.len()
                    )));
                }
                let response = crate::crypto::legacy_response(password, &challenge);
                let mut value = vec![0x10, datatype::USINT];
                crate::vlq::put_u32(&mut value, response.len() as u32);
                value.extend_from_slice(&response);
                (ids::SERVER_SESSION_RESPONSE, value)
            }
            LegitimationMode::New => {
                let secret = self.oms_secret.ok_or_else(|| {
                    Error::Tls("the new legitimation needs the TLS 1.3 OMS exporter secret".into())
                })?;
                if challenge.len() < 16 {
                    return Err(Error::Protocol(format!(
                        "unexpected new-mode challenge length {}",
                        challenge.len()
                    )));
                }
                let response = crate::crypto::new_response(password, username, &challenge, &secret);
                // The PLC rolls the key after every attempt.
                self.oms_secret = Some(crate::crypto::sha256(&secret));
                let mut value = vec![0x00, datatype::BLOB, 0x00];
                crate::vlq::put_u32(&mut value, response.len() as u32);
                value.extend_from_slice(&response);
                (ids::LEGITIMATE, value)
            }
        };
        let payload = message::set_variable_payload(self.session_id, address, &value);
        let reply = self.request(function::SET_VARIABLE, &payload, 4)?;
        if let Ok(rv) = message::return_value(&reply) {
            if crate::crypto::credentials_refused(rv) {
                return Err(Error::Authentication(format!(
                    "the PLC refused the password (return value 0x{rv:016X})"
                )));
            }
            if rv != 0 && rv & 0x8000_0000_0000_0000 != 0 {
                return Err(Error::ReturnValue {
                    what: "legitimation",
                    value: rv,
                });
            }
        }
        let level = self.read_protection_level()?;
        if level >= level_before {
            return Err(Error::Authentication(format!(
                "protection level unchanged at {level}: the password was refused"
            )));
        }
        Ok(())
    }

    fn plan<T>(
        &self,
        items: &[T],
        payload: impl Fn(&[T]) -> Vec<u8>,
    ) -> Result<Vec<(usize, usize)>> {
        let overhead = 4
            + 14
            + if self.with_integrity_id { 5 } else { 0 }
            + if self.session_key.is_some() { 33 } else { 0 }
            + 4;
        let fits = |chunk: &[T]| {
            (self.max_items_per_request == 0 || chunk.len() <= self.max_items_per_request)
                && (self.max_request_bytes == 0
                    || payload(chunk).len() + overhead <= self.max_request_bytes)
        };
        let mut chunks = Vec::new();
        let mut start = 0;
        while start < items.len() {
            if !fits(&items[start..start + 1]) {
                return Err(Error::Argument(format!(
                    "item {start} alone needs more than max_request_bytes={}",
                    self.max_request_bytes
                )));
            }
            let mut end = start + 1;
            while end < items.len() && fits(&items[start..end + 1]) {
                end += 1;
            }
            chunks.push((start, end));
            start = end;
        }
        Ok(chunks)
    }

    /// Reads several variables: one result per address, in order, its value or its PLC
    /// error. A batch over the request limits is split over several requests.
    pub fn read_multi(
        &mut self,
        addresses: &[ItemAddress],
    ) -> Result<Vec<std::result::Result<Value, u64>>> {
        let form = self.qualifier_form();
        let mut results = Vec::with_capacity(addresses.len());
        for (start, end) in self.plan(addresses, |chunk| message::read_payload(chunk, form))? {
            let chunk = &addresses[start..end];
            let reply = self.request(
                function::GET_MULTI_VARIABLES,
                &message::read_payload(chunk, form),
                4,
            )?;
            let reply = message::decode_read_reply(&reply)?;
            results.extend(reply.results(chunk.len())?);
        }
        Ok(results)
    }

    /// Writes several variables: one result per item, `Ok` or its PLC error. Not atomic
    /// when split over several requests.
    pub fn write_multi(
        &mut self,
        items: &[(ItemAddress, Value)],
    ) -> Result<Vec<std::result::Result<(), u64>>> {
        let form = self.qualifier_form();
        let build = |chunk: &[(ItemAddress, Value)]| {
            let (a, v): (Vec<_>, Vec<_>) = chunk.iter().cloned().unzip();
            message::write_payload(&a, &v, form)
        };
        let mut results = Vec::with_capacity(items.len());
        for (start, end) in self.plan(items, build)? {
            let chunk = &items[start..end];
            let reply = self.request(function::SET_MULTI_VARIABLES, &build(chunk), 4)?;
            let reply = message::decode_write_reply(&reply)?;
            let mut chunk_results = vec![Ok(()); chunk.len()];
            for (n, code) in reply.errors {
                match chunk_results.get_mut((n as usize).wrapping_sub(1)) {
                    Some(slot) => *slot = Err(code),
                    None => {
                        return Err(Error::Protocol(format!(
                            "write reply names item {n} outside the request"
                        )))
                    }
                }
            }
            if reply.return_value != 0 && chunk_results.iter().all(|r| r.is_ok()) {
                return Err(Error::ReturnValue {
                    what: "write",
                    value: reply.return_value,
                });
            }
            results.extend(chunk_results);
        }
        Ok(results)
    }

    fn bytes_of(value: Value) -> Result<Vec<u8>> {
        match value {
            Value::Scalar(PValue::Blob { data, .. } | PValue::TypedBlob { data, .. }) => Ok(data),
            Value::Array { elements, .. } => Ok(elements),
            other => Ok(other.raw_bytes()),
        }
    }

    /// Reads `size` bytes at `start` of data block `db`.
    pub fn db_read(&mut self, db: u16, start: u32, size: u32) -> Result<Vec<u8>> {
        self.read_bytes(ItemAddress::db(db, start, size))
    }

    /// Reads several data-block ranges; each result is the bytes or the PLC error.
    pub fn db_read_multi(
        &mut self,
        ranges: &[DbRange],
    ) -> Result<Vec<std::result::Result<Vec<u8>, u64>>> {
        let addresses: Vec<_> = ranges
            .iter()
            .map(|r| ItemAddress::db(r.db, r.start, r.size))
            .collect();
        self.read_multi(&addresses)?
            .into_iter()
            .map(|r| match r {
                Ok(v) => Self::bytes_of(v).map(Ok),
                Err(code) => Ok(Err(code)),
            })
            .collect()
    }

    /// Writes bytes at `start` of data block `db`.
    pub fn db_write(&mut self, db: u16, start: u32, data: &[u8]) -> Result<()> {
        self.write_bytes(ItemAddress::db(db, start, data.len() as u32), data)
    }

    /// Writes several data-block ranges; each result is `Ok` or the PLC error.
    pub fn db_write_multi(
        &mut self,
        items: &[(u16, u32, Vec<u8>)],
    ) -> Result<Vec<std::result::Result<(), u64>>> {
        let items: Vec<_> = items
            .iter()
            .map(|(db, start, data)| {
                (
                    ItemAddress::db(*db, *start, data.len() as u32),
                    Value::Scalar(PValue::Blob {
                        root: 0,
                        data: data.clone(),
                    }),
                )
            })
            .collect();
        self.write_multi(&items)
    }

    /// Reads `size` bytes of the inputs (I), outputs (Q) or markers (M): access area
    /// [`ids::NATIVE_THE_I_AREA`], [`ids::NATIVE_THE_Q_AREA`] or [`ids::NATIVE_THE_M_AREA`].
    pub fn area_read(&mut self, area: u32, start: u32, size: u32) -> Result<Vec<u8>> {
        self.read_bytes(ItemAddress::area(area, start, size))
    }

    /// Writes bytes to the inputs, outputs or markers.
    pub fn area_write(&mut self, area: u32, start: u32, data: &[u8]) -> Result<()> {
        self.write_bytes(ItemAddress::area(area, start, data.len() as u32), data)
    }

    fn read_bytes(&mut self, address: ItemAddress) -> Result<Vec<u8>> {
        match self.read_multi(&[address])?.pop() {
            Some(Ok(value)) => Self::bytes_of(value),
            Some(Err(code)) => Err(Error::Item(code)),
            None => Err(Error::Protocol("read returned no result".into())),
        }
    }

    fn write_bytes(&mut self, address: ItemAddress, data: &[u8]) -> Result<()> {
        let value = Value::Scalar(PValue::Blob {
            root: 0,
            data: data.to_vec(),
        });
        match self.write_multi(&[(address, value)])?.pop() {
            Some(Ok(())) => Ok(()),
            Some(Err(code)) => Err(Error::Item(code)),
            None => Err(Error::Protocol("write returned no result".into())),
        }
    }

    /// Reads one variable by its access area and LID path, the way to reach members of
    /// an optimized data block.
    pub fn read_symbolic(&mut self, access_area: u32, lids: &[u32]) -> Result<Value> {
        match self
            .read_multi(&[ItemAddress::symbolic(access_area, lids.to_vec())])?
            .pop()
        {
            Some(Ok(value)) => Ok(value),
            Some(Err(code)) => Err(Error::Item(code)),
            None => Err(Error::Protocol("read returned no result".into())),
        }
    }

    /// Writes one variable by its access area and LID path. The value's datatype must
    /// be the variable's.
    pub fn write_symbolic(&mut self, access_area: u32, lids: &[u32], value: Value) -> Result<()> {
        match self
            .write_multi(&[(ItemAddress::symbolic(access_area, lids.to_vec()), value)])?
            .pop()
        {
            Some(Ok(())) => Ok(()),
            Some(Err(code)) => Err(Error::Item(code)),
            None => Err(Error::Protocol("write returned no result".into())),
        }
    }

    /// EXPLOREs an object for the given attributes of its children (all when empty) and
    /// returns the object trees of the reply.
    pub fn explore(&mut self, explore_id: u32, attributes: &[u32]) -> Result<Vec<Vec<Item>>> {
        let reply = self.request(
            function::EXPLORE,
            &message::explore_payload(explore_id, attributes),
            5,
        )?;
        message::explore_trees(&reply).map_err(|e| match e {
            crate::DecodeError::Remote(value) => Error::ReturnValue {
                what: "EXPLORE",
                value,
            },
            other => Error::Decode(other),
        })
    }

    /// The data blocks of the PLC program.
    pub fn list_datablocks(&mut self) -> Result<Vec<DataBlock>> {
        let trees = self.explore(
            ids::THE_PLC_PROGRAM,
            &[ids::OBJECT_VARIABLE_TYPE_NAME, ids::BLOCK_NUMBER],
        )?;
        let mut out = Vec::new();
        for items in &trees {
            collect_datablocks(items, &mut out);
        }
        Ok(out)
    }

    /// The type objects of the type-information container: relation id, vartypes and
    /// names of their members.
    pub fn type_information(&mut self) -> Result<Vec<TypeObject>> {
        let trees = self.explore(ids::TYPE_INFO_CONTAINER, &[])?;
        let mut out = Vec::new();
        for items in &trees {
            collect_type_objects(items, &mut out);
        }
        Ok(out)
    }

    /// Closes the session (DeleteObject) and the connection.
    pub fn disconnect(&mut self) {
        if self.connected && self.session_id != 0 {
            let sequence = self.next_sequence();
            let mut request =
                message::request_header(function::DELETE_OBJECT, sequence, self.session_id, 0x34);
            request.extend_from_slice(&[0, 0, 0, 0]);
            let frame = message::encode_frame(self.protocol_version, &request);
            if self.send_frame(&frame).is_ok() {
                let _ = self.iso.set_timeout(Duration::from_millis(500));
                let _ = self.receive_reply(function::DELETE_OBJECT, sequence);
            }
        }
        self.connected = false;
        self.iso.close();
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if self.connected {
            self.disconnect();
        }
    }
}

/// A type object of the type-information container.
#[derive(Debug, Clone, PartialEq)]
pub struct TypeObject {
    pub relation_id: u32,
    pub vartypes: Vec<VartypeElement>,
    pub names: Vec<String>,
}

fn name_text(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

/// A block name: UTF-16BE when it contains a zero byte (the emulator), one byte per
/// character otherwise (an S7-1500), as s7commplus decides.
fn block_name(raw: &[u8]) -> String {
    let text = if raw.contains(&0) {
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|p| u16::from_be_bytes([p[0], p[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        raw.iter().map(|&b| char::from(b)).collect()
    };
    text.trim_end_matches('\0').to_string()
}

fn collect_datablocks(items: &[Item], out: &mut Vec<DataBlock>) {
    // (depth of the block, relation id, name, number)
    let mut current: Option<(usize, u32, String, u32)> = None;
    let mut depth = 0usize;
    for item in items {
        match item {
            Item::ObjectStart {
                relation_id,
                class_id,
                ..
            } => {
                depth += 1;
                if *class_id == ids::DB_CLASS && current.is_none() {
                    current = Some((depth, *relation_id, String::new(), 0));
                }
            }
            Item::Attribute(id, Value::Scalar(value)) => {
                if let Some((level, _, name, number)) = &mut current {
                    if *level == depth {
                        match (*id, value) {
                            (ids::OBJECT_VARIABLE_TYPE_NAME, PValue::WString(text)) => {
                                *name = block_name(text)
                            }
                            (ids::BLOCK_NUMBER, PValue::UDInt(n)) => *number = *n,
                            // a CPU 1512SP F-1 PN FW V2.6 sends the number as a UINT
                            (ids::BLOCK_NUMBER, PValue::UInt(n)) => *number = u32::from(*n),
                            _ => {}
                        }
                    }
                }
            }
            Item::ObjectEnd => {
                if let Some((level, relation_id, name, number)) = current.take() {
                    if level == depth {
                        out.push(DataBlock {
                            relation_id,
                            name,
                            number,
                        });
                    } else {
                        current = Some((level, relation_id, name, number));
                    }
                }
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
}

fn collect_type_objects(items: &[Item], out: &mut Vec<TypeObject>) {
    let mut stack: Vec<TypeObject> = Vec::new();
    for item in items {
        match item {
            Item::ObjectStart { relation_id, .. } => stack.push(TypeObject {
                relation_id: *relation_id,
                vartypes: Vec::new(),
                names: Vec::new(),
            }),
            Item::Vartypes(list) => {
                if let Some(top) = stack.last_mut() {
                    top.vartypes = list.elements().cloned().collect();
                }
            }
            Item::Varnames(list) => {
                if let Some(top) = stack.last_mut() {
                    top.names = list.elements().map(|n| name_text(n)).collect();
                }
            }
            Item::ObjectEnd => {
                if let Some(top) = stack.pop() {
                    if !top.vartypes.is_empty() {
                        out.push(top);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Operating state, clock and identification.
impl Client {
    /// The CPU's operating state.
    pub fn get_cpu_state(&mut self) -> Result<CpuState> {
        let reply = self.request(function::EXPLORE, &device::cpu_state_payload(), 5)?;
        Ok(device::cpu_state_from_explore(&reply)?)
    }

    /// Sends an operating-state request and returns the PLC's return value without
    /// checking it or waiting for the state. Only STOP and RUN are confirmed on PLCs.
    ///
    /// This stops or starts the PLC program: use it only where that is safe.
    pub fn request_operating_state(&mut self, state: OperatingStateRequest) -> Result<u64> {
        let reply = self.request(
            function::SET_VARIABLE,
            &device::operating_state_payload(state),
            4,
        )?;
        Ok(message::return_value(&reply)?)
    }

    /// Puts the CPU in STOP or RUN and, with a `timeout`, waits until it reports that
    /// state. A PLC that reported no state before the request is not waited for.
    ///
    /// This stops or starts the PLC program: use it only where that is safe.
    pub fn set_plc_operating_state(
        &mut self,
        state: OperatingStateRequest,
        timeout: Option<Duration>,
    ) -> Result<()> {
        let target = match state {
            OperatingStateRequest::Stop => CpuState::Stop,
            OperatingStateRequest::Run => CpuState::Run,
            _ => {
                return Err(Error::Argument(format!(
                    "{state:?} has not been validated on a PLC; only Stop and Run are"
                )))
            }
        };
        let reports_state = timeout.is_some() && self.get_cpu_state()? != CpuState::Unknown;
        let value = self.request_operating_state(state)?;
        if value != 0 {
            return Err(Error::ReturnValue {
                what: "operating-state request",
                value,
            });
        }
        let Some(timeout) = timeout else {
            return Ok(());
        };
        let deadline = Instant::now() + timeout;
        loop {
            let reached = self.get_cpu_state()?;
            if reached == target || (reached == CpuState::Unknown && !reports_state) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// The PLC clock in nanoseconds since 1970 UTC.
    pub fn get_plc_time_ns(&mut self) -> Result<u64> {
        let reply = self.request(
            function::GET_VAR_SUBSTREAMED,
            &device::clock_read_payload(),
            4,
        )?;
        match device::clock_from_reply(&reply) {
            Err(crate::DecodeError::Remote(value)) => Err(Error::ReturnValue {
                what: "read of the PLC time",
                value,
            }),
            other => Ok(other?),
        }
    }

    /// The PLC clock (UTC).
    pub fn get_plc_time(&mut self) -> Result<SystemTime> {
        Ok(UNIX_EPOCH + Duration::from_nanos(self.get_plc_time_ns()?))
    }

    /// Sets the PLC clock, in nanoseconds since 1970 UTC.
    pub fn set_plc_time_ns(&mut self, nanoseconds: u64) -> Result<()> {
        let reply = self.request(
            function::SET_VARIABLE,
            &device::clock_write_payload(nanoseconds),
            4,
        )?;
        match message::return_value(&reply)? {
            0 => Ok(()),
            value => Err(Error::ReturnValue {
                what: "write of the PLC time",
                value,
            }),
        }
    }

    /// Sets the PLC clock.
    pub fn set_plc_time(&mut self, time: SystemTime) -> Result<()> {
        let since = time
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Argument("the PLC time must be from 1970 on".into()))?;
        let ns = u64::try_from(since.as_nanos())
            .map_err(|_| Error::Argument("the PLC time is too far ahead".into()))?;
        self.set_plc_time_ns(ns)
    }

    /// The CPU's I&M records and module name; a read the PLC refuses leaves its
    /// fields `None`.
    pub fn read_identification(&mut self) -> Result<PlcIdentification> {
        let mut identification = PlcIdentification::default();
        for (key, payload) in device::identification_reads() {
            let reply = self.request(function::GET_VAR_SUBSTREAMED, &payload, 4)?;
            device::add_identification_reply(&mut identification, key, &reply)?;
        }
        Ok(identification)
    }
}

fn argument(e: subscription::InvalidArgument) -> Error {
    Error::Argument(e.0.into())
}

/// Subscriptions and alarms.
impl Client {
    fn message_waiting(&mut self) -> Result<bool> {
        if matches!(message::assemble(&self.stream)?, Assembled::Complete { .. }) {
            return Ok(true);
        }
        #[cfg(feature = "tls")]
        if let Some(tls) = &mut self.tls {
            if tls.has_plaintext() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Receives the next notification message (from its opcode) within `timeout`:
    /// queued ones first. [`Error::Timeout`] when none came; the session stays usable
    /// unless a frame was cut off part-way.
    pub fn receive_notification(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        if let Some(n) = self.notifications.pop_front() {
            return Ok(n);
        }
        if !self.connected {
            return Err(Error::NotConnected);
        }
        let deadline = Instant::now() + timeout;
        let mut events = 0;
        loop {
            if self.stream.is_empty() && !self.message_waiting()? {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() || !self.iso.wait_readable(left, self.request_timeout)? {
                    return Err(Error::Timeout);
                }
            }
            let (frame_version, data) = self.receive_message()?;
            let Some(data) = self.application_data(frame_version, data, &mut events)? else {
                continue;
            };
            if data.first() == Some(&message::opcode::NOTIFICATION) {
                return Ok(data);
            }
            // A late reply to an earlier request: nothing waits for it any more.
        }
    }

    /// Request frame bytes beyond the payload: frame header and trailer, request
    /// header, and the longest IntegrityId when the session sends one.
    fn frame_overhead(&self) -> usize {
        4 + 14 + if self.with_integrity_id { 5 } else { 0 } + 4
    }

    /// Creates a data subscription; the PLC sends the items' values now and on each
    /// change. Returns the subscription id. The request must fit
    /// `max_request_bytes`; [`Client::create_subscriptions`] splits larger sets.
    pub fn create_subscription(
        &mut self,
        items: &[SubscriptionItem],
        settings: SubscriptionSettings,
    ) -> Result<u32> {
        if self.subscription_container_id == 0 {
            return Err(Error::Protocol(
                "the PLC did not provide a subscription container".into(),
            ));
        }
        let items = subscription::number_items(items).map_err(argument)?;
        let (payload, tail) = subscription::subscription_request(
            self.subscription_container_id,
            &items,
            settings.cycle_ms,
            settings.credit_limit,
            self.change_counter,
            self.relation_id,
        )
        .map_err(argument)?;
        let frame = payload.len() + self.frame_overhead();
        if self.max_request_bytes > 0 && frame > self.max_request_bytes {
            return Err(Error::Argument(format!(
                "subscription request is {frame} bytes, over max_request_bytes={}; use create_subscriptions",
                self.max_request_bytes
            )));
        }
        let reply = self.request(function::CREATE_OBJECT, &payload, tail)?;
        let (return_value, object_ids) = subscription::created_objects(&reply)?;
        let Some(&id) = object_ids.first().filter(|_| return_value == 0) else {
            return Err(Error::ReturnValue {
                what: "subscription creation",
                value: return_value,
            });
        };
        let change_counter = self.change_counter;
        self.change_counter = self.change_counter % 0xff + 1;
        self.relation_id = self.relation_id.wrapping_add(1);
        self.subscriptions
            .register(id, items, change_counter, settings);
        Ok(id)
    }

    /// Creates as many subscriptions as `items` needs to fit `max_request_bytes`, in
    /// order, with the same settings. Items without a reference id get their 1-based
    /// position in `items`.
    pub fn create_subscriptions(
        &mut self,
        items: &[SubscriptionItem],
        settings: SubscriptionSettings,
    ) -> Result<Vec<u32>> {
        let groups = subscription::plan_groups(
            self.subscription_container_id,
            items,
            settings.cycle_ms,
            settings.credit_limit,
            self.max_request_bytes,
            self.frame_overhead(),
        )
        .map_err(argument)?;
        let mut created = Vec::new();
        for group in groups {
            created.push(self.create_subscription(&group, settings)?);
        }
        Ok(created)
    }

    /// Deletes one data subscription; the others keep delivering.
    pub fn delete_subscription(&mut self, subscription_id: u32) -> Result<()> {
        if !self.subscriptions.contains(subscription_id) {
            return Err(Error::Argument(format!(
                "unknown subscription {subscription_id:#x}"
            )));
        }
        let payload = subscription::delete_object_payload(subscription_id, self.qualifier_form());
        self.request(function::DELETE_OBJECT, &payload, 4)?;
        self.subscriptions.unregister(subscription_id);
        Ok(())
    }

    /// Replenishes a subscription's credits; the PLC does not answer.
    fn send_credit(&mut self, subscription_id: u32, credit_limit: u8) -> Result<()> {
        let payload = subscription::credit_payload(subscription_id, credit_limit);
        self.send_request(function::SET_VARIABLE, &payload, 4, 0x74)?;
        Ok(())
    }

    /// Routes a data notification; sends a credit update when one is due.
    fn route(&mut self, message: &[u8]) -> Result<()> {
        let Ok(notification) = parse_notification(message) else {
            return Ok(()); // not a data notification this client can read
        };
        let (matched, credit) = self
            .subscriptions
            .route(SubscriptionNotification::from(&notification));
        if let (true, Some(limit)) = (matched, credit) {
            self.send_credit(notification.subscription_id, limit)?;
        }
        Ok(())
    }

    /// Waits up to `timeout` for a data notification of `subscription_id` (any data
    /// subscription when `None`). Alarm notifications met meanwhile stay queued for
    /// [`Client::receive_alarm_notification`].
    pub fn receive_subscription_notification(
        &mut self,
        subscription_id: Option<u32>,
        timeout: Duration,
    ) -> Result<SubscriptionNotification> {
        let deadline = Instant::now() + timeout;
        if let Some(id) = subscription_id {
            if let Some(n) = self.subscriptions.pop(id) {
                return Ok(n);
            }
        } else {
            for id in self.subscriptions.ids() {
                if let Some(n) = self.subscriptions.pop(id) {
                    return Ok(n);
                }
            }
        }
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let message = self.receive_notification(left)?;
            let Some(id) = subscription::notification_subscription_id(&message) else {
                continue;
            };
            if self.alarm_subscriptions.contains(&id) {
                if self.alarm_frames.len() == 256 {
                    self.alarm_frames.pop_front();
                }
                self.alarm_frames.push_back(message);
                continue;
            }
            if self.retired_alarm_subscriptions.contains(&id) && !self.subscriptions.contains(id) {
                continue;
            }
            self.route(&message)?;
            if let Some(n) = self.subscriptions.pop(subscription_id.unwrap_or(id)) {
                return Ok(n);
            }
        }
    }

    /// Queue and sequence-gap counters of a data subscription.
    pub fn subscription_diagnostics(
        &self,
        subscription_id: u32,
    ) -> Option<SubscriptionDiagnostics> {
        self.subscriptions.diagnostics(subscription_id)
    }

    /// The live data subscriptions.
    pub fn subscription_ids(&self) -> Vec<u32> {
        self.subscriptions.ids()
    }

    /// Whether an alarm subscription may carry the domain filter and texts: an
    /// S7-1200 refuses them.
    pub fn alarm_texts_and_domain_filter(&self) -> bool {
        !self
            .device_string()
            .is_some_and(|d| subscription::is_s7_1200(&d))
    }

    /// Subscribes to alarm events. `languages` are Windows LCIDs of the texts to send
    /// (all when `None`), `domains` the alarm domains (all when `None`); both must be
    /// `None` on an S7-1200.
    pub fn create_alarm_subscription(
        &mut self,
        languages: Option<&[u32]>,
        domains: Option<&[u16]>,
        credit_limit: i16,
    ) -> Result<u32> {
        if self.subscription_container_id == 0 {
            return Err(Error::Protocol(
                "the PLC did not provide a subscription container".into(),
            ));
        }
        let payload = crate::alarm::alarm_subscription_request(
            self.subscription_container_id,
            languages,
            domains,
            credit_limit,
            self.alarm_texts_and_domain_filter(),
        )
        .map_err(argument)?;
        let tail = payload.len() - 11;
        let reply = self.request(function::CREATE_OBJECT, &payload, tail)?;
        let (return_value, object_ids) = subscription::created_objects(&reply)?;
        let Some(&id) = object_ids.first().filter(|_| return_value == 0) else {
            return Err(Error::ReturnValue {
                what: "alarm subscription",
                value: return_value,
            });
        };
        self.alarm_subscriptions.insert(id);
        self.retired_alarm_subscriptions.remove(&id);
        Ok(id)
    }

    /// Deletes an alarm subscription; its queued notifications are dropped.
    pub fn delete_alarm_subscription(&mut self, subscription_id: u32) -> Result<()> {
        if !self.alarm_subscriptions.contains(&subscription_id) {
            return Err(Error::Argument(format!(
                "unknown alarm subscription {subscription_id:#x}"
            )));
        }
        let payload = subscription::delete_object_payload(subscription_id, self.qualifier_form());
        self.request(function::DELETE_OBJECT, &payload, 4)?;
        self.alarm_subscriptions.remove(&subscription_id);
        self.retired_alarm_subscriptions.insert(subscription_id);
        self.alarm_frames
            .retain(|m| subscription::notification_subscription_id(m) != Some(subscription_id));
        Ok(())
    }

    /// Waits up to `timeout` for an alarm notification. Data notifications met
    /// meanwhile go to their subscriptions' queues.
    pub fn receive_alarm_notification(
        &mut self,
        timeout: Duration,
    ) -> Result<crate::alarm::AlarmNotification> {
        let deadline = Instant::now() + timeout;
        loop {
            let message = match self.alarm_frames.pop_front() {
                Some(m) => m,
                None => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    self.receive_notification(left)?
                }
            };
            let id = subscription::notification_subscription_id(&message);
            if let Some(id) = id {
                if self.subscriptions.contains(id) {
                    self.route(&message)?;
                    continue;
                }
                if self.retired_alarm_subscriptions.contains(&id) {
                    continue;
                }
            }
            return Ok(crate::alarm::decode(&mut Cursor::new(&message))?);
        }
    }

    /// Reads the PLC's active alarms; `languages` keeps only those texts.
    pub fn read_alarms(&mut self, languages: Option<&[u32]>) -> Result<Vec<crate::alarm::Alarm>> {
        let reply = self.request(function::EXPLORE, &crate::alarm::alarm_explore_payload(), 5)?;
        Ok(crate::alarm::alarms_from_explore(&reply, languages)?)
    }
}

/// Parses a notification message (from its opcode) as a data-change notification.
pub fn parse_notification(message: &[u8]) -> Result<crate::notification::Notification> {
    Ok(crate::notification::decode(&mut Cursor::new(message))?)
}
