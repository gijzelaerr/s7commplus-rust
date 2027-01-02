//! The S7CommPlus client: session setup (plain V1, or V2/V3 over TLS), password
//! legitimation, data-block and area reads and writes, symbolic access and browsing.
//!
//! The order of the handshake and the request layouts follow s7commplus
//! (`connection.py`, `_session_core.py`, `_handshake.py`, `client.py`) and
//! s7commplus-lean (`Session.lean`, `Client.lean`, `TlsLegitimation.lean`).

mod program_ops;

use crate::block_properties::{self, BlockProperties};
use crate::browse::{self, VarInfo};
use crate::catalog::{SymbolCatalog, SymbolicTag};
use crate::cursor::Cursor;
use crate::device::{self, CpuState, OperatingStateRequest, PlcIdentification};
use crate::error::{Detail, Error, Result};
use crate::keyed::{self, FragmentVerifier, LegitimationOutcome, SessionKey};
use crate::legitimation::{self, LegitimationMode};
use crate::message::{
    self, Assembled, Incoming, ItemAddress, QualifierForm, function, ids, version,
};
use crate::program::{self, BlockType, ProgramObject};
use crate::pvalue::{PValue, datatype};
use crate::session_key::plcsim::{PlcsimDraws, PlcsimLegitimationDraws};
use crate::session_key::{self, BlobDraws, KeyFamily, LegitimationDraws};
use crate::subscription::{
    self, Registry, SubscriptionDiagnostics, SubscriptionItem, SubscriptionNotification,
    SubscriptionSettings,
};
use crate::transport::{IsoConnection, REMOTE_TSAP};
use crate::tree::{Item, Value};
use crate::values::{self, TagValue};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(feature = "tls")]
use crate::tls::{TlsChannel, TlsOptions};

/// How to connect.
///
/// ```
/// use s7commplus::ConnectOptions;
/// use std::time::Duration;
///
/// let options = ConnectOptions::new()
///     .timeout(Duration::from_secs(2))
///     .auto_reconnect(true);
/// ```
#[derive(Clone)]
#[non_exhaustive]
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
    /// For tests against an emulator that holds a fixed session key: use this key in the
    /// SessionKey blob instead of a random one (key2 on real PLCs, key1 on PLCSIM). Never set it with a real PLC.
    #[doc(hidden)]
    pub test_key2: Option<[u8; 24]>,
    /// Renew the session key of a V1 SessionKey session when it is this old, before the
    /// next request: TIA Portal renews every 30 minutes and the PLC ends a session whose
    /// key expires. `None` never renews.
    pub session_key_renewal: Option<Duration>,
    /// The called TSAP: `SIMATIC-ROOT-HMI` (default), `SIMATIC-ROOT-ES` or similar.
    pub remote_tsap: Vec<u8>,
    /// The ServerSession.Role to ask the PLC for. `None` (default) sends none. 2 is what an
    /// HMI sends; 1 is what TIA Portal sends, and with it an S7-1200 was reported to
    /// refuse the client while TIA Portal is online.
    pub session_role: Option<u32>,
    /// Most items one multi-item read or write request carries (0: no limit).
    pub max_items_per_request: usize,
    /// Largest request frame a multi-item read or write sends (0: no limit).
    pub max_request_bytes: usize,
    /// How many of the requests a large read is split into may be on their way at once
    /// (8). 1 waits for each reply before the next request, as writes always do.
    pub max_parallel: usize,
    /// Whether a read that finds the connection lost reconnects and runs once more
    /// ([`Client::set_auto_reconnect`]).
    pub auto_reconnect: bool,
}

impl ConnectOptions {
    /// The default options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`port`](Self::port).
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Sets [`timeout`](Self::timeout), for connecting.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets [`request_timeout`](Self::request_timeout), for each reply.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Runs the session over TLS ([`tls`](Self::tls)).
    #[cfg(feature = "tls")]
    pub fn tls(mut self, options: TlsOptions) -> Self {
        self.tls = Some(options);
        self
    }

    /// Sets [`password`](Self::password).
    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Sets [`username`](Self::username), for a UMAC login.
    pub fn username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }

    /// Sets [`session_key_fingerprint`](Self::session_key_fingerprint).
    pub fn session_key_fingerprint(mut self, fingerprint: impl Into<String>) -> Self {
        self.session_key_fingerprint = Some(fingerprint.into());
        self
    }

    /// Sets [`session_key_renewal`](Self::session_key_renewal); `None` never renews.
    pub fn session_key_renewal(mut self, age: impl Into<Option<Duration>>) -> Self {
        self.session_key_renewal = age.into();
        self
    }

    /// Sets [`remote_tsap`](Self::remote_tsap).
    pub fn remote_tsap(mut self, tsap: impl Into<Vec<u8>>) -> Self {
        self.remote_tsap = tsap.into();
        self
    }

    /// Sets [`session_role`](Self::session_role).
    pub fn session_role(mut self, role: u32) -> Self {
        self.session_role = Some(role);
        self
    }

    /// Sets [`max_items_per_request`](Self::max_items_per_request) (0: no limit).
    pub fn max_items_per_request(mut self, items: usize) -> Self {
        self.max_items_per_request = items;
        self
    }

    /// Sets [`max_request_bytes`](Self::max_request_bytes) (0: no limit).
    pub fn max_request_bytes(mut self, bytes: usize) -> Self {
        self.max_request_bytes = bytes;
        self
    }

    /// Sets [`max_parallel`](Self::max_parallel).
    pub fn max_parallel(mut self, requests: usize) -> Self {
        self.max_parallel = requests;
        self
    }

    /// Sets [`auto_reconnect`](Self::auto_reconnect).
    pub fn auto_reconnect(mut self, enabled: bool) -> Self {
        self.auto_reconnect = enabled;
        self
    }
}

/// Leaves out the password, which would otherwise end up in logs.
impl std::fmt::Debug for ConnectOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut out = f.debug_struct("ConnectOptions");
        out.field("port", &self.port)
            .field("timeout", &self.timeout)
            .field("request_timeout", &self.request_timeout);
        #[cfg(feature = "tls")]
        out.field("tls", &self.tls);
        out.field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("username", &self.username)
            .field("session_key_fingerprint", &self.session_key_fingerprint)
            .field("session_key_renewal", &self.session_key_renewal)
            .field("remote_tsap", &self.remote_tsap)
            .field("session_role", &self.session_role)
            .field("max_items_per_request", &self.max_items_per_request)
            .field("max_request_bytes", &self.max_request_bytes)
            .field("max_parallel", &self.max_parallel)
            .field("auto_reconnect", &self.auto_reconnect)
            .finish_non_exhaustive()
    }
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
            session_role: None,
            max_items_per_request: 50,
            max_request_bytes: 900,
            max_parallel: 8,
            auto_reconnect: false,
        }
    }
}

/// A function called with every notification routed to a data subscription.
pub type SubscriptionCallback = Box<dyn FnMut(&SubscriptionNotification) + Send>;

/// The least time between two automatic reconnects.
const AUTO_RECONNECT_MIN_INTERVAL: Duration = Duration::from_secs(1);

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

pub use crate::program::BlockRef;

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
    /// ServerSession.Role and .Roles of the CreateObject reply.
    session_role: Option<u32>,
    session_roles: Option<u32>,
    protection_level: Option<u32>,
    oms_secret: Option<[u8; 32]>,
    /// The session key of a V1 SessionKey session: every frame is then a sealed V3 frame.
    session_key: Option<SessionKey>,
    /// When the session key was installed, for its renewal.
    session_key_since: Instant,
    session_key_renewal: Option<Duration>,
    test_key2: Option<[u8; 24]>,
    /// The key inside the SecurityKey blob signs the V3 frames, not the one derived from it:
    /// on an S7-1200 that names no public key. A CPU 1215C (6ES7 215-1HG40-0XB0) on FW V4.0
    /// resets the connection on the derived key (gijzelaerr/s7commplus-python#335); the only
    /// CPU seen to do so.
    blob_key_signs: bool,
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
    /// The job and the subscription reference of each block watch.
    block_watches: BTreeMap<u32, (u32, u32)>,
    /// Reports of block watches met while waiting for another notification.
    watch_frames: VecDeque<Vec<u8>>,
    change_counter: u8,
    relation_id: u32,
    /// The browsed tags `read_tag` and the other name-based operations resolve in.
    tag_catalog: Option<SymbolCatalog>,
    /// The data-block list (name, number, RID) the catalog was browsed from.
    block_signature: Option<Vec<(String, u32, u32)>>,
    /// Modification time of each browsed data block's type info, where reported.
    type_info_times: BTreeMap<u32, Vec<u8>>,
    /// Type-info objects whose time the PLC does not answer a filtered EXPLORE for:
    /// checked by the data-block list only.
    type_info_unanswered: BTreeSet<u32>,
    /// The host and options of `connect`, for `reconnect`.
    host: String,
    options: ConnectOptions,
    /// Reconnects so far.
    generation: u64,
    /// Callbacks of data subscriptions, with the ids that remove them.
    subscription_callbacks: BTreeMap<u32, Vec<(u64, SubscriptionCallback)>>,
    next_callback_id: u64,
    auto_reconnect: bool,
    /// Set while an auto-reconnecting read runs, so a nested one does not retry too.
    retrying: bool,
    last_auto_reconnect: Option<Instant>,
    /// Set by [`Client::disconnect`]: an auto-reconnecting read then fails.
    closed: bool,
    /// Data subscriptions live when the previous session ended, for `resubscribe`.
    lost_subscriptions: Vec<LostSubscription>,
    /// Most items per multi-item request.
    pub max_items_per_request: usize,
    /// Largest multi-item request frame.
    pub max_request_bytes: usize,
    /// Most requests of one read on their way at once.
    pub max_parallel: usize,
    connected: bool,
}

/// The object-qualifier form of data requests (s7commplus `object_qualifier_version`):
/// the fixed-width V1 form on a plain V1 session, the VLQ form on V2/V3 and on a V1
/// SessionKey session. A CPU 1512SP F-1 PN FW V1.8.4 (key family 00) resets the
/// connection on a V1 SessionKey read with the fixed form and answers the VLQ one, as
/// s7commplus sends it; s7commplus found the same for writes and deletes on a CPU
/// 1512SP F-1 PN FW V2.6 and a CPU 1214C FW V4.2 (`_write_delete_qualifier_version`).
fn qualifier_form_for(protocol_version: u8, session_key: bool) -> QualifierForm {
    if protocol_version == version::V1 && !session_key {
        QualifierForm::Fixed
    } else {
        QualifierForm::Vlq
    }
}

/// A request's bytes inside its frame: the header, then the payload with the
/// IntegrityId (when the session sends one) before its last `integrity_tail` bytes.
fn request_bytes(
    function: u16,
    sequence: u16,
    session_id: u32,
    flags: u8,
    payload: &[u8],
    integrity_id: Option<u32>,
    integrity_tail: usize,
) -> Vec<u8> {
    let mut request = message::request_header(function, sequence, session_id, flags);
    let mut integrity = Vec::new();
    if let Some(id) = integrity_id {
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
    request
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

/// Most notifications kept for a later receive of their kind.
const MAX_KEPT_FRAMES: usize = 256;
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
    names_order_number(server_session_version, [b"6ES7 51", b"6AG1 51"])
}

/// Whether a ServerSessionVersion names an S7-1200: an order number `6ES7 21x-` or
/// `6AG1 21x-` (s7commplus `_S7_1200_ORDER_NUMBER`). A CPU 1215C on FW V4.0 sends a
/// challenge without a key id, and accepts a bundled family-01 key (gijzelaerr/s7commplus-python#335).
fn names_s7_1200(server_session_version: &[u8]) -> bool {
    names_order_number(server_session_version, [b"6ES7 21", b"6AG1 21"])
}

fn names_order_number(server_session_version: &[u8], patterns: [&[u8; 7]; 2]) -> bool {
    patterns.iter().any(|pattern| {
        server_session_version.windows(pattern.len() + 2).any(|w| {
            w[..pattern.len()] == **pattern
                && w[pattern.len()].is_ascii_digit()
                && w[pattern.len() + 1] == b'-'
        })
    })
}

/// The 24-byte session key and the SecurityKey struct for a challenge, with fresh
/// random draws. `test_key` fixes the draw the session key derives from (key2 on real
/// PLCs, key1 on PLCSIM) for the emulator. With `blob_key_signs` the session key is the
/// blob's key2 itself.
fn security_key_for(
    family: KeyFamily,
    public_key: &[u8],
    challenge: &[u8],
    test_key: Option<[u8; 24]>,
    blob_key_signs: bool,
) -> Result<([u8; 24], Vec<u8>)> {
    let (blob, key) = loop {
        let built = if family == KeyFamily::Plcsim {
            let mut draws = PlcsimDraws::random();
            if let Some(key1) = test_key {
                draws.key1 = key1;
            }
            session_key::plcsim::build_blob(public_key, challenge, &draws)
        } else {
            let mut draws = BlobDraws::random();
            if let Some(key2) = test_key {
                draws.key2 = key2;
            }
            session_key::build_blob(family, public_key, challenge, &draws)
                .map(|(blob, derived)| (blob, if blob_key_signs { draws.key2 } else { derived }))
        };
        match built {
            Ok(result) => break result,
            Err(session_key::BlobError::Infinity) => continue,
            Err(e) => {
                return Err(Error::Protocol(
                    format!("cannot build the SessionKey blob: {e}").into(),
                ));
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
        #[cfg(feature = "tls")]
        if let Some(tls) = &options.tls {
            tls.check()?;
        }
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
            session_role: None,
            session_roles: None,
            protection_level: None,
            oms_secret: None,
            session_key: None,
            session_key_since: Instant::now(),
            session_key_renewal: options.session_key_renewal,
            test_key2: options.test_key2,
            blob_key_signs: false,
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
            block_watches: BTreeMap::new(),
            watch_frames: VecDeque::new(),
            tag_catalog: None,
            block_signature: None,
            type_info_times: BTreeMap::new(),
            type_info_unanswered: BTreeSet::new(),
            host: host.to_string(),
            options: options.clone(),
            generation: 0,
            subscription_callbacks: BTreeMap::new(),
            next_callback_id: 0,
            auto_reconnect: options.auto_reconnect,
            retrying: false,
            last_auto_reconnect: None,
            closed: false,
            lost_subscriptions: Vec::new(),
            change_counter: 1,
            relation_id: subscription::FIRST_RELATION_ID,
            max_items_per_request: options.max_items_per_request,
            max_request_bytes: options.max_request_bytes,
            max_parallel: options.max_parallel,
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
        request.extend_from_slice(&message::create_object_payload(options.session_role));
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
        self.session_role = reply.role;
        self.session_roles = reply.roles;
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
        self.blob_key_signs = reply.fingerprint.is_none() && names_s7_1200(&server_session_version);
        // A V1 PLC without TLS that sends a challenge wants the SessionKey handshake.
        let pending_key = match (&reply.challenge, use_tls) {
            (Some(challenge), false) => Some(
                self.prepare_session_key(
                    challenge,
                    reply
                        .fingerprint
                        .as_deref()
                        .or_else(|| names_s7_1500(&server_session_version).then_some("00"))
                        .or_else(|| names_s7_1200(&server_session_version).then_some("01")),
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
            Some((key, security_key)) => {
                // PLCSIM refuses the later legitimation unless the echo carries the
                // S7-1500 values of elements 315-318.
                let echo = if key.family == KeyFamily::Plcsim {
                    crate::session::patch_plcsim_server_session_version(&server_session_version)
                } else if options.password.as_deref().is_some_and(|p| !p.is_empty()) {
                    // Newer firmware refuses a password unless the echo carries a legacy SystemOMS.
                    crate::session::legacy_system_oms_echo(&server_session_version)
                } else {
                    server_session_version.clone()
                };
                request.extend_from_slice(&keyed::setup_session_payload_with(
                    self.session_id,
                    &echo,
                    security_key,
                    // TIA Portal sends this form when the blob's key signs; that CPU is only
                    // tested with it.
                    if self.blob_key_signs {
                        QualifierForm::Vlq
                    } else {
                        QualifierForm::Fixed
                    },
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
                    ).into()));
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
                ).into()))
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
            Error::Protocol(format!("malformed public key fingerprint {fingerprint:?}").into())
        })?;
        let public_key = session_key::public_key(&fingerprint).ok_or_else(|| {
            Error::Protocol(format!("no bundled public key for {fingerprint}").into())
        })?;
        let (key, security_key) = security_key_for(
            family,
            &public_key,
            challenge,
            test_key2,
            self.blob_key_signs,
        )?;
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
        if !keyed::renews_session_key(current.family) {
            // PLCSIM Advanced resets the connection on a new key (s7commplus #83).
            return Err(Error::Argument(
                "S7-PLCSIM (key family 03) does not accept a session key renewal".into(),
            ));
        }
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
            return Err(Error::Protocol(
                format!(
                    "SessionKey renewal returned a {}-byte challenge",
                    challenge.len()
                )
                .into(),
            ));
        }
        let (key, security_key) = security_key_for(
            current.family,
            &current.public_key,
            &challenge,
            self.test_key2,
            self.blob_key_signs,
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
                });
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
            return Err(Error::Protocol(
                format!(
                    "expected a 20-byte legitimation challenge, got {}",
                    challenge.len()
                )
                .into(),
            ));
        }
        let blob = loop {
            let built = if key.family == KeyFamily::Plcsim {
                session_key::plcsim::legitimation_blob(
                    &key.public_key,
                    &challenge,
                    &key.key,
                    password,
                    &PlcsimLegitimationDraws::random(),
                )
            } else {
                session_key::legitimation_blob(
                    key.family,
                    &key.public_key,
                    &challenge,
                    &key.key,
                    password,
                    &LegitimationDraws::random(),
                )
            };
            match built {
                Ok(blob) => break blob,
                Err(session_key::BlobError::Infinity) => continue,
                Err(e) => {
                    return Err(Error::Protocol(
                        format!("cannot build the legitimation answer: {e}").into(),
                    ));
                }
            }
        };
        let payload = keyed::legitimation_payload(self.session_id, &blob);
        let reply = self.request(function::SET_VAR_SUBSTREAMED, &payload, 4)?;
        match keyed::legitimation_outcome(&self.last_raw_payload, &reply) {
            LegitimationOutcome::Accepted => Ok(()),
            LegitimationOutcome::WrongPassword(value) => Err(Error::Authentication(
                format!("the PLC refused the password (return value 0x{value:016X})").into(),
            )),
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
        qualifier_form_for(self.protocol_version, self.session_key.is_some())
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
                        return Err(Error::Integrity(
                            format!("a SessionKey session received an unsealed V{version} frame")
                                .into(),
                        ));
                    }
                    let mut verifier = FragmentVerifier::new(&key.key, key.family);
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
            if !message::system_event_skippable(&data) || *events > message::MAX_SYSTEM_EVENTS {
                self.connected = false;
                return Err(Error::Protocol(
                    format!("the PLC sent a SystemEvent: {}", hex(&data)).into(),
                ));
            }
            return Ok(None);
        }
        if frame_version == version::V3 && self.session_key.is_none() {
            // Without a SessionKey nothing verifies the V3 envelope, but the
            // application data starts after it.
            let skip = data.len() - message::v3_application_data(frame_version, &data)?.len();
            data.drain(..skip);
        }
        Ok(Some(data))
    }

    /// Ends the session after an error that leaves the stream at an unknown place, or a
    /// reply outstanding: a later request could not tell its reply from the rest.
    fn abandon<T>(&mut self, error: Error) -> Result<T> {
        self.connected = false;
        self.iso.close();
        Err(error)
    }

    /// Receives the reply to the request with this function and sequence number,
    /// passing over skippable SystemEvents, queueing notifications and skipping stale
    /// replies. Any failure ends the session.
    fn receive_reply(&mut self, expected_function: u16, sequence: u16) -> Result<(u8, Vec<u8>)> {
        self.await_reply(expected_function, sequence)
            .or_else(|e| self.abandon(e))
    }

    fn await_reply(&mut self, expected_function: u16, sequence: u16) -> Result<(u8, Vec<u8>)> {
        let mut events = 0;
        let mut stale = 0;
        loop {
            let (frame_version, data) = self.receive_message()?;
            let Some(data) = self.application_data(frame_version, data, &mut events)? else {
                continue;
            };
            match message::sort_incoming(&data, sequence)? {
                Incoming::Notification => {
                    if self.notifications.len() < 256 {
                        self.notifications.push_back(data);
                    }
                    continue;
                }
                Incoming::Stale => {
                    stale += 1;
                    if stale > MAX_STALE_REPLIES {
                        return Err(Error::Protocol("too many stale replies".into()));
                    }
                    continue;
                }
                Incoming::Reply => {}
            }
            if data.len() < 10 {
                return Err(Error::Protocol("reply too short".into()));
            }
            let (header, _) = message::split_response(&data)?;
            if header.sequence != sequence {
                return Err(Error::Protocol(
                    format!(
                        "reply sequence {} does not answer request {}",
                        header.sequence, sequence
                    )
                    .into(),
                ));
            }
            if header.function != expected_function && header.function != function::ERROR {
                return Err(Error::Protocol(
                    format!(
                        "reply function 0x{:04x} does not answer 0x{expected_function:04x}",
                        header.function
                    )
                    .into(),
                ));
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
        let sequence = self.start_request(function, payload, integrity_tail, true)?;
        self.finish_request(function, sequence)
    }

    /// Sends read requests, up to `max_parallel` of them before the first reply, and
    /// returns the reply payloads in order. A PLC answers requests in the order it got
    /// them. After a refusal no more are sent, but the replies on their way are read, so
    /// that the session stays usable.
    fn request_many(
        &mut self,
        function: u16,
        payloads: &[Vec<u8>],
        integrity_tail: usize,
    ) -> Result<Vec<Vec<u8>>> {
        let mut replies = Vec::with_capacity(payloads.len());
        let mut waiting = VecDeque::new();
        let mut unsent = payloads.iter();
        let mut failure = None;
        loop {
            while failure.is_none() && waiting.len() < self.max_parallel.max(1) {
                let Some(payload) = unsent.next() else { break };
                // A key renewal in between would take the replies on their way for stale ones.
                let first = waiting.is_empty();
                match self.start_request(function, payload, integrity_tail, first) {
                    Ok(sequence) => waiting.push_back(sequence),
                    Err(e) => failure = Some(e),
                }
            }
            let Some(sequence) = waiting.pop_front() else {
                break;
            };
            match self.finish_request(function, sequence) {
                Ok(reply) => replies.push(reply),
                Err(e) => failure = failure.or(Some(e)),
            }
            if !self.connected {
                break;
            }
        }
        match failure {
            Some(e) => Err(e),
            None => Ok(replies),
        }
    }

    /// Renews the session key when `may_renew` and it is due, and sends a request.
    fn start_request(
        &mut self,
        function: u16,
        payload: &[u8],
        integrity_tail: usize,
        may_renew: bool,
    ) -> Result<u16> {
        if !self.connected {
            return Err(Error::NotConnected);
        }
        if let (Some(key), Some(every)) = (&self.session_key, self.session_key_renewal)
            && may_renew
            && !self.renewing
            && keyed::renews_session_key(key.family)
            && self.session_key_since.elapsed() >= every
        {
            self.renew_session_key()?;
        }
        let flags = if self.session_key.is_some() || flags_34(function) {
            0x34
        } else {
            0x36
        };
        self.send_request(function, payload, integrity_tail, flags)
    }

    /// Receives the reply to a request and returns its payload.
    fn finish_request(&mut self, function: u16, sequence: u16) -> Result<Vec<u8>> {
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
        let read = reads(function);
        let integrity = self.with_integrity_id.then_some(if read {
            self.integrity_id_read
        } else {
            self.integrity_id_write
        });
        let request = request_bytes(
            function,
            sequence,
            self.session_id,
            flags,
            payload,
            integrity,
            integrity_tail,
        );
        let frame = match &self.session_key {
            Some(key) => keyed::seal_v3(&key.key, &request),
            None => message::encode_frame(self.protocol_version, &request),
        };
        match self.send_frame(&frame) {
            Ok(()) => {}
            // too large for one TPDU: nothing was sent
            Err(e @ Error::Argument(_)) => return Err(e),
            Err(e) => return self.abandon(e),
        }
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

    /// Order number, firmware and module name from the device string of the
    /// ServerSessionVersion; no request is sent.
    pub fn device_info(&self) -> Option<crate::devices::DeviceInfo> {
        crate::devices::parse_device_string(&self.device_string()?)
    }

    /// (SystemOMS, ProjectOMS) of the session: SystemOMS is the OMS session version
    /// (64..448, V1..V7), ProjectOMS that of the loaded project, where 0 means none is
    /// loaded and `None` that the PLC did not say. `None` when the ServerSessionVersion
    /// carries no SystemOMS.
    pub fn session_oms_version(&self) -> Option<(u32, Option<u32>)> {
        crate::session::oms_version(self.server_session_version.as_deref()?)
    }

    /// Whether the PLC advertised a secured session (ServerSession.Role bit
    /// 0x20000000, seen on SessionKey PLCs in TIA Portal captures; not verified on a
    /// live PLC). `false` when it sent no role.
    pub fn secured_session(&self) -> bool {
        self.session_role
            .is_some_and(|role| role & crate::session::ROLE_SECURED_BIT != 0)
    }

    /// ServerSession.Role (attribute 299), when the PLC sent it.
    pub fn server_session_role(&self) -> Option<u32> {
        self.session_role
    }

    /// ServerSession.Roles (attribute 305): the mask of every role the session may
    /// take, its bits not decoded; `None` when the PLC did not send it.
    pub fn server_session_roles(&self) -> Option<u32> {
        self.session_roles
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
                    return Err(Error::Protocol(
                        format!("unexpected legacy challenge length {}", challenge.len()).into(),
                    ));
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
                    return Err(Error::Protocol(
                        format!("unexpected new-mode challenge length {}", challenge.len()).into(),
                    ));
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
                return Err(Error::Authentication(
                    format!("the PLC refused the password (return value 0x{rv:016X})").into(),
                ));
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
            return Err(Error::Authentication(
                format!("protection level unchanged at {level}: the password was refused").into(),
            ));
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
                return Err(Error::Argument(
                    format!(
                        "item {start} alone needs more than max_request_bytes={}",
                        self.max_request_bytes
                    )
                    .into(),
                ));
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
        self.retry_read(|this| {
            let form = this.qualifier_form();
            let mut results = Vec::with_capacity(addresses.len());
            let chunks = this.plan(addresses, |chunk| message::read_payload(chunk, form))?;
            let payloads: Vec<_> = chunks
                .iter()
                .map(|&(start, end)| message::read_payload(&addresses[start..end], form))
                .collect();
            let replies = this.request_many(function::GET_MULTI_VARIABLES, &payloads, 4)?;
            for (reply, (start, end)) in replies.iter().zip(chunks) {
                let reply = message::decode_read_reply(reply)?;
                results.extend(reply.item_results(end - start)?);
            }
            Ok(results)
        })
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
            if !reply.per_item() {
                return Err(Error::ReturnValue {
                    what: "write",
                    value: reply.return_value,
                });
            }
            let chunk_results: Vec<_> = reply
                .item_errors(chunk.len())?
                .into_iter()
                .map(|error| error.map_or(Ok(()), Err))
                .collect();
            results.extend(chunk_results);
        }
        Ok(results)
    }

    /// The bytes of a value, which must be the `size` that was asked for.
    fn sized_bytes(value: Value, size: u32) -> Result<Vec<u8>> {
        let data = Self::bytes_of(value)?;
        if data.len() as u64 != u64::from(size) {
            return Err(Error::Protocol(
                format!("the PLC returned {} bytes for a read of {size}", data.len()).into(),
            ));
        }
        Ok(data)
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
        self.retry_read(|this| this.read_bytes(ItemAddress::db(db, start, size), size))
    }

    /// Reads several data-block ranges; each result is the bytes or the PLC error.
    pub fn db_read_multi(
        &mut self,
        ranges: &[DbRange],
    ) -> Result<Vec<std::result::Result<Vec<u8>, u64>>> {
        self.retry_read(|this| {
            let addresses: Vec<_> = ranges
                .iter()
                .map(|r| ItemAddress::db(r.db, r.start, r.size))
                .collect();
            this.read_multi(&addresses)?
                .into_iter()
                .zip(ranges)
                .map(|(r, range)| match r {
                    Ok(v) => Self::sized_bytes(v, range.size).map(Ok),
                    Err(code) => Ok(Err(code)),
                })
                .collect()
        })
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
        self.retry_read(|this| this.read_bytes(ItemAddress::area(area, start, size), size))
    }

    /// Writes bytes to the inputs, outputs or markers.
    pub fn area_write(&mut self, area: u32, start: u32, data: &[u8]) -> Result<()> {
        self.write_bytes(ItemAddress::area(area, start, data.len() as u32), data)
    }

    fn read_bytes(&mut self, address: ItemAddress, size: u32) -> Result<Vec<u8>> {
        match self.read_multi(&[address])?.pop() {
            Some(Ok(value)) => Self::sized_bytes(value, size),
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
        self.retry_read(|this| {
            match this
                .read_multi(&[ItemAddress::symbolic(access_area, lids.to_vec())])?
                .pop()
            {
                Some(Ok(value)) => Ok(value),
                Some(Err(code)) => Err(Error::Item(code)),
                None => Err(Error::Protocol("read returned no result".into())),
            }
        })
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
        let reply = self.explore_raw(explore_id, attributes)?;
        message::explore_trees(&reply).map_err(|e| match e {
            crate::DecodeError::Remote(value) => Error::ReturnValue {
                what: "EXPLORE",
                value,
            },
            other => Error::Decode(other),
        })
    }

    /// EXPLOREs an object and returns the reply payload undecoded, its return value
    /// first.
    pub fn explore_raw(&mut self, explore_id: u32, attributes: &[u32]) -> Result<Vec<u8>> {
        self.request(
            function::EXPLORE,
            &message::explore_payload(explore_id, attributes),
            5,
        )
    }

    /// EXPLOREs an object and decompresses the first zlib stream of the reply: XML
    /// metadata such as interface descriptions and comments. `None` when the reply holds
    /// no stream that decompresses; streams compressed against a preset dictionary need
    /// the `zlib-dicts` feature.
    pub fn explore_xml(&mut self, explore_id: u32, attributes: &[u32]) -> Result<Option<String>> {
        let reply = self.explore_raw(explore_id, attributes)?;
        match message::return_value(&reply)? {
            0 => Ok(crate::blob::find_and_decompress(&reply)),
            value => Err(Error::ReturnValue {
                what: "EXPLORE",
                value,
            }),
        }
    }

    /// The comments typed in TIA Portal for every data block and process area, keyed by
    /// the names [`Client::browse`] returns. One EXPLORE of the program gives the name,
    /// interface and comments of every block; an object whose documents are corrupt is
    /// skipped. `max_comments` caps the names over every block and copy of a block, and
    /// `max_depth` the levels of blocks typed with blocks (s7commplus uses 1 000 000 and
    /// 64). The documents are compressed against preset dictionaries, so without the
    /// `zlib-dicts` feature this finds none. Experimental: s7commplus verified it on
    /// S7-1200 and S7-1500 V2 TLS sessions only.
    pub fn get_comments(
        &mut self,
        max_comments: usize,
        max_depth: usize,
    ) -> Result<crate::comments::Comments> {
        let trees = self.explore(ids::THE_PLC_PROGRAM, &crate::comments::ATTRIBUTES)?;
        let mut collector = crate::comments::CommentCollector::new();
        collector.add(&trees);
        collector
            .resolve(max_comments, max_depth)
            .map_err(|e| Error::Protocol(Detail::caused_by(e)))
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

    /// Every object of the PLC program: blocks, UDTs and the objects that contain them,
    /// children before their parent. Sends the EXPLORE of `list_datablocks`.
    pub fn program_objects(&mut self) -> Result<Vec<ProgramObject>> {
        let trees = self.explore(
            ids::THE_PLC_PROGRAM,
            &[ids::OBJECT_VARIABLE_TYPE_NAME, ids::BLOCK_NUMBER],
        )?;
        Ok(program::program_objects(&trees))
    }

    /// The properties TIA Portal shows for a block: sizes, times, title, comment and
    /// header ([`BlockProperties`]). Sends one EXPLORE of the block; a data block given
    /// by name, and an FB, FC or OB, are looked up in [`Client::program_objects`] first.
    /// An OB is found only as a program-cycle (2647) or cyclic-interrupt (2640) OB.
    pub fn block_properties(
        &mut self,
        block: BlockRef<'_>,
        block_type: BlockType,
    ) -> Result<BlockProperties> {
        if block == BlockRef::Number(0) {
            return Err(Error::Argument("a block number is 1 to 65535".into()));
        }
        // FBs sit in more than one RID area, so their RID is looked up.
        let objects = match (block, block_type) {
            (BlockRef::Number(_), BlockType::Db) => Vec::new(),
            _ => self.program_objects()?,
        };
        let rid = program::find_block(&objects, block, block_type)
            .ok_or_else(|| Error::Argument(format!("no {} {block:?}", block_type.name()).into()))?;
        let trees = self.explore(rid, &block_properties::ATTRIBUTES)?;
        block_properties::parse(&trees, rid).map_err(|e| Error::Protocol(Detail::caused_by(e)))
    }

    /// The type objects of the type-information container: relation id, vartypes and
    /// names of their members.
    pub fn type_information(&mut self) -> Result<Vec<TypeObject>> {
        let trees = self.explore(ids::TYPE_INFO_CONTAINER, &[])?;
        let mut out = Vec::new();
        for items in &trees {
            browse::collect_type_objects(items, &mut out);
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
        self.closed = true;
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

/// A data subscription to create again: its old id, items and settings.
type LostSubscription = (u32, Vec<SubscriptionItem>, SubscriptionSettings);

/// Ends the subscriptions of a session, adding the live ones to those still waiting for
/// [`Client::resubscribe`]. Ids are per session: a live one can have the id of a waiting one.
fn remember_lost(lost: &mut Vec<LostSubscription>, live: &mut subscription::Registry) {
    lost.extend(live.specs());
    live.clear();
}

pub use crate::browse::TypeObject;

/// A block name: UTF-16BE when it contains a zero byte (the emulator), one byte per
/// character otherwise (an S7-1500), as s7commplus decides.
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
                if crate::program::class::is_datablock(*class_id) && current.is_none() {
                    current = Some((depth, *relation_id, String::new(), 0));
                }
            }
            Item::Attribute(id, Value::Scalar(value)) => {
                if let Some((level, _, name, number)) = &mut current
                    && *level == depth
                {
                    match (*id, value) {
                        (ids::OBJECT_VARIABLE_TYPE_NAME, PValue::WString(text)) => {
                            *name = crate::program::object_name(text)
                        }
                        (ids::BLOCK_NUMBER, PValue::UDInt(n)) => *number = *n,
                        // a CPU 1512SP F-1 PN FW V2.6 sends the number as a UINT
                        (ids::BLOCK_NUMBER, PValue::UInt(n)) => *number = u32::from(*n),
                        _ => {}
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

/// The type-info RID in a data block's LID 1.
fn type_info_rid_of(value: std::result::Result<Value, u64>) -> Option<u32> {
    let raw = value.ok()?.raw_bytes();
    Some(u32::from_be_bytes(raw.get(..4)?.try_into().ok()?))
}

/// Whether a failed read of a type-info RID fails the browse, rather than skip the block.
fn ends_browse(error: &Error) -> bool {
    matches!(
        error,
        Error::Io(_) | Error::Timeout | Error::NotConnected | Error::Protocol(_) | Error::Tls(_)
    )
}

/// Symbolic browse.
impl Client {
    /// The type-info RID of each data block, from one read of their LIDs 1; `None` for a
    /// block that has no readable value (a load-memory-only DB).
    fn type_info_rids(&mut self, block_rids: &[u32]) -> Result<Vec<Option<u32>>> {
        let addresses: Vec<_> = block_rids
            .iter()
            .map(|&rid| ItemAddress::symbolic(rid, vec![1]))
            .collect();
        match self.read_multi(&addresses) {
            Ok(values) if values.len() == 1 || values.iter().any(|value| value.is_ok()) => {
                Ok(values.into_iter().map(type_info_rid_of).collect())
            }
            Err(e) if ends_browse(&e) => Err(e),
            // The PLC may have refused the request as a whole: ask for each block alone.
            _ => addresses
                .iter()
                .map(
                    |address| match self.read_multi(std::slice::from_ref(address)) {
                        Ok(mut values) => Ok(values.pop().and_then(type_info_rid_of)),
                        Err(e) if ends_browse(&e) => Err(e),
                        Err(_) => Ok(None),
                    },
                )
                .collect(),
        }
    }

    /// Every readable tag of the data blocks and process areas: name, access sequence,
    /// software datatype and offsets (s7commplus `browse()`). Some firmware (S7-1200 FW
    /// V4.1) resets the connection after the first symbolic read of a session: turn on
    /// auto-reconnect ([`Client::set_auto_reconnect`]) for it. Each browse step that loses
    /// the connection then reconnects and runs again, once; otherwise the browse fails
    /// with [`Error::Io`].
    pub fn browse(&mut self) -> Result<Vec<VarInfo>> {
        self.retry_read(|this| Ok(this.browse_layout()?.0))
    }

    /// [`Client::browse`], also returning the data-block list and the type-info
    /// modification times that the program-change check compares.
    #[allow(clippy::type_complexity)]
    fn browse_layout(
        &mut self,
    ) -> Result<(
        Vec<VarInfo>,
        Vec<(String, u32, u32)>,
        BTreeMap<u32, Vec<u8>>,
    )> {
        let blocks = self.list_datablocks()?;
        let mut roots = Vec::new();
        let numbered: Vec<_> = blocks
            .iter()
            .filter(|block| block.number != 0 && block.relation_id != 0)
            .collect();
        let most = match self.max_items_per_request {
            0 => numbered.len().max(1),
            most => most,
        };
        for part in numbered.chunks(most) {
            let rids: Vec<_> = part.iter().map(|block| block.relation_id).collect();
            let type_infos = self.with_reconnect(|client| client.type_info_rids(&rids))?;
            for (block, type_info_rid) in part.iter().zip(type_infos) {
                match type_info_rid {
                    Some(type_info_rid) if type_info_rid != 0 => roots.push(browse::Root {
                        name: block.name.clone(),
                        access_id: block.relation_id,
                        type_info_rid,
                    }),
                    _ => {}
                }
            }
        }
        for (name, access_id, type_info_rid) in browse::PROCESS_AREAS {
            roots.push(browse::Root {
                name: name.into(),
                access_id,
                type_info_rid,
            });
        }
        let objects = self.with_reconnect(Client::type_information)?;
        let times = objects
            .iter()
            .filter(|o| roots.iter().any(|r| r.type_info_rid == o.relation_id))
            .filter_map(|o| Some((o.relation_id, o.modification_time.clone()?)))
            .collect();
        Ok((
            browse::build(&roots, &objects),
            block_signature(&blocks),
            times,
        ))
    }

    /// Runs `op`; when auto-reconnect is on and it loses the connection, reconnects and
    /// runs it again, once.
    fn with_reconnect<T>(&mut self, mut op: impl FnMut(&mut Client) -> Result<T>) -> Result<T> {
        match op(self) {
            Err(Error::Io(_)) if self.auto_reconnect && !self.has_subscriptions() => {
                let result = self.reconnect();
                // counts as an automatic attempt, so an auto-reconnecting browse does
                // not try again at once
                self.last_auto_reconnect = Some(Instant::now());
                result?;
                op(self)
            }
            other => other,
        }
    }
}

/// The identity of a data-block list, for detecting a program change.
fn block_signature(blocks: &[DataBlock]) -> Vec<(String, u32, u32)> {
    let mut signature: Vec<_> = blocks
        .iter()
        .map(|b| (b.name.clone(), b.number, b.relation_id))
        .collect();
    signature.sort();
    signature
}

/// Reconnecting.
impl Client {
    /// Closes this session and opens a new one with the host and options of
    /// [`Client::connect`] (legitimating with its password again). The data
    /// subscriptions that were live are kept for [`Client::resubscribe`]; alarm
    /// subscriptions must be created again, and notifications from the gap are lost.
    /// The tag catalog and request limits carry over. A failed attempt leaves the
    /// client disconnected; it can be repeated once the PLC is back.
    pub fn reconnect(&mut self) -> Result<()> {
        remember_lost(&mut self.lost_subscriptions, &mut self.subscriptions);
        self.alarm_subscriptions.clear();
        self.retired_alarm_subscriptions.clear();
        self.alarm_frames.clear();
        self.block_watches.clear();
        self.watch_frames.clear();
        self.notifications.clear();
        if self.connected {
            self.disconnect();
        }
        let mut fresh = Client::connect(&self.host, &self.options)?;
        fresh.tag_catalog = self.tag_catalog.take();
        fresh.block_signature = self.block_signature.take();
        fresh.type_info_times = std::mem::take(&mut self.type_info_times);
        fresh.type_info_unanswered = std::mem::take(&mut self.type_info_unanswered);
        fresh.lost_subscriptions = std::mem::take(&mut self.lost_subscriptions);
        fresh.max_items_per_request = self.max_items_per_request;
        fresh.max_request_bytes = self.max_request_bytes;
        fresh.max_parallel = self.max_parallel;
        fresh.generation = self.generation + 1;
        fresh.auto_reconnect = self.auto_reconnect;
        fresh.retrying = self.retrying;
        fresh.last_auto_reconnect = self.last_auto_reconnect;
        *self = fresh;
        Ok(())
    }

    /// Whether a read that finds the connection lost reconnects and runs once more
    /// (set by [`ConnectOptions::auto_reconnect`]; a change outlasts reconnects).
    pub fn auto_reconnect(&self) -> bool {
        self.auto_reconnect
    }

    /// Turns auto-reconnect on or off. It retries the reads only (`db_read`,
    /// `db_read_multi`, `read_multi`, `area_read`, `read_symbolic`, `read_tag(s)`,
    /// `read_value(s)`, `get_cpu_state`, `get_plc_time`, `read_identification`,
    /// `browse`, `languages`, `text_lists`, `alarm_texts`, `alarm_classes`,
    /// `program_structure`, `station_name`, `network_parameters`, `cycle_time`, `memory_usage`, `communication_limits`,
    /// `take_snapshot`, `traces`, `stored_traces`), once, after a lost connection ([`Error::Io`] or [`Error::NotConnected`]
    /// after a timeout closed the session). A write is never retried: it may have been
    /// applied. It stands down while data or alarm subscriptions or block watches depend on the session,
    /// does not reconnect within a second of its last attempt, and not after
    /// [`Client::disconnect`].
    pub fn set_auto_reconnect(&mut self, enabled: bool) {
        self.auto_reconnect = enabled;
    }

    /// Runs the read `op`, and when auto-reconnect is on and it lost the connection,
    /// reconnects and runs it once more. Only the outermost read retries.
    fn retry_read<T>(&mut self, mut op: impl FnMut(&mut Client) -> Result<T>) -> Result<T> {
        if !self.auto_reconnect || self.retrying {
            return op(self);
        }
        self.retrying = true;
        let result = match op(self) {
            Err(e @ (Error::Io(_) | Error::NotConnected)) => {
                match self.recover_dropped_connection(e) {
                    Ok(()) => op(self),
                    Err(e) => Err(e),
                }
            }
            other => other,
        };
        self.retrying = false;
        result
    }

    /// Whether data or alarm subscriptions or block watches depend on the session, or wait to be restored.
    fn has_subscriptions(&self) -> bool {
        !self.subscriptions.ids().is_empty()
            || !self.lost_subscriptions.is_empty()
            || !self.alarm_subscriptions.is_empty()
            || !self.block_watches.is_empty()
    }

    /// Reconnects for the retry of an auto-reconnecting read, or gives back why not.
    fn recover_dropped_connection(&mut self, lost: Error) -> Result<()> {
        if self.closed && !self.connected {
            return Err(lost);
        }
        if self.has_subscriptions() {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "connection lost while data or alarm subscriptions depend on the session; \
                 auto-reconnect does not rebuild it silently: call reconnect(), then \
                 resubscribe() (or forget_lost_subscriptions()) and create alarm subscriptions again",
            )));
        }
        if self
            .last_auto_reconnect
            .is_some_and(|last| last.elapsed() < AUTO_RECONNECT_MIN_INTERVAL)
        {
            return Err(lost);
        }
        self.last_auto_reconnect = Some(Instant::now());
        let result = self.reconnect();
        self.last_auto_reconnect = Some(Instant::now());
        result
    }

    /// How many times the client has reconnected; a change means a new session.
    pub fn connection_generation(&self) -> u64 {
        self.generation
    }

    /// The ids of the data subscriptions lost with an earlier session and not yet
    /// restored.
    pub fn lost_subscription_ids(&self) -> Vec<u32> {
        self.lost_subscriptions
            .iter()
            .map(|(id, _, _)| *id)
            .collect()
    }

    /// Stops remembering the subscriptions lost with an earlier session.
    pub fn forget_lost_subscriptions(&mut self) {
        self.lost_subscriptions.clear();
    }

    /// Creates the data subscriptions lost with the previous session again, with their
    /// items and settings: `Ok` maps an old id to its new one, `Err` is a subscription
    /// the PLC refused, which stays remembered for another try.
    pub fn resubscribe(&mut self) -> Vec<(u32, Result<u32>)> {
        let lost = std::mem::take(&mut self.lost_subscriptions);
        let mut results = Vec::with_capacity(lost.len());
        for (id, items, settings) in lost {
            match self.create_subscription(&items, settings) {
                Ok(new_id) => results.push((id, Ok(new_id))),
                Err(e) => {
                    self.lost_subscriptions.push((id, items, settings));
                    results.push((id, Err(e)));
                }
            }
        }
        results
    }
}

/// Typed access to browsed tags by name.
///
/// The names are those of [`Client::browse`]; the catalog is browsed on first use and
/// kept until [`Client::refresh_tag_catalog`]. Requests carry symbol CRC 0 (no layout
/// check), so after a program download refresh the catalog before writing.
impl Client {
    /// Browses the PLC again and replaces the tag catalog.
    pub fn refresh_tag_catalog(&mut self) -> Result<&SymbolCatalog> {
        let (variables, signature, times) = self.browse_layout()?;
        let catalog =
            SymbolCatalog::from_browse(&variables).map_err(|e| Error::Protocol(e.into()))?;
        self.block_signature = Some(signature);
        self.type_info_times = times;
        let unanswered = &self.type_info_unanswered;
        self.type_info_times
            .retain(|rid, _| !unanswered.contains(rid));
        Ok(self.tag_catalog.insert(catalog))
    }

    /// Forgets the tag catalog; the next name lookup browses again.
    pub fn invalidate_tag_catalog(&mut self) {
        self.tag_catalog = None;
        self.block_signature = None;
        self.type_info_times.clear();
        self.type_info_unanswered.clear();
    }

    /// Browses again when the PLC program changed since the catalog was browsed, and
    /// returns whether it did. Named reads and writes carry symbol CRC 0, so a stale
    /// address may name another variable after a download. This compares the
    /// data-block list and, when that is unchanged, the type-info modification time of
    /// every browsed data block (one small EXPLORE each); a time that no longer answers
    /// counts as a change. Without a catalog it browses one.
    ///
    /// It narrows the window in which a stale address is used, it does not close it
    /// (s7commplus `refresh_caches_if_program_changed`): a change confined to a nested
    /// UDT may not show in the block's own time. Call [`Client::refresh_tag_catalog`]
    /// after a known download, and this before writing after a possible one.
    pub fn refresh_caches_if_program_changed(&mut self) -> Result<bool> {
        if self.tag_catalog.is_none() {
            self.refresh_tag_catalog()?;
            return Ok(true);
        }
        let blocks = self.list_datablocks()?;
        if Some(block_signature(&blocks)) != self.block_signature {
            self.refresh_tag_catalog()?;
            return Ok(true);
        }
        let times: Vec<(u32, Vec<u8>)> = self
            .type_info_times
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        for (rid, seen) in times {
            let current = self.type_info_time(rid)?;
            if current.as_ref() != Some(&seen) {
                self.refresh_tag_catalog()?;
                if current.is_none() && self.type_info_times.get(&rid) == Some(&seen) {
                    // Unchanged, but the PLC does not answer the filtered EXPLORE for it:
                    // check that block by its list entry only from now on, also after
                    // later browses (s7commplus forgets this at the next refresh and
                    // then reports a change on every check).
                    self.type_info_times.remove(&rid);
                    self.type_info_unanswered.insert(rid);
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The modification time of one type-info object, if the PLC reports it.
    fn type_info_time(&mut self, rid: u32) -> Result<Option<Vec<u8>>> {
        let trees = match self.explore(rid, &[browse::TYPE_MODIFICATION_TIME]) {
            Ok(trees) => trees,
            Err(Error::ReturnValue { .. } | Error::Decode(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut stack = Vec::new();
        for item in trees.iter().flatten() {
            match item {
                Item::ObjectStart { relation_id, .. } => stack.push(*relation_id),
                Item::ObjectEnd => {
                    stack.pop();
                }
                Item::Attribute(browse::TYPE_MODIFICATION_TIME, value)
                    if stack.last() == Some(&rid) =>
                {
                    return Ok(Some(value.raw_bytes()));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    fn catalog(&mut self) -> Result<&SymbolCatalog> {
        if self
            .tag_catalog
            .as_ref()
            .is_none_or(SymbolCatalog::is_empty)
        {
            self.refresh_tag_catalog()?;
        }
        Ok(self.tag_catalog.as_ref().expect("catalog was just browsed"))
    }

    /// The browsed tag named `name`.
    pub fn resolve_tag(&mut self, name: &str) -> Result<SymbolicTag> {
        self.catalog()?
            .resolve(name)
            .cloned()
            .ok_or_else(|| Error::Argument(format!("Unknown symbolic tag: {name:?}").into()))
    }

    /// Reads tags by name: one result per name, in order, its raw bytes or the PLC's
    /// error. A batch over the request limits is split over several requests.
    pub fn read_tags(&mut self, names: &[&str]) -> Result<Vec<std::result::Result<Vec<u8>, u64>>> {
        self.retry_read(|this| {
            let tags = names
                .iter()
                .map(|name| this.resolve_tag(name))
                .collect::<Result<Vec<_>>>()?;
            let addresses: Vec<ItemAddress> = tags.iter().map(SymbolicTag::address).collect();
            Ok(this
                .read_multi(&addresses)?
                .into_iter()
                .map(|r| r.map(|v| v.raw_bytes()))
                .collect())
        })
    }

    /// Reads one tag's raw bytes by name.
    pub fn read_tag(&mut self, name: &str) -> Result<Vec<u8>> {
        self.retry_read(|this| match this.read_tags(&[name])?.pop() {
            Some(Ok(raw)) => Ok(raw),
            Some(Err(code)) => Err(Error::Item(code)),
            None => Err(Error::Protocol("read returned no result".into())),
        })
    }

    /// Writes tags by name: one result per item, `Ok` or the PLC's error. Each value is
    /// the tag's raw big-endian bytes in the layout [`Client::read_tags`] returns
    /// ([`SymbolicTag::encode_value`] builds them). A batch over the request limits is
    /// split over several requests and is not atomic. Writes are never retried.
    pub fn write_tags(
        &mut self,
        items: &[(&str, &[u8])],
    ) -> Result<Vec<std::result::Result<(), u64>>> {
        let mut writes = Vec::with_capacity(items.len());
        for (name, raw) in items {
            let tag = self.resolve_tag(name)?;
            let value = tag
                .write_value(raw)
                .map_err(|e| Error::Argument(Detail::with_source(format!("{name:?}: {e}"), e)))?;
            writes.push((tag.address(), value));
        }
        self.write_multi(&writes)
    }

    /// Writes one tag's raw bytes by name.
    pub fn write_tag(&mut self, name: &str, raw: &[u8]) -> Result<()> {
        match self.write_tags(&[(name, raw)])?.pop() {
            Some(Ok(())) => Ok(()),
            Some(Err(code)) => Err(Error::Item(code)),
            None => Err(Error::Protocol("write returned no result".into())),
        }
    }

    /// Each name's leaf tags, and whether the name is a leaf itself.
    fn value_plans(&mut self, names: &[&str]) -> Result<Vec<(String, bool, Vec<SymbolicTag>)>> {
        let catalog = self.catalog()?;
        names
            .iter()
            .map(|name| {
                if let Some(tag) = catalog.resolve(name) {
                    return Ok((name.to_string(), true, vec![tag.clone()]));
                }
                let members: Vec<SymbolicTag> =
                    catalog.members(name).into_iter().cloned().collect();
                if members.is_empty() {
                    return Err(Error::Argument(
                        format!("Unknown symbolic tag, struct or array: {name:?}").into(),
                    ));
                }
                Ok((name.to_string(), false, members))
            })
            .collect()
    }

    /// Reads a tag, struct or array by name as a [`TagValue`]: a leaf's decoded value, or
    /// a [`TagValue::Struct`] or [`TagValue::Array`] built from all its leaves, read as
    /// one batch. A DTL gives a [`TagValue::DateTime`].
    pub fn read_value(&mut self, name: &str) -> Result<TagValue> {
        self.retry_read(|this| Ok(this.read_values(&[name])?.remove(0)))
    }

    /// Reads several tags, structs or arrays as one batch of leaves; see
    /// [`Client::read_value`]. A leaf the PLC refuses fails the call ([`Error::Item`]).
    pub fn read_values(&mut self, names: &[&str]) -> Result<Vec<TagValue>> {
        self.retry_read(|this| {
            let plans = this.value_plans(names)?;
            let addresses: Vec<ItemAddress> = plans
                .iter()
                .flat_map(|(_, _, tags)| tags.iter().map(SymbolicTag::address))
                .collect();
            let mut results = this.read_multi(&addresses)?.into_iter();
            let mut out = Vec::with_capacity(plans.len());
            for (name, leaf, tags) in plans {
                let mut leaves = Vec::with_capacity(tags.len());
                for tag in tags {
                    match results.next() {
                        Some(Ok(value)) => {
                            let decoded = tag.decode_value(&value.raw_bytes());
                            leaves.push((tag.name, decoded));
                        }
                        Some(Err(code)) => return Err(Error::Item(code)),
                        None => {
                            return Err(Error::Protocol("read returned too few results".into()));
                        }
                    }
                }
                out.push(if leaf {
                    leaves.remove(0).1
                } else {
                    values::assemble(&name, leaves)
                        .map_err(|e| Error::Protocol(Detail::caused_by(e)))?
                });
            }
            Ok(out)
        })
    }

    /// Writes a [`TagValue`] to a tag, struct or array by name. Takes what
    /// [`Client::read_value`] returns; a struct may give only some members, an array
    /// must give every element. Every leaf is encoded before anything is sent; the
    /// leaves then go as one batch, which is not atomic when split. Never retried.
    pub fn write_value(&mut self, name: &str, value: &TagValue) -> Result<()> {
        self.write_values(&[(name, value.clone())])
    }

    /// Writes several tags, structs or arrays as one batch of leaves; see
    /// [`Client::write_value`]. A leaf the PLC refuses fails the call with its error
    /// ([`Error::Item`]); the other leaves may have been written.
    pub fn write_values(&mut self, items: &[(&str, TagValue)]) -> Result<()> {
        let names: Vec<&str> = items.iter().map(|(n, _)| *n).collect();
        let plans = self.value_plans(&names)?;
        let mut writes: Vec<(String, ItemAddress, Value)> = Vec::new();
        for ((name, leaf, tags), (_, value)) in plans.into_iter().zip(items) {
            let leaf_values = if leaf {
                vec![(name.clone(), value.clone())]
            } else {
                let leaf_names: Vec<String> = tags.iter().map(|t| t.name.clone()).collect();
                values::split(&name, value, &leaf_names)
                    .map_err(|e| Error::Argument(Detail::caused_by(e)))?
            };
            if leaf_values.is_empty() {
                return Err(Error::Argument(
                    format!("Nothing to write for {name:?}").into(),
                ));
            }
            for (leaf_name, leaf_value) in leaf_values {
                if writes.iter().any(|(n, _, _)| *n == leaf_name) {
                    return Err(Error::Argument(
                        format!("{leaf_name:?} is written twice").into(),
                    ));
                }
                let tag = tags
                    .iter()
                    .find(|t| t.name == leaf_name)
                    .expect("split returns only the given leaf names");
                let raw = tag.encode_value(&leaf_value).map_err(|e| {
                    Error::Argument(Detail::with_source(format!("{leaf_name:?}: {e}"), e))
                })?;
                let pvalue = tag.write_value(&raw).map_err(|e| {
                    Error::Argument(Detail::with_source(format!("{leaf_name:?}: {e}"), e))
                })?;
                writes.push((leaf_name, tag.address(), pvalue));
            }
        }
        let batch: Vec<(ItemAddress, Value)> = writes
            .iter()
            .map(|(_, a, v)| (a.clone(), v.clone()))
            .collect();
        let results = self.write_multi(&batch)?;
        // The first refused leaf's error, as s7commplus raises from it.
        match results.into_iter().find_map(|r| r.err()) {
            Some(code) => Err(Error::Item(code)),
            None => Ok(()),
        }
    }
}

/// Operating state, clock and identification.
impl Client {
    /// The CPU's operating state.
    pub fn get_cpu_state(&mut self) -> Result<CpuState> {
        self.retry_read(|this| {
            let reply = this.request(function::EXPLORE, &device::cpu_state_payload(), 5)?;
            Ok(device::cpu_state_from_explore(&reply)?)
        })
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
                return Err(Error::Argument(
                    format!("{state:?} has not been validated on a PLC; only Stop and Run are")
                        .into(),
                ));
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
        self.retry_read(|this| Ok(UNIX_EPOCH + Duration::from_nanos(this.get_plc_time_ns()?)))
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
        self.retry_read(|this| {
            let mut identification = PlcIdentification::default();
            for (key, payload) in device::identification_reads() {
                let reply = this.request(function::GET_VAR_SUBSTREAMED, &payload, 4)?;
                device::add_identification_reply(&mut identification, key, &reply)?;
            }
            Ok(identification)
        })
    }
}

fn argument(e: subscription::InvalidArgument) -> Error {
    Error::Argument(Detail::caused_by(e))
}

/// Subscriptions and alarms.
impl Client {
    fn message_waiting(&mut self) -> Result<bool> {
        if matches!(message::assemble(&self.stream)?, Assembled::Complete { .. }) {
            return Ok(true);
        }
        #[cfg(feature = "tls")]
        if let Some(tls) = &mut self.tls
            && tls.has_plaintext()
        {
            return Ok(true);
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
        match self.await_notification(Instant::now() + timeout) {
            Ok(Some(message)) => Ok(message),
            Ok(None) => Err(Error::Timeout),
            Err(e) => self.abandon(e),
        }
    }

    /// The next notification to arrive before `deadline`, or `None`.
    fn await_notification(&mut self, deadline: Instant) -> Result<Option<Vec<u8>>> {
        let mut events = 0;
        loop {
            if self.stream.is_empty() && !self.message_waiting()? {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() || !self.iso.wait_readable(left, self.request_timeout)? {
                    return Ok(None);
                }
                self.iso.set_timeout(self.request_timeout)?;
                #[cfg(feature = "tls")]
                if let Some(tls) = &mut self.tls {
                    // A record without application data, such as a session ticket, starts no message.
                    tls.read_records(&mut self.iso)?;
                    continue;
                }
            }
            self.iso.set_timeout(self.request_timeout)?;
            let (frame_version, data) = self.receive_message()?;
            let Some(data) = self.application_data(frame_version, data, &mut events)? else {
                continue;
            };
            if data.first() == Some(&message::opcode::NOTIFICATION) {
                return Ok(Some(data));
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
            ).into()));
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
            return Err(Error::Argument(
                format!("unknown subscription {subscription_id:#x}").into(),
            ));
        }
        let payload = subscription::delete_object_payload(subscription_id, self.qualifier_form());
        self.request(function::DELETE_OBJECT, &payload, 4)?;
        self.subscriptions.unregister(subscription_id);
        self.subscription_callbacks.remove(&subscription_id);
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
        let routed = SubscriptionNotification::from(&notification);
        let callbacks = self.subscription_callbacks.get_mut(&routed.subscription_id);
        let copy = callbacks.as_ref().map(|_| routed.clone());
        let (matched, credit) = self.subscriptions.route(routed);
        if let (true, Some(n), Some(callbacks)) = (matched, copy, callbacks) {
            for (_, callback) in callbacks.iter_mut() {
                callback(&n);
            }
        }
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
            if self.keep_watch_frame(id, &message) {
                continue;
            }
            if self.alarm_subscriptions.contains(&id) {
                self.keep_alarm_frame(message);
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

    fn keep_alarm_frame(&mut self, message: Vec<u8>) {
        if self.alarm_frames.len() == MAX_KEPT_FRAMES {
            self.alarm_frames.pop_front();
        }
        self.alarm_frames.push_back(message);
    }

    /// Calls `callback` with every notification routed to the data subscription
    /// `subscription_id`, after it is queued, while the client waits for notifications
    /// or replies. Returns the id that removes it; the callbacks go with the
    /// subscription when it is deleted or the client reconnects.
    pub fn add_subscription_callback(
        &mut self,
        subscription_id: u32,
        callback: impl FnMut(&SubscriptionNotification) + Send + 'static,
    ) -> Result<u64> {
        if !self.subscriptions.contains(subscription_id) {
            return Err(Error::Argument(
                format!("Unknown subscription: {subscription_id:#x}").into(),
            ));
        }
        self.next_callback_id += 1;
        self.subscription_callbacks
            .entry(subscription_id)
            .or_default()
            .push((self.next_callback_id, Box::new(callback)));
        Ok(self.next_callback_id)
    }

    /// Removes a callback [`Client::add_subscription_callback`] added; returns whether
    /// it was there.
    pub fn remove_subscription_callback(&mut self, subscription_id: u32, callback_id: u64) -> bool {
        let Some(callbacks) = self.subscription_callbacks.get_mut(&subscription_id) else {
            return false;
        };
        let before = callbacks.len();
        callbacks.retain(|(id, _)| *id != callback_id);
        before != callbacks.len()
    }

    /// The notifications of `subscription_id`, each waited for up to `timeout`, at most
    /// `limit` of them (without end when `None`). The first error ends the iteration
    /// after it is yielded.
    pub fn subscription_notifications(
        &mut self,
        subscription_id: u32,
        timeout: Duration,
        limit: Option<usize>,
    ) -> impl Iterator<Item = Result<SubscriptionNotification>> + '_ {
        let mut delivered = 0;
        let mut failed = false;
        std::iter::from_fn(move || {
            if failed || limit.is_some_and(|limit| delivered >= limit) {
                return None;
            }
            delivered += 1;
            let next = self.receive_subscription_notification(Some(subscription_id), timeout);
            failed = next.is_err();
            Some(next)
        })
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
            return Err(Error::Argument(
                format!("unknown alarm subscription {subscription_id:#x}").into(),
            ));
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
                if self.keep_watch_frame(id, &message) {
                    continue;
                }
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
        self.read_alarms_with(languages, None)
    }
}

/// Parses a notification message (from its opcode) as a data-change notification.
pub fn parse_notification(message: &[u8]) -> Result<crate::notification::Notification> {
    Ok(crate::notification::decode(&mut Cursor::new(message))?)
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
        assert!(super::names_s7_1200(b"1;6ES7 215-1HG40-0XB0 ;V4.0"));
        assert!(!super::names_s7_1200(b"1;6ES7 512-1SK01-0AB0 ;V1.8"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_of_another_size_than_asked_for_is_refused() {
        let four = || {
            Value::Scalar(PValue::Blob {
                root: 0,
                data: vec![1, 2, 3, 4],
            })
        };
        assert_eq!(Client::sized_bytes(four(), 4).unwrap(), [1, 2, 3, 4]);
        for size in [0, 3, 5] {
            assert!(matches!(
                Client::sized_bytes(four(), size),
                Err(Error::Protocol(_))
            ));
        }
    }

    #[test]
    fn waiting_subscriptions_with_the_same_old_id_stay_apart() {
        // s7commplus-python #317 and #318: the PLC gives an id again in the next session.
        let settings = |cycle_ms| SubscriptionSettings {
            cycle_ms,
            ..SubscriptionSettings::default()
        };
        let mut lost = Vec::new();
        let mut live = subscription::Registry::default();
        live.register(5, Vec::new(), 1, settings(100));
        remember_lost(&mut lost, &mut live);
        live.register(5, Vec::new(), 1, settings(200));
        live.register(6, Vec::new(), 2, settings(300));
        remember_lost(&mut lost, &mut live);
        remember_lost(&mut lost, &mut live); // nothing live: keeps the waiting ones
        let waiting: Vec<_> = lost.iter().map(|(id, _, s)| (*id, s.cycle_ms)).collect();
        assert_eq!(waiting, [(5, 100), (5, 200), (6, 300)]);
    }

    #[test]
    fn a_technology_object_is_a_data_block() {
        // The SpeedAxis of a CPU 1512SP F-1 PN FW V4.1.6: DB 333, ClassId 4600 (lab, 2026-12-17)
        let start = |relation_id, class_id| Item::ObjectStart {
            relation_id,
            class_id,
            class_flags: 0,
            attribute_id: 0,
            attribute_flags: 0,
        };
        let items = vec![
            start(ids::THE_PLC_PROGRAM, 0),
            start(0x8a0e_014d, crate::program::class::TECHNOLOGY_OBJECT),
            Item::Attribute(
                ids::OBJECT_VARIABLE_TYPE_NAME,
                Value::Scalar(PValue::WString(b"SpeedAxis_1".to_vec())),
            ),
            Item::Attribute(ids::BLOCK_NUMBER, Value::Scalar(PValue::UInt(333))),
            Item::ObjectEnd,
            Item::ObjectEnd,
        ];
        let mut out = Vec::new();
        collect_datablocks(&items, &mut out);
        assert_eq!(
            out,
            vec![DataBlock {
                relation_id: 0x8a0e_014d,
                name: "SpeedAxis_1".into(),
                number: 333
            }]
        );
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The symbolic read of DB1 LID 1 that a CPU 1512SP F-1 PN FW V1.8.4 (key family
    /// 00) accepts in a V1 SessionKey session, byte for byte as s7commplus sent it in the
    /// lab (99 bytes with the frame header and trailer): the qualifier in the VLQ form,
    /// then IntegrityId 2 before the four-byte fill. The fixed form made the request two
    /// bytes longer, and the PLC reset the connection.
    #[test]
    fn v1_sessionkey_read_matches_the_frame_a_1500_accepts() {
        let form = qualifier_form_for(version::V1, true);
        let address = ItemAddress::symbolic(0x8a0e_0001, vec![1]);
        let payload = message::read_payload(&[address], form);
        let request = request_bytes(
            function::GET_MULTI_VARIABLES,
            5,
            0x3a3,
            0x34,
            &payload,
            Some(2),
            4,
        );
        assert_eq!(
            request,
            unhex(
                "310000054c00000005000003a3340000000001050088d0b8800102937601000004e8896900120000\
                 0000896a001300896b000400000200000000"
            )
        );
    }

    #[test]
    fn plain_v1_keeps_the_fixed_qualifier() {
        assert_eq!(qualifier_form_for(version::V1, false), QualifierForm::Fixed);
        assert_eq!(qualifier_form_for(version::V2, false), QualifierForm::Vlq);
        assert_eq!(qualifier_form_for(version::V3, false), QualifierForm::Vlq);
    }
}
