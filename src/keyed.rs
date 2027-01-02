//! The wire side of a V1 SessionKey session (S7-1200/1500 without TLS): the SecurityKey
//! in the session setup, V3 frames sealed with HMAC-SHA256 under the session key, the
//! session activation, the V1 password legitimation and where replies carry their
//! IntegrityId. Follows s7commplus (`_handshake.py`, `_session_core.py`,
//! `_fragment_hmac.py`, `connection.py`) and s7commplus-lean (`SessionKey.lean`,
//! `Integrity.lean`, `KeyedSession.lean`); the hardware evidence behind each rule is
//! cited there.

use crate::message::{QualifierForm, function, ids, put_object_qualifier, version};
use crate::pvalue::datatype;
use crate::session_key::{self, KeyFamily};
use crate::vlq;
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// The SecurityKey struct and the setup's address for it.
const STRUCT_SECURITY_KEY: u32 = 1800;
const STRUCT_SECURITY_KEY_ID: u32 = 1825;
/// Where the session setup writes the SecurityKey.
pub const SESSION_SETUP_LEGITIMATION: u32 = 1830;
/// The address the session activation writes USINT 5 to.
const SESSION_ACTIVATION: u32 = 323;

/// The keys of an accepted SessionKey session.
#[derive(Clone)]
pub struct SessionKey {
    /// The 24-byte key that seals every frame.
    pub key: [u8; 24],
    /// The controller's key family.
    pub family: KeyFamily,
    /// The controller's public key.
    pub public_key: Vec<u8>,
    /// Its fingerprint, `FF:HHHHHHHHHHHHHHHH`.
    pub fingerprint: String,
}

impl core::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionKey")
            .field("family", &self.family)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Constant-time comparison of two digests.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A request message in a sealed V3 frame: `0x20`, the HMAC-SHA256 of the message under
/// the session key, then the message.
pub fn seal_v3(key: &[u8; 24], message: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(33 + message.len());
    data.push(0x20);
    data.extend_from_slice(&hmac_sha256(key, &[message]));
    data.extend_from_slice(message);
    crate::message::encode_frame(version::V3, &data)
}

/// SHA-256 compression resumed from a finalized digest, as real S7-1200/1500 firmware
/// chains the HMAC of a reply's later fragments (s7commplus `_continue_sha256`): `total`
/// counts every message byte so far, and the padding follows `data` alone.
fn continue_sha256(digest: &[u8; 32], data: &[u8], total: u64) -> [u8; 32] {
    let mut state = [0u32; 8];
    for (i, word) in state.iter_mut().enumerate() {
        *word = u32::from_be_bytes(digest[4 * i..4 * i + 4].try_into().unwrap());
    }
    let mut raw = data.to_vec();
    raw.push(0x80);
    raw.resize(
        raw.len() + ((55i64 - data.len() as i64).rem_euclid(64)) as usize,
        0,
    );
    raw.extend_from_slice(&(total * 8).to_be_bytes());
    let (blocks, _) = raw.as_chunks::<64>();
    sha2::block_api::compress256(&mut state, blocks);
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Why a sealed frame did not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntegrityError(pub &'static str);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Chain {
    Independent,
    StateResume,
    FeedForward,
}

/// Opens the fragments of one V3 reply. The first carries a plain HMAC; the second fixes
/// how the later ones chain for the rest of the reply: plain HMACs of their own
/// (accepted from an S7-1200 only), the state-resume continuation of real firmware, or
/// PLCSIM's feed-forward chain (s7commplus `FragmentHMACVerifier`).
pub struct FragmentVerifier {
    key: [u8; 24],
    inner: Option<[u8; 32]>,
    outer: [u8; 32],
    inner_count: u64,
    outer_count: u64,
    last: [u8; 32],
    chain: Option<Chain>,
    accept_independent: bool,
}

impl FragmentVerifier {
    /// A verifier for one reply of a PLC of this key family.
    pub fn new(key: &[u8; 24], family: KeyFamily) -> FragmentVerifier {
        FragmentVerifier {
            key: *key,
            inner: None,
            outer: [0; 32],
            inner_count: 64,
            outer_count: 64,
            last: [0; 32],
            chain: None,
            accept_independent: family == KeyFamily::S71200,
        }
    }

    /// Checks one fragment's data and returns its application data.
    pub fn open<'a>(&mut self, protected: &'a [u8]) -> Result<&'a [u8], IntegrityError> {
        if protected.len() < 33 || protected[0] != 32 {
            return Err(IntegrityError("invalid V3 HMAC prefix"));
        }
        let received = &protected[1..33];
        let data = &protected[33..];
        let independent = hmac_sha256(&self.key, &[data]);
        let Some(inner) = self.inner else {
            if !same(received, &independent) {
                return Err(IntegrityError("invalid V3 HMAC"));
            }
            let mut ipad = [0x36u8; 64];
            for (pad, key) in ipad.iter_mut().zip(self.key.iter()) {
                *pad ^= key;
            }
            use sha2::Digest;
            let mut hasher = Sha256::new();
            hasher.update(ipad);
            hasher.update(data);
            self.inner = Some(hasher.finalize().into());
            self.outer = independent;
            self.inner_count += data.len() as u64;
            self.outer_count += 32;
            self.last.copy_from_slice(received);
            return Ok(data);
        };
        let feed_forward = || hmac_sha256(&self.key, &[&self.last, data]);
        let inner_count = self.inner_count + data.len() as u64;
        let outer_count = self.outer_count + 32;
        let resumed = || {
            let next_inner = continue_sha256(&inner, data, inner_count);
            (
                next_inner,
                continue_sha256(&self.outer, &next_inner, outer_count),
            )
        };
        let chain = match self.chain {
            Some(chain) => chain,
            None => {
                if self.accept_independent && same(received, &independent) {
                    Chain::Independent
                } else if same(received, &resumed().1) {
                    Chain::StateResume
                } else if same(received, &feed_forward()) {
                    Chain::FeedForward
                } else {
                    return Err(IntegrityError("invalid V3 continuation HMAC"));
                }
            }
        };
        let ok = match chain {
            Chain::Independent => same(received, &independent),
            Chain::FeedForward => same(received, &feed_forward()),
            Chain::StateResume => {
                let (next_inner, next_outer) = resumed();
                let ok = same(received, &next_outer);
                if ok {
                    self.inner = Some(next_inner);
                    self.outer = next_outer;
                    self.inner_count = inner_count;
                    self.outer_count = outer_count;
                }
                ok
            }
        };
        if !ok {
            return Err(IntegrityError("invalid V3 continuation HMAC"));
        }
        self.chain = Some(chain);
        self.last.copy_from_slice(received);
        Ok(data)
    }
}

fn udint(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&[0x00, datatype::UDINT]);
    vlq::put_u32(out, value);
}

fn key_descriptor(out: &mut Vec<u8>, key_id: [u8; 8], flags: u32) {
    out.extend_from_slice(&[0x00, datatype::STRUCT]);
    out.extend_from_slice(&STRUCT_SECURITY_KEY_ID.to_be_bytes());
    vlq::put_u32(out, 1826);
    out.extend_from_slice(&[0x00, datatype::ULINT]);
    vlq::put_u64(out, u64::from_le_bytes(key_id));
    vlq::put_u32(out, 1827);
    udint(out, flags);
    vlq::put_u32(out, 1828);
    udint(out, 0);
    out.push(0x00);
}

/// The SecurityKey struct (1800) carrying the blob: version, security level, the public
/// and symmetric key descriptors and the encrypted key.
pub fn security_key_struct(
    family: KeyFamily,
    public_key: &[u8],
    session_key: &[u8],
    blob: &[u8],
) -> Vec<u8> {
    let mut out = vec![0x00, datatype::STRUCT];
    out.extend_from_slice(&STRUCT_SECURITY_KEY.to_be_bytes());
    vlq::put_u32(&mut out, 1801);
    udint(&mut out, 0);
    vlq::put_u32(&mut out, 1802);
    out.extend_from_slice(&[0x00, datatype::USINT, 0x00]);
    vlq::put_u32(&mut out, 1803);
    key_descriptor(
        &mut out,
        session_key::key_id(public_key),
        family.public_key_flags(),
    );
    vlq::put_u32(&mut out, 1804);
    key_descriptor(
        &mut out,
        session_key::key_id(session_key),
        family.symmetric_key_flags() | 0x10000,
    );
    vlq::put_u32(&mut out, 1805);
    out.extend_from_slice(&[0x00, datatype::BLOB, 0x00]);
    vlq::put_u32(&mut out, blob.len() as u32);
    out.extend_from_slice(blob);
    out.push(0x00);
    out
}

/// The session setup payload with the SecurityKey at address 1830 as a second item.
pub fn setup_session_payload(
    session_id: u32,
    server_session_version: &[u8],
    security_key: &[u8],
) -> Vec<u8> {
    setup_session_payload_with(
        session_id,
        server_session_version,
        security_key,
        QualifierForm::Fixed,
    )
}

/// [`setup_session_payload`] with a choice of ObjectQualifier: TIA Portal ends the setup of
/// a CPU 1215C on FW V4.0 with the VLQ form.
pub fn setup_session_payload_with(
    session_id: u32,
    server_session_version: &[u8],
    security_key: &[u8],
    form: QualifierForm,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&session_id.to_be_bytes());
    vlq::put_u32(&mut out, 2);
    vlq::put_u32(&mut out, 2);
    vlq::put_u32(&mut out, SESSION_SETUP_LEGITIMATION);
    vlq::put_u32(&mut out, ids::SERVER_SESSION_VERSION);
    vlq::put_u32(&mut out, 1);
    out.extend_from_slice(security_key);
    vlq::put_u32(&mut out, 2);
    out.extend_from_slice(&crate::message::strip_paom_string(server_session_version));
    out.push(0);
    put_object_qualifier(&mut out, form, 0);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// Whether the session is activated with the address-323 SetVariable: not on an
/// S7-1200 (key family 01) or PLCSIM.
pub fn sends_activation(family: KeyFamily) -> bool {
    family == KeyFamily::S71500
}

/// Whether a session of this key family renews its SessionKey: S7-1200 (a CPU 1214C FW
/// V4.2 accepts it, s7commplus#169) and S7-1500 (a CPU 1512SP F-1 PN FW V2.6 accepts it
/// once the write counter follows the activation, s7commplus#248). PLCSIM resets the
/// connection (s7commplus#83).
pub fn renews_session_key(family: KeyFamily) -> bool {
    matches!(family, KeyFamily::S71200 | KeyFamily::S71500)
}

/// The activation: SetVariable of USINT 5 to address 323, the key qualifier carrying
/// the request's own sequence number, three fill bytes.
pub fn activation_payload(session_id: u32, sequence: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&session_id.to_be_bytes());
    vlq::put_u32(&mut out, 1);
    vlq::put_u32(&mut out, SESSION_ACTIVATION);
    out.extend_from_slice(&[0x00, datatype::USINT, 5]);
    put_object_qualifier(&mut out, QualifierForm::Fixed, u32::from(sequence));
    out.extend_from_slice(&[0, 0, 0]);
    out
}

/// The fill bytes after the IntegrityId of a V1 challenge read: 3 on an S7-1200, 4
/// otherwise.
pub fn challenge_read_tail(family: KeyFamily) -> usize {
    if family == KeyFamily::S71200 { 3 } else { 4 }
}

/// The GetVarSubstreamed that reads the legitimation challenge (address 303). An
/// S7-1200 takes the request's sequence number as a fixed-width key qualifier, a VLQ
/// request field and three fill bytes; others the TLS layout.
pub fn challenge_read_payload(family: KeyFamily, session_id: u32, sequence: u16) -> Vec<u8> {
    if family != KeyFamily::S71200 {
        return crate::message::get_var_substreamed_payload(
            session_id,
            ids::SERVER_SESSION_REQUEST,
        );
    }
    let mut out = Vec::new();
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&[0x20, datatype::UDINT]);
    vlq::put_u32(&mut out, 1);
    vlq::put_u32(&mut out, ids::SERVER_SESSION_REQUEST);
    put_object_qualifier(&mut out, QualifierForm::Fixed, u32::from(sequence));
    vlq::put_u32(&mut out, 1);
    out.extend_from_slice(&[0, 0, 0]);
    out
}

/// The SetVarSubstreamed that writes the legitimation answer to address 1846, with four
/// fill bytes.
pub fn legitimation_payload(session_id: u32, blob: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&[0x20, 0x04, 0x01]);
    vlq::put_u32(&mut out, ids::LEGITIMATE);
    put_object_qualifier(&mut out, QualifierForm::Fixed, 1);
    out.extend_from_slice(&[0x00, datatype::BLOB, 0x00]);
    vlq::put_u32(&mut out, blob.len() as u32);
    out.extend_from_slice(blob);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// A return value's source subsystem, generic category and code.
fn decode_return_value(value: u64) -> (u8, u8, i64) {
    let source = (value >> 32) as u8;
    let generic = ((value >> 40) & 0x7f) as u8;
    let code = if source == 0 {
        i64::from(value as u16 as i16)
    } else {
        i64::from(value as u32 as i32)
    };
    (source, generic, code)
}

const DELEGITIMATED: [i64; 2] = [22, -118];

/// How the PLC answered the legitimation answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegitimationOutcome {
    /// Accepted, or no return value to read.
    Accepted,
    /// The password was refused.
    WrongPassword(u64),
    /// Refused for another reason.
    Refused(u64),
}

/// Reads the reply to the legitimation answer. `raw` is the reply payload as sent,
/// `stripped` without a leading IntegrityId: these PLCs may send the return value first,
/// so both readings are checked as s7commplus `_check_v1_legitimation_response` does.
pub fn legitimation_outcome(raw: &[u8], stripped: &[u8]) -> LegitimationOutcome {
    let mut stripped_reading = None;
    for (candidate, is_stripped) in [(raw, false), (stripped, true)] {
        let Ok((value, _)) = vlq::decode_u64(candidate) else {
            continue;
        };
        if candidate.is_empty() {
            continue;
        }
        let signed = value as i64;
        if is_stripped {
            stripped_reading = Some((signed, value));
        }
        let (source, generic, code) = decode_return_value(value);
        if source == 0 && generic == 25 && DELEGITIMATED.contains(&code) {
            return LegitimationOutcome::WrongPassword(value);
        }
        if signed < 0 {
            let low = i64::from(signed as u16 as i16);
            return if DELEGITIMATED.contains(&low) {
                LegitimationOutcome::WrongPassword(value)
            } else {
                LegitimationOutcome::Refused(value)
            };
        }
    }
    match stripped_reading {
        Some((signed, value)) if DELEGITIMATED.contains(&signed) => {
            LegitimationOutcome::WrongPassword(value)
        }
        _ => LegitimationOutcome::Accepted,
    }
}

/// Whether a keyed reply carries its IntegrityId after the body (and so starts with its
/// return value): GetVarSubstreamed and SetVarSubstreamed on both key families; on an S7-1500 the write-class
/// replies (SetMultiVariables, SetVariable, CreateObject, DeleteObject); on an S7-1200
/// CreateObject, SetMultiVariables and SetVariable. GetMultiVariables and EXPLORE replies
/// carry it after the body too (s7commplus `_integrity_id_follows_body`,
/// `_strip_response_integrity_id`).
pub fn id_follows_body(family: KeyFamily, function: u16) -> bool {
    if family == KeyFamily::Plcsim
        || matches!(function, function::GET_MULTI_VARIABLES | function::EXPLORE)
    {
        return true;
    }
    if matches!(
        function,
        function::GET_VAR_SUBSTREAMED | function::SET_VAR_SUBSTREAMED
    ) {
        return true;
    }
    match family {
        KeyFamily::S71500 => matches!(
            function,
            function::SET_MULTI_VARIABLES
                | function::SET_VARIABLE
                | function::CREATE_OBJECT
                | function::DELETE_OBJECT
        ),
        _ => matches!(
            function,
            function::CREATE_OBJECT | function::SET_MULTI_VARIABLES | function::SET_VARIABLE
        ),
    }
}

/// A keyed reply payload without the IntegrityId that leads it, where one leads it.
pub fn reply_body(family: KeyFamily, function: u16, payload: &[u8]) -> &[u8] {
    if id_follows_body(family, function) || payload.len() <= 1 {
        return payload;
    }
    match vlq::decode_u32(payload) {
        Ok((_, consumed)) => &payload[consumed..],
        Err(_) => payload,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continue_sha256_matches_a_two_block_digest() {
        // Resuming from the state after one padded block equals hashing the padded
        // block and then `data`: compare against sha2 on the concatenation.
        use sha2::Digest;
        let first = [0x61u8; 64];
        let mut state = [0u32; 8];
        let iv: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        state.copy_from_slice(&iv);
        let block: [u8; 64] = first[..].try_into().unwrap();
        sha2::block_api::compress256(&mut state, &[block]);
        let mut digest = [0u8; 32];
        for (i, word) in state.iter().enumerate() {
            digest[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        for len in [0usize, 1, 55, 56, 64, 100] {
            let data = vec![0x62u8; len];
            let mut whole = first.to_vec();
            whole.extend_from_slice(&data);
            let expected: [u8; 32] = Sha256::digest(&whole).into();
            assert_eq!(
                continue_sha256(&digest, &data, 64 + len as u64),
                expected,
                "{len}"
            );
        }
    }

    #[test]
    fn single_fragment_opens_and_tampering_fails() {
        let key = [7u8; 24];
        let frame = seal_v3(&key, b"hello");
        let data = &frame[4..frame.len() - 4];
        assert_eq!(
            FragmentVerifier::new(&key, KeyFamily::S71200)
                .open(data)
                .unwrap(),
            b"hello"
        );
        let mut bad = data.to_vec();
        *bad.last_mut().unwrap() ^= 1;
        assert!(
            FragmentVerifier::new(&key, KeyFamily::S71200)
                .open(&bad)
                .is_err()
        );
        assert!(
            FragmentVerifier::new(&[8u8; 24], KeyFamily::S71200)
                .open(data)
                .is_err()
        );
    }

    #[test]
    fn independent_and_feed_forward_chains() {
        let key = [3u8; 24];
        let seal = |parts: &[&[u8]], data: &[u8]| {
            let mut out = vec![0x20];
            out.extend_from_slice(&hmac_sha256(&key, parts));
            out.extend_from_slice(data);
            out
        };
        let first = seal(&[b"one"], b"one");
        let mut verifier = FragmentVerifier::new(&key, KeyFamily::S71200);
        verifier.open(&first).unwrap();
        verifier.open(&seal(&[b"two"], b"two")).unwrap();
        assert!(
            verifier
                .open(&seal(&[&first[1..33], b"three"], b"three"))
                .is_err()
        );
        for family in [KeyFamily::S71500, KeyFamily::Plcsim] {
            let mut verifier = FragmentVerifier::new(&key, family);
            verifier.open(&first).unwrap();
            assert!(verifier.open(&seal(&[b"two"], b"two")).is_err());
        }

        let mut verifier = FragmentVerifier::new(&key, KeyFamily::Plcsim);
        verifier.open(&first).unwrap();
        let second = seal(&[&first[1..33], b"two"], b"two");
        verifier.open(&second).unwrap();
        verifier
            .open(&seal(&[&second[1..33], b"three"], b"three"))
            .unwrap();
    }

    #[test]
    fn legitimation_outcomes() {
        // A CPU 1512C-1 PN FW V2.9 refuses a wrong password with 0x2605990006A50016 and
        // accepts the right one with 0x2605800006530019 (s7commplus#34).
        let encode = |value: u64| {
            let mut out = Vec::new();
            vlq::put_u64(&mut out, value);
            out
        };
        let wrong = encode(0x2605_9900_06A5_0016);
        assert!(matches!(
            legitimation_outcome(&wrong, &wrong),
            LegitimationOutcome::WrongPassword(_)
        ));
        let right = encode(0x2605_8000_0653_0019);
        assert_eq!(
            legitimation_outcome(&right, &right),
            LegitimationOutcome::Accepted
        );
        assert_eq!(
            legitimation_outcome(&[0x00, 0x05], &[0x05]),
            LegitimationOutcome::Accepted
        );
        let negative = encode((-118i64) as u64);
        assert!(matches!(
            legitimation_outcome(&negative, &negative),
            LegitimationOutcome::WrongPassword(_)
        ));
    }
}
