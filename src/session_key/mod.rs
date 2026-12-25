//! The V1 SessionKey handshake cryptography for real S7-1200 and S7-1500 controllers
//! (key families 01 and 00): the 180-byte SecurityKey blob, the session key, and the
//! 248-byte answer to the password legitimation challenge. S7-PLCSIM's family 03 is in
//! [`plcsim`].
//!
//! Ported from s7commplus `v1_session_key/` and s7commplus-lean `Blob.lean`,
//! `KeyDerivation.lean` and `SessionKey.lean`. Those port bonk-dev/HarpoS7
//! (MIT, Copyright © 2024 bonk; see `LICENSE-HarpoS7` in this repository).
//! Everything is checked against s7commplus with known-answer vectors
//! (`tests/session_key.rs`); nothing here is proved equal to HarpoS7.

pub mod checksum;
pub mod curve;
pub mod fingerprint;
pub mod keys;
pub mod plcsim;
pub mod present;

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// A public key family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFamily {
    /// 00: S7-1500.
    S71500,
    /// 01: S7-1200.
    S71200,
    /// 03: S7-PLCSIM (not supported by this client yet).
    Plcsim,
}

impl KeyFamily {
    /// The family of a fingerprint's first byte.
    pub fn from_byte(byte: u8) -> Option<KeyFamily> {
        match byte {
            0x00 => Some(KeyFamily::S71500),
            0x01 => Some(KeyFamily::S71200),
            0x03 => Some(KeyFamily::Plcsim),
            _ => None,
        }
    }

    /// HarpoS7's `BlobMetadataWriter` symmetric key flags.
    pub fn symmetric_key_flags(self) -> u32 {
        match self {
            KeyFamily::S71500 => 0x001,
            KeyFamily::S71200 => 0x101,
            KeyFamily::Plcsim => 0x301,
        }
    }

    /// HarpoS7's `BlobMetadataWriter` public key flags.
    pub fn public_key_flags(self) -> u32 {
        match self {
            KeyFamily::S71500 => 0x010,
            KeyFamily::S71200 => 0x110,
            KeyFamily::Plcsim => 0x310,
        }
    }
}

/// Length of the SecurityKey blob for real controllers.
pub const BLOB_LENGTH: usize = 180;
/// Length of the legitimation answer for real controllers.
pub const LEGITIMATION_BLOB_LENGTH: usize = 248;
const SEED_LENGTH: usize = 60;

fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Parse a fingerprint `FF:HHHHHHHHHHHHHHHH` into its key family and upper-case key id.
pub fn parse_fingerprint(fingerprint: &str) -> Option<(KeyFamily, String)> {
    let bytes = fingerprint.as_bytes();
    if bytes.len() != 19 || bytes[2] != b':' {
        return None;
    }
    let family = KeyFamily::from_byte(hex_bytes(fingerprint.get(..2)?)?[0])?;
    let key_id = fingerprint.get(3..)?.to_ascii_uppercase();
    hex_bytes(&key_id)?;
    Some((family, key_id))
}

/// The bundled public key for a fingerprint.
pub fn public_key(fingerprint: &str) -> Option<Vec<u8>> {
    let (family, key_id) = parse_fingerprint(fingerprint)?;
    let wanted = format!("{:02X}:{key_id}", family_byte(family));
    keys::PUBLIC_KEYS
        .iter()
        .find(|(name, _)| *name == wanted)
        .and_then(|(_, hex)| hex_bytes(hex))
}

fn family_byte(family: KeyFamily) -> u8 {
    match family {
        KeyFamily::S71500 => 0,
        KeyFamily::S71200 => 1,
        KeyFamily::Plcsim => 3,
    }
}

/// HarpoS7's `DeriveKeyId`: the first 8 bytes of SHA-256 over the first 24 key bytes and
/// `DERIVE`. Read little-endian, this is the id a PLC advertises for the key.
pub fn key_id(key: &[u8]) -> [u8; 8] {
    let mut hasher = Sha256::new();
    hasher.update(&key[..24]);
    hasher.update(b"DERIVE");
    let digest = hasher.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// The 24-byte session key: HMAC-SHA256 under the first 24 bytes of key2 over the
/// challenge's fingerprint and its bytes 2 to 17, cut to 24 bytes.
pub fn derive_session_key(key2: &[u8], challenge: &[u8]) -> [u8; 24] {
    let mut mac =
        <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&key2[..24]).expect("any key length");
    mac.update(&fingerprint::fingerprint_challenge(challenge));
    mac.update(&challenge[2..18]);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 24];
    out.copy_from_slice(&digest[..24]);
    out
}

/// The 24-byte key for the legitimation challenge: SHA-256 of the session key and
/// `MISTRUST`, bytes 4 to 27.
pub fn derive_legitimation_challenge_key(session_key: &[u8]) -> [u8; 24] {
    let mut hasher = Sha256::new();
    hasher.update(&session_key[..24]);
    hasher.update(b"MISTRUST");
    let digest = hasher.finalize();
    let mut out = [0u8; 24];
    out.copy_from_slice(&digest[4..28]);
    out
}

const PRE_SEED_KEY: u128 = 0xa98de7c5164ad032538f;
const KEY_PLAINTEXTS: [u64; 6] = [
    0xeffcb975bc8864fd,
    0x20b6407af0433f14,
    0x610806efe0358644,
    0xff78c6d5c660cedc,
    0xc5e88fdb01af4ae1,
    0x2ae2ba517c0d93f6,
];
const SEED_MASK_PLAINTEXTS: [u64; 3] = [0xf5ea1e69cbdf8ef1, 0xf4c52febc1c01d1a, 0xadf3602156a724de];

fn le_u64(data: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&data[..8]);
    u64::from_le_bytes(b)
}

fn le_u128(data: &[u8]) -> u128 {
    let mut b = [0u8; 16];
    b.copy_from_slice(&data[..16]);
    u128::from_le_bytes(b)
}

/// key1's three 64-bit blocks under the pre-seed key, as one 160-bit value.
fn pre_seed(key1: &[u8]) -> [u8; 20] {
    present::encrypt_blocks(
        [le_u64(&key1[0..]), le_u64(&key1[8..]), le_u64(&key1[16..])],
        [PRE_SEED_KEY; 3],
    )
}

/// The 60-byte seed field, or `None` when the ladder input gives the point at infinity.
fn write_seed(
    public_key: &[u8],
    pre_seed: &[u8; 20],
    blinding: &[u8],
    prng2: &[u8],
) -> Option<[u8; SEED_LENGTH]> {
    let scalar = curve::ladder_scalar(prng2);
    let ephemeral = curve::x_multiply(&scalar, &curve::generator_x());
    if ephemeral == [0u8; 20] {
        return None;
    }
    let mut public_x = [0u8; 20];
    public_x.copy_from_slice(&public_key[..20]);
    let shared = curve::x_multiply(&scalar, &public_x);
    let (low, high) = present::key_halves(&shared);
    let mask = present::encrypt_blocks(SEED_MASK_PLAINTEXTS, [low, low, high]);
    let mut seed = [0u8; SEED_LENGTH];
    for i in 0..20 {
        seed[i] = pre_seed[i] ^ mask[i];
    }
    seed[20..40].copy_from_slice(&ephemeral);
    seed[40..60].copy_from_slice(&blinding[..20]);
    Some(seed)
}

struct BlobKeys {
    challenge_key: [u8; 16],
    checksum_key: [u8; 16],
    hash_key: u128,
}

fn derive_keys(pre_seed: &[u8; 20]) -> BlobKeys {
    let (low, high) = present::key_halves(pre_seed);
    let mut derived = [0u8; 48];
    for (index, &block) in KEY_PLAINTEXTS.iter().enumerate() {
        let key = if index < 3 { low } else { high };
        derived[8 * index..8 * index + 8]
            .copy_from_slice(&present::encrypt(block, key).to_le_bytes());
    }
    let mut challenge_key = [0u8; 16];
    let mut checksum_key = [0u8; 16];
    challenge_key.copy_from_slice(&derived[..16]);
    checksum_key.copy_from_slice(&derived[16..32]);
    BlobKeys {
        challenge_key,
        checksum_key,
        hash_key: le_u128(&derived[32..48]),
    }
}

fn aes128(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let cipher = aes::Aes128::new(key.into());
    let mut out = (*block).into();
    cipher.encrypt_block(&mut out);
    out.into()
}

/// Multiply the little-endian counter by x in GCM's bit-reflected field.
fn advance_counter(counter: u128) -> u128 {
    (counter >> 1) ^ if counter & 1 == 1 { 0xe1 << 120 } else { 0 }
}

/// The GCM-like part: the IV, the encrypted challenge bytes 2 to 17 and key2's full
/// 16-byte blocks; then, separately, key2's leftover bytes and the encrypted checksum.
fn encrypt_challenge_and_key2(
    keys: &BlobKeys,
    iv: &[u8],
    challenge: &[u8],
    key2: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let aes = |counter: u128| aes128(&keys.challenge_key, &counter.to_le_bytes());
    let fold =
        |checksum: u128, block: &[u8]| checksum::multiply(checksum ^ le_u128(block), keys.hash_key);
    let xor = |a: &[u8], b: &[u8]| a.iter().zip(b).map(|(x, y)| x ^ y).collect::<Vec<u8>>();
    let mut counter = le_u128(iv);
    let mut checksum = checksum::multiply(counter, keys.hash_key);
    let challenge_block = xor(&aes(counter), &challenge[2..18]);
    let mut full = iv[..16].to_vec();
    full.extend_from_slice(&challenge_block);
    counter = advance_counter(counter);
    checksum = fold(checksum, &challenge_block);
    for chunk in key2.as_chunks::<16>().0 {
        let block = xor(&aes(counter), chunk);
        full.extend_from_slice(&block);
        counter = advance_counter(counter);
        checksum = fold(checksum, &block);
    }
    let leftover_length = key2.len() % 16;
    let leftover = xor(
        &aes(counter)[..leftover_length],
        &key2[key2.len() - leftover_length..],
    );
    let mut padded = [0u8; 16];
    padded[..leftover_length].copy_from_slice(&leftover);
    checksum = fold(checksum, &padded);
    let final_checksum = checksum::multiply(
        checksum ^ (((16 + key2.len()) as u128) << 96),
        keys.hash_key,
    );
    let mut tail = leftover;
    tail.extend_from_slice(&aes128(&keys.checksum_key, &final_checksum.to_le_bytes()));
    (full, tail)
}

/// The random draws of one blob: key1 and key2 (24 bytes each), the IV (16), and the
/// seed's blinding bytes and ladder input (20 each).
#[derive(Debug, Clone)]
pub struct BlobDraws {
    /// Encrypted into the seed; derives the blob's keys.
    pub key1: [u8; 24],
    /// The client's half of the session key.
    pub key2: [u8; 24],
    /// The counter's start.
    pub iv: [u8; 16],
    /// Sent in the seed, otherwise unused.
    pub blinding: [u8; 20],
    /// The ladder input of the ephemeral key.
    pub prng2: [u8; 20],
}

#[cfg(feature = "std")]
fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).expect("operating system random number generator");
    out
}

#[cfg(feature = "std")]
impl BlobDraws {
    /// Fresh draws from the operating system's random number generator.
    pub fn random() -> BlobDraws {
        BlobDraws {
            key1: random(),
            key2: random(),
            iv: random(),
            blinding: random(),
            prng2: random(),
        }
    }
}

/// Why a blob could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlobError {
    /// The key family is not 00 or 01 (PLCSIM's family 03 has its own [`plcsim`] builders).
    UnsupportedFamily,
    /// The public key is not a point on the curve.
    BadPublicKey,
    /// The public key or challenge is too short.
    ShortInput,
    /// The ladder input gave the point at infinity (negligible; draw again).
    Infinity,
}

impl core::fmt::Display for BlobError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            BlobError::UnsupportedFamily => "unsupported key family",
            BlobError::BadPublicKey => "the public key is not a point on the curve",
            BlobError::ShortInput => "the public key or challenge is too short",
            BlobError::Infinity => "the random draw gave the point at infinity",
        })
    }
}

impl core::error::Error for BlobError {}

/// The 180-byte SecurityKey blob and the 24-byte session key, from the controller's
/// public key (40 bytes) and challenge (at least 18 bytes) and the random draws.
pub fn build_blob(
    family: KeyFamily,
    public_key: &[u8],
    challenge: &[u8],
    draws: &BlobDraws,
) -> Result<(Vec<u8>, [u8; 24]), BlobError> {
    if family == KeyFamily::Plcsim {
        return Err(BlobError::UnsupportedFamily);
    }
    if public_key.len() < 40 || challenge.len() < 18 {
        return Err(BlobError::ShortInput);
    }
    let pre_seed = pre_seed(&draws.key1);
    let seed = write_seed(public_key, &pre_seed, &draws.blinding, &draws.prng2)
        .ok_or(BlobError::Infinity)?;
    let keys = derive_keys(&pre_seed);
    let (full, tail) = encrypt_challenge_and_key2(&keys, &draws.iv, challenge, &draws.key2);
    let mut blob = Vec::with_capacity(BLOB_LENGTH);
    blob.extend_from_slice(&0xfee1_deadu32.to_le_bytes());
    blob.extend_from_slice(&(BLOB_LENGTH as u32).to_le_bytes());
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&key_id(&draws.key2));
    blob.extend_from_slice(&family.symmetric_key_flags().to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&key_id(public_key));
    blob.extend_from_slice(&family.public_key_flags().to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&seed);
    blob.extend_from_slice(&full);
    blob.extend_from_slice(&tail);
    debug_assert_eq!(blob.len(), BLOB_LENGTH);
    Ok((blob, derive_session_key(&draws.key2, challenge)))
}

/// The random draws of a legitimation answer: the IV and the seed's blinding bytes and
/// ladder input.
#[derive(Debug, Clone)]
pub struct LegitimationDraws {
    /// The counter's start.
    pub iv: [u8; 16],
    /// Sent in the seed, otherwise unused.
    pub blinding: [u8; 20],
    /// The ladder input of the ephemeral key.
    pub prng2: [u8; 20],
}

#[cfg(feature = "std")]
impl LegitimationDraws {
    /// Fresh draws from the operating system's random number generator.
    pub fn random() -> LegitimationDraws {
        LegitimationDraws {
            iv: random(),
            blinding: random(),
            prng2: random(),
        }
    }
}

const DEADBEEF: u32 = 0xdead_beef;

fn fragment_metadata(out: &mut Vec<u8>, index: u32, length: u32) {
    out.extend_from_slice(&DEADBEEF.to_le_bytes());
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&length.to_le_bytes());
}

/// The 248-byte answer to a V1 password legitimation challenge (HarpoS7's
/// `LegitimateScheme`): a second blob whose key1 derives from the session key and whose
/// key2 is SHA-1 of the password followed by the first 20 challenge bytes.
pub fn legitimation_blob(
    family: KeyFamily,
    public_key: &[u8],
    challenge: &[u8],
    session_key: &[u8],
    password: &str,
    draws: &LegitimationDraws,
) -> Result<Vec<u8>, BlobError> {
    if family == KeyFamily::Plcsim {
        return Err(BlobError::UnsupportedFamily);
    }
    if public_key.len() < 40 || challenge.len() < 20 || session_key.len() < 24 {
        return Err(BlobError::ShortInput);
    }
    let challenge_key = derive_legitimation_challenge_key(session_key);
    let mut key2 = Sha1::digest(password.as_bytes()).to_vec();
    key2.extend_from_slice(&challenge[..20]);

    let mut blob = Vec::with_capacity(LEGITIMATION_BLOB_LENGTH);
    let mut header = [0u8; 0x40];
    header[0..4].copy_from_slice(&DEADBEEF.to_le_bytes());
    header[4..8].copy_from_slice(&((0x40 + SEED_LENGTH) as u32).to_le_bytes());
    header[8..12].copy_from_slice(&1u32.to_le_bytes());
    header[12..16].copy_from_slice(&2u32.to_le_bytes());
    header[0x15] = 0x04;
    header[0x1c..0x24].copy_from_slice(&key_id(public_key));
    header[0x24..0x28].copy_from_slice(&family.public_key_flags().to_le_bytes());
    header[0x2c..0x34].copy_from_slice(&key_id(&challenge_key));
    header[0x34..0x38].copy_from_slice(&1u32.to_le_bytes());
    header[0x3c..0x40].copy_from_slice(&(SEED_LENGTH as u32).to_le_bytes());
    blob.extend_from_slice(&header);

    let pre_seed = pre_seed(&challenge_key);
    let seed = write_seed(public_key, &pre_seed, &draws.blinding, &draws.prng2)
        .ok_or(BlobError::Infinity)?;
    blob.extend_from_slice(&seed);
    let keys = derive_keys(&pre_seed);
    let (full, tail) = encrypt_challenge_and_key2(&keys, &draws.iv, &[0u8; 20], &key2);
    fragment_metadata(&mut blob, 0, full.len() as u32);
    blob.extend_from_slice(&full);
    fragment_metadata(&mut blob, 1, tail.len() as u32);
    blob.extend_from_slice(&tail);
    fragment_metadata(&mut blob, 2, 0);
    debug_assert_eq!(blob.len(), LEGITIMATION_BLOB_LENGTH);
    Ok(blob)
}
