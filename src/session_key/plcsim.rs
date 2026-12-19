//! The V1 SessionKey handshake for S7-PLCSIM (key family 03): the 216-byte SecurityKey
//! blob, its session key, and the 284-byte answer to the password legitimation
//! challenge.
//!
//! PLCSIM's keys are NIST P-256 points. The blob carries an ECIES seed (an ephemeral
//! point and a challenge key sealed under the ECDH secret) and the challenge and key1
//! sealed with HarpoS7's AES-GCM variant, whose counter wraps in its last three bytes.
//!
//! Ported from s7commplus `v1_session_key/plcsim/`, `aes_gcm.py`, `ghash.py` and
//! `legitimation.solve_legitimate_challenge_plcsim`, which port bonk-dev/HarpoS7 (MIT,
//! Copyright © 2024 bonk; see `LICENSE-HarpoS7`). Checked against s7commplus with
//! known-answer vectors (`tests/session_key.rs`).

use super::{
    BlobError, DEADBEEF, derive_legitimation_challenge_key, derive_session_key, fragment_metadata,
    key_id,
};
use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use alloc::vec::Vec;
use p256::elliptic_curve::ff::{Field, PrimeField};
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar, Sec1Point};
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Length of a family-03 public key: the big-endian x and y of a P-256 point.
pub const PUBLIC_KEY_LENGTH: usize = 64;
/// Length of the PLCSIM SessionKey blob.
pub const BLOB_LENGTH: usize = 216;
/// Length of the PLCSIM legitimation answer.
pub const LEGITIMATION_BLOB_LENGTH: usize = 284;
/// Length of the ECIES seed: the ephemeral point, the sealed challenge key, its tag.
pub const SEED_LENGTH: usize = 96;

const METADATA_LENGTH: usize = 48;
const BEEF_SEED_METADATA_LENGTH: usize = 0x40;
const SYMMETRIC_FLAGS: u32 = 0x301;
const PUBLIC_FLAGS: u32 = 0x310;

/// GCM's multiplication in GF(2^128), blocks read big-endian.
fn gf_multiply(a: u128, b: u128) -> u128 {
    const R: u128 = 0xe1 << 120;
    let mut product = 0;
    let mut v = b;
    for bit in (0..128).rev() {
        if (a >> bit) & 1 == 1 {
            product ^= v;
        }
        v = if v & 1 == 1 { (v >> 1) ^ R } else { v >> 1 };
    }
    product
}

/// HarpoS7's AES-GCM: GHASH over the IV for the pre-counter block, a counter that
/// increments only its last three bytes, no associated data.
struct AesGcm24 {
    aes: Aes128,
    h: u128,
    j0: [u8; 16],
    counter: [u8; 16],
    keystream: [u8; 16],
    ghash: [u8; 16],
    length: usize,
}

impl AesGcm24 {
    /// Starts a stream under a 16-byte key and an IV whose length is a multiple of 16.
    fn new(key: &[u8; 16], iv: &[u8]) -> AesGcm24 {
        debug_assert!(!iv.is_empty() && iv.len().is_multiple_of(16));
        let aes = Aes128::new(key.into());
        let mut gcm = AesGcm24 {
            h: 0,
            j0: [0; 16],
            counter: [0; 16],
            keystream: [0; 16],
            ghash: [0; 16],
            length: 0,
            aes,
        };
        gcm.h = u128::from_be_bytes(gcm.encrypt_block([0; 16]));
        for block in iv.as_chunks::<16>().0 {
            gcm.fold(block);
        }
        gcm.fold(&(8 * iv.len() as u128).to_be_bytes());
        gcm.j0 = gcm.ghash;
        gcm.counter = gcm.j0;
        gcm.ghash = [0; 16];
        gcm
    }

    fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let mut block = block.into();
        self.aes.encrypt_block(&mut block);
        block.into()
    }

    fn multiply_ghash(&mut self) {
        self.ghash = gf_multiply(u128::from_be_bytes(self.ghash), self.h).to_be_bytes();
    }

    fn fold(&mut self, block: &[u8; 16]) {
        for (g, b) in self.ghash.iter_mut().zip(block) {
            *g ^= b;
        }
        self.multiply_ghash();
    }

    fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plaintext.len());
        for &byte in plaintext {
            let position = self.length % 16;
            if position == 0 {
                let value =
                    (u32::from_be_bytes([0, self.counter[13], self.counter[14], self.counter[15]])
                        + 1)
                        & 0x00ff_ffff;
                self.counter[13..].copy_from_slice(&value.to_be_bytes()[1..]);
                self.keystream = self.encrypt_block(self.counter);
            }
            let sealed = byte ^ self.keystream[position];
            out.push(sealed);
            self.ghash[position] ^= sealed;
            self.length += 1;
            if position == 15 {
                self.multiply_ghash();
            }
        }
        out
    }

    fn tag(mut self) -> [u8; 16] {
        if !self.length.is_multiple_of(16) {
            self.multiply_ghash();
        }
        self.fold(&(8 * self.length as u128).to_be_bytes());
        let mask = self.encrypt_block(self.j0);
        let mut tag = self.ghash;
        for (t, m) in tag.iter_mut().zip(mask) {
            *t ^= m;
        }
        tag
    }
}

/// HarpoS7's AES-GCM of `plaintext` under a 16-byte key and a 16-byte IV: the sealed
/// bytes and the tag. For conformance checks (the corpus's `gcm24` kind).
#[doc(hidden)]
pub fn gcm24_encrypt(key: &[u8; 16], iv: &[u8; 16], plaintext: &[u8]) -> (Vec<u8>, [u8; 16]) {
    let mut gcm = AesGcm24::new(key, iv);
    let sealed = gcm.encrypt(plaintext);
    (sealed, gcm.tag())
}

/// SHA-256 of the first 24 key bytes and `01 02 .. 0F 00`, cut to the 16-byte AES key
/// that seals the challenge.
pub fn derive_challenge_encryption_key(key: &[u8]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(&key[..24]);
    hasher.update([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0]);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// The seed's AES key (16 of the first 32 bytes are used) and IV: SHA-256 of the
/// shared x (big-endian), the ephemeral point and a counter byte, for counters 0 and 32.
fn derive_seed_key_and_iv(shared_x: &[u8], ephemeral: &[u8]) -> ([u8; 16], [u8; 16]) {
    let block = |counter: u8| {
        let mut hasher = Sha256::new();
        hasher.update(&shared_x[..32]);
        hasher.update(&ephemeral[..64]);
        hasher.update([counter]);
        hasher.finalize()
    };
    let (first, second) = (block(0), block(32));
    let mut key = [0u8; 16];
    key.copy_from_slice(&first[..16]);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&second[..16]);
    (key, iv)
}

/// A P-256 scalar from 32 big-endian bytes, if it is in 1..order-1.
pub fn valid_scalar(bytes: &[u8; 32]) -> bool {
    scalar(bytes).is_some()
}

fn scalar(bytes: &[u8; 32]) -> Option<Scalar> {
    let field: FieldBytes = (*bytes).into();
    let scalar: Option<Scalar> = Scalar::from_repr(field).into();
    scalar.filter(|s| !bool::from(s.is_zero()))
}

/// The 96-byte ECIES seed that carries `challenge_key` to the holder of `public_key`.
fn encrypt_seed(
    public_key: &[u8],
    challenge_key: &[u8; 16],
    ephemeral_scalar: &[u8; 32],
) -> Result<[u8; SEED_LENGTH], BlobError> {
    if public_key.len() != PUBLIC_KEY_LENGTH {
        return Err(BlobError::ShortInput);
    }
    let k = scalar(ephemeral_scalar).ok_or(BlobError::Infinity)?;
    let encoded =
        Sec1Point::from_untagged_bytes(public_key.try_into().map_err(|_| BlobError::ShortInput)?);
    let peer: Option<AffinePoint> = AffinePoint::from_sec1_point(&encoded).into();
    let peer = peer.ok_or(BlobError::BadPublicKey)?;
    let ephemeral = (ProjectivePoint::GENERATOR * k)
        .to_affine()
        .to_sec1_point(false);
    let shared = (ProjectivePoint::from(peer) * k)
        .to_affine()
        .to_sec1_point(false);
    let (Some(ex), Some(ey), Some(sx)) = (ephemeral.x(), ephemeral.y(), shared.x()) else {
        return Err(BlobError::Infinity);
    };
    let mut seed = [0u8; SEED_LENGTH];
    seed[..32].copy_from_slice(ex);
    seed[32..64].copy_from_slice(ey);
    let (key, iv) = derive_seed_key_and_iv(sx, &seed[..64]);
    let mut gcm = AesGcm24::new(&key, &iv);
    seed[64..80].copy_from_slice(&gcm.encrypt(challenge_key));
    seed[80..].copy_from_slice(&gcm.tag());
    Ok(seed)
}

/// The random draws of a PLCSIM blob, in HarpoS7's order.
#[derive(Debug, Clone)]
pub struct PlcsimDraws {
    /// The client's half of the session key; sealed into the blob.
    pub key1: [u8; 24],
    /// Derives the challenge key that the seed carries.
    pub key2: [u8; 24],
    /// The AES-GCM IV.
    pub iv: [u8; 16],
    /// The ephemeral P-256 scalar, big-endian, in 1..order-1.
    pub scalar: [u8; 32],
}

#[cfg(feature = "std")]
fn random_scalar() -> [u8; 32] {
    loop {
        let candidate: [u8; 32] = super::random();
        if valid_scalar(&candidate) {
            return candidate;
        }
    }
}

#[cfg(feature = "std")]
impl PlcsimDraws {
    /// Fresh draws from the operating system's random number generator.
    pub fn random() -> PlcsimDraws {
        PlcsimDraws {
            key1: super::random(),
            key2: super::random(),
            iv: super::random(),
            scalar: random_scalar(),
        }
    }
}

/// The 216-byte PLCSIM SecurityKey blob and the 24-byte session key, from the
/// simulator's 64-byte public key and its challenge (at least 18 bytes).
pub fn build_blob(
    public_key: &[u8],
    challenge: &[u8],
    draws: &PlcsimDraws,
) -> Result<(Vec<u8>, [u8; 24]), BlobError> {
    if public_key.len() != PUBLIC_KEY_LENGTH || challenge.len() < 18 {
        return Err(BlobError::ShortInput);
    }
    let challenge_key = derive_challenge_encryption_key(&draws.key2);
    let mut blob = Vec::with_capacity(BLOB_LENGTH);
    blob.extend_from_slice(&0xfee1_deadu32.to_le_bytes());
    blob.extend_from_slice(&(BLOB_LENGTH as u32).to_le_bytes());
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&key_id(&draws.key1));
    blob.extend_from_slice(&SYMMETRIC_FLAGS.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&key_id(public_key));
    blob.extend_from_slice(&PUBLIC_FLAGS.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    debug_assert_eq!(blob.len(), METADATA_LENGTH);
    blob.extend_from_slice(&encrypt_seed(public_key, &challenge_key, &draws.scalar)?);
    blob.extend_from_slice(&draws.iv);
    let mut gcm = AesGcm24::new(&challenge_key, &draws.iv);
    blob.extend_from_slice(&gcm.encrypt(&challenge[2..18]));
    blob.extend_from_slice(&gcm.encrypt(&draws.key1));
    blob.extend_from_slice(&gcm.tag());
    debug_assert_eq!(blob.len(), BLOB_LENGTH);
    Ok((blob, derive_session_key(&draws.key1, challenge)))
}

/// The random draws of a PLCSIM legitimation answer.
#[derive(Debug, Clone)]
pub struct PlcsimLegitimationDraws {
    /// The ephemeral P-256 scalar of the seed, big-endian, in 1..order-1.
    pub scalar: [u8; 32],
    /// The AES-GCM IV.
    pub iv: [u8; 16],
}

#[cfg(feature = "std")]
impl PlcsimLegitimationDraws {
    /// Fresh draws from the operating system's random number generator.
    pub fn random() -> PlcsimLegitimationDraws {
        PlcsimLegitimationDraws {
            scalar: random_scalar(),
            iv: super::random(),
        }
    }
}

/// The 284-byte answer to a PLCSIM password legitimation challenge: the same ECIES seed
/// as the handshake, carrying a key derived from the session key, then SHA-1 of the
/// password and the challenge sealed with AES-GCM.
pub fn legitimation_blob(
    public_key: &[u8],
    challenge: &[u8],
    session_key: &[u8],
    password: &str,
    draws: &PlcsimLegitimationDraws,
) -> Result<Vec<u8>, BlobError> {
    if public_key.len() != PUBLIC_KEY_LENGTH || challenge.len() < 20 || session_key.len() < 24 {
        return Err(BlobError::ShortInput);
    }
    let symmetric_key = derive_legitimation_challenge_key(session_key);
    let challenge_key = derive_challenge_encryption_key(&symmetric_key);

    let mut header = [0u8; BEEF_SEED_METADATA_LENGTH];
    header[0..4].copy_from_slice(&DEADBEEF.to_le_bytes());
    header[4..8].copy_from_slice(&((BEEF_SEED_METADATA_LENGTH + SEED_LENGTH) as u32).to_le_bytes());
    header[8..12].copy_from_slice(&1u32.to_le_bytes());
    header[12..16].copy_from_slice(&2u32.to_le_bytes());
    header[0x15] = 0x04;
    header[0x1c..0x24].copy_from_slice(&key_id(public_key));
    header[0x24..0x28].copy_from_slice(&PUBLIC_FLAGS.to_le_bytes());
    header[0x2c..0x34].copy_from_slice(&key_id(&symmetric_key));
    header[0x34..0x38].copy_from_slice(&SYMMETRIC_FLAGS.to_le_bytes());
    header[0x3c..0x40].copy_from_slice(&(SEED_LENGTH as u32).to_le_bytes());

    let mut blob = Vec::with_capacity(LEGITIMATION_BLOB_LENGTH);
    blob.extend_from_slice(&header);
    blob.extend_from_slice(&encrypt_seed(public_key, &challenge_key, &draws.scalar)?);
    fragment_metadata(&mut blob, 0, 0x40);
    blob.extend_from_slice(&draws.iv);
    let mut gcm = AesGcm24::new(&challenge_key, &draws.iv);
    blob.extend_from_slice(&gcm.encrypt(&[0u8; 16]));
    let mut secret = Sha1::digest(password.as_bytes()).to_vec();
    secret.extend_from_slice(&challenge[..12]);
    blob.extend_from_slice(&gcm.encrypt(&secret));
    fragment_metadata(&mut blob, 1, 0x18);
    blob.extend_from_slice(&gcm.encrypt(&challenge[12..20]));
    blob.extend_from_slice(&gcm.tag());
    fragment_metadata(&mut blob, 2, 0);
    debug_assert_eq!(blob.len(), LEGITIMATION_BLOB_LENGTH);
    Ok(blob)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gcm_with_a_16_byte_iv_matches_standard_ghash() {
        // The multiplication is GCM's: H * 1 (the bit-reflected one) is H.
        let h = 0x66e9_4bd4_ef8a_2c3b_884c_fa59_ca34_2b2eu128;
        assert_eq!(gf_multiply(1 << 127, h), h);
        assert_eq!(gf_multiply(h, 1 << 127), h);
    }

    #[test]
    fn rejects_a_point_off_the_curve() {
        let draws_scalar = [1u8; 32];
        let not_a_point = [0x11u8; 64];
        assert_eq!(
            encrypt_seed(&not_a_point, &[0; 16], &draws_scalar),
            Err(BlobError::BadPublicKey)
        );
    }

    #[test]
    fn rejects_zero_and_oversized_scalars() {
        assert!(!valid_scalar(&[0; 32]));
        assert!(!valid_scalar(&[0xff; 32]));
        let mut one = [0u8; 32];
        one[31] = 1;
        assert!(valid_scalar(&one));
    }
}
