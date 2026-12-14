//! The legitimation responses over TLS, following lean-s7commplus `TlsLegitimation.lean`
//! (s7commplus `legitimation.py`).

use crate::pvalue::datatype;
use crate::vlq;
use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use sha1::Sha1;
use sha2::{Digest, Sha256};

const PAYLOAD_STRUCT: u32 = 40400;
const PAYLOAD_TYPE: u32 = 40401;
const PAYLOAD_USERNAME: u32 = 40402;
const PAYLOAD_PASSWORD: u32 = 40403;

/// SHA-256.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn sha1(data: &[u8]) -> [u8; 20] {
    Sha1::digest(data).into()
}

/// The legacy response: SHA-1 of the password XORed with the first 20 challenge bytes.
pub fn legacy_response(password: &str, challenge: &[u8]) -> Vec<u8> {
    sha1(password.as_bytes())
        .iter()
        .zip(challenge)
        .map(|(h, c)| h ^ c)
        .collect()
}

fn blob_value(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&[0x00, datatype::BLOB]);
    vlq::put_u32(out, 0);
    vlq::put_u32(out, data.len() as u32);
    out.extend_from_slice(data);
}

/// The plaintext of the new exchange: a struct with the legitimation type, the user name
/// and the password. Without a user name the type is 1 and the password travels as its
/// SHA-1; with one the type is 2 and it travels as UTF-8.
pub fn legitimation_payload(password: &str, username: &str) -> Vec<u8> {
    let (type_id, secret) = if username.is_empty() {
        (1, sha1(password.as_bytes()).to_vec())
    } else {
        (2, password.as_bytes().to_vec())
    };
    let mut out = vec![0x00, datatype::STRUCT];
    out.extend_from_slice(&PAYLOAD_STRUCT.to_be_bytes());
    vlq::put_u32(&mut out, PAYLOAD_TYPE);
    out.extend_from_slice(&[0x00, datatype::UDINT]);
    vlq::put_u32(&mut out, type_id);
    vlq::put_u32(&mut out, PAYLOAD_USERNAME);
    blob_value(&mut out, username.as_bytes());
    vlq::put_u32(&mut out, PAYLOAD_PASSWORD);
    blob_value(&mut out, &secret);
    out.push(0x00);
    out
}

/// The new response: the payload, PKCS#7 padded, under AES-256-CBC with SHA-256 of the
/// OMS secret as the key and the first 16 challenge bytes as the IV.
pub fn new_response(
    password: &str,
    username: &str,
    challenge: &[u8],
    oms_secret: &[u8],
) -> Vec<u8> {
    let key = sha256(oms_secret);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&challenge[..16]);
    cbc::Encryptor::<aes::Aes256>::new(&key.into(), &iv.into())
        .encrypt_padded_vec_mut::<Pkcs7>(&legitimation_payload(password, username))
}

/// Whether a legitimation return value says the credentials were refused: the code
/// SessionDelegitimated (22, or -118 in the legacy numbering), or access denied (generic
/// error 3) from the security subsystem (source 24).
pub fn credentials_refused(value: u64) -> bool {
    let source = (value >> 32) & 0xff;
    let generic = (value >> 40) & 0x7f;
    let delegitimated = if source == 0 {
        value & 0xffff == 22 || value & 0xffff == 0xff8a
    } else {
        value & 0xffff_ffff == 22 || value & 0xffff_ffff == 0xffff_ff8a
    };
    delegitimated || (source == 24 && generic == 3)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_is_sha1_xor() {
        let challenge = [0u8; 20];
        assert_eq!(legacy_response("abc", &challenge), sha1(b"abc").to_vec());
    }

    #[test]
    fn new_response_is_block_aligned() {
        let r = new_response("secret", "", &[7u8; 20], &[1u8; 32]);
        assert_eq!(r.len() % 16, 0);
    }
}
