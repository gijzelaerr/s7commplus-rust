//! The V1 SessionKey cryptography against known answers from the Python s7commplus
//! (`integration/session_key_vectors.py`, at the commit in `S7COMMPLUS_PIN`).
#![cfg(feature = "std")]

use s7commplus::session_key::{
    self, BlobDraws, KeyFamily, LegitimationDraws, checksum, curve, fingerprint, plcsim, present,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("data/session_key_vectors.json")).unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn arr<const N: usize>(value: &Value) -> [u8; N] {
    hex(value).try_into().unwrap()
}

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn cases<'a>(v: &'a Value, kind: &str) -> &'a Vec<Value> {
    let cases = v[kind].as_array().unwrap();
    assert!(!cases.is_empty(), "{kind}");
    cases
}

#[test]
fn present_known_answers() {
    for case in cases(&vectors(), "present") {
        let block = u64::from_str_radix(case["block"].as_str().unwrap(), 16).unwrap();
        let key = u128::from_str_radix(case["key"].as_str().unwrap(), 16).unwrap();
        let out = u64::from_str_radix(case["out"].as_str().unwrap(), 16).unwrap();
        assert_eq!(present::encrypt(block, key), out);
    }
}

#[test]
fn curve_known_answers() {
    for case in cases(&vectors(), "curve") {
        assert_eq!(
            to_hex(&curve::x_multiply(&arr(&case["scalar"]), &arr(&case["x"]))),
            case["out"].as_str().unwrap()
        );
    }
}

#[test]
fn checksum_known_answers() {
    for case in cases(&vectors(), "checksum") {
        let n = |k: &str| u128::from_str_radix(case[k].as_str().unwrap(), 16).unwrap();
        assert_eq!(checksum::multiply(n("a"), n("b")), n("out"));
    }
}

#[test]
fn key_derivation_known_answers() {
    let v = vectors();
    for case in cases(&v, "fingerprint") {
        assert_eq!(
            to_hex(&fingerprint::fingerprint_challenge(&hex(
                &case["challenge"]
            ))),
            case["out"].as_str().unwrap()
        );
    }
    for case in cases(&v, "session_key") {
        let key = session_key::derive_session_key(&hex(&case["key2"]), &hex(&case["challenge"]));
        assert_eq!(to_hex(&key), case["out"].as_str().unwrap());
    }
    for case in cases(&v, "key_id") {
        assert_eq!(
            to_hex(&session_key::key_id(&hex(&case["key"]))),
            case["out"].as_str().unwrap()
        );
    }
    for case in cases(&v, "legitimation_key") {
        let key = session_key::derive_legitimation_challenge_key(&hex(&case["session_key"]));
        assert_eq!(to_hex(&key), case["out"].as_str().unwrap());
    }
}

fn family_of(fingerprint: &str) -> (KeyFamily, Vec<u8>) {
    let (family, _) = session_key::parse_fingerprint(fingerprint).unwrap();
    (family, session_key::public_key(fingerprint).unwrap())
}

#[test]
fn blob_known_answers() {
    for case in cases(&vectors(), "blob") {
        let (family, public_key) = family_of(case["fingerprint"].as_str().unwrap());
        let draws = BlobDraws {
            key1: arr(&case["key1"]),
            key2: arr(&case["key2"]),
            iv: arr(&case["iv"]),
            blinding: arr(&case["blinding"]),
            prng2: arr(&case["prng2"]),
        };
        let (blob, key) =
            session_key::build_blob(family, &public_key, &hex(&case["challenge"]), &draws).unwrap();
        assert_eq!(to_hex(&blob), case["blob"].as_str().unwrap());
        assert_eq!(to_hex(&key), case["session_key"].as_str().unwrap());
    }
}

#[test]
fn plcsim_blob_known_answers() {
    for case in cases(&vectors(), "plcsim_blob") {
        let (family, public_key) = family_of(case["fingerprint"].as_str().unwrap());
        assert_eq!(family, KeyFamily::Plcsim);
        let draws = plcsim::PlcsimDraws {
            key1: arr(&case["key1"]),
            key2: arr(&case["key2"]),
            iv: arr(&case["iv"]),
            scalar: arr(&case["scalar"]),
        };
        let (blob, key) =
            plcsim::build_blob(&public_key, &hex(&case["challenge"]), &draws).unwrap();
        assert_eq!(to_hex(&blob), case["blob"].as_str().unwrap());
        assert_eq!(to_hex(&key), case["session_key"].as_str().unwrap());
    }
}

#[test]
fn plcsim_legitimation_blob_known_answers() {
    for case in cases(&vectors(), "plcsim_legitimation_blob") {
        let (_, public_key) = family_of(case["fingerprint"].as_str().unwrap());
        let draws = plcsim::PlcsimLegitimationDraws {
            scalar: arr(&case["scalar"]),
            iv: arr(&case["iv"]),
        };
        let blob = plcsim::legitimation_blob(
            &public_key,
            &hex(&case["challenge"]),
            &hex(&case["session_key"]),
            case["password"].as_str().unwrap(),
            &draws,
        )
        .unwrap();
        assert_eq!(to_hex(&blob), case["blob"].as_str().unwrap());
    }
}

#[test]
fn plcsim_random_draws_build_a_blob() {
    let public_key = session_key::public_key("03:09013727CCBFBF3C").unwrap();
    let (blob, _) =
        plcsim::build_blob(&public_key, &[7u8; 20], &plcsim::PlcsimDraws::random()).unwrap();
    assert_eq!(blob.len(), plcsim::BLOB_LENGTH);
}

#[test]
fn legitimation_blob_known_answers() {
    for case in cases(&vectors(), "legitimation_blob") {
        let (family, public_key) = family_of(case["fingerprint"].as_str().unwrap());
        let draws = LegitimationDraws {
            iv: arr(&case["iv"]),
            blinding: arr(&case["blinding"]),
            prng2: arr(&case["prng2"]),
        };
        let blob = session_key::legitimation_blob(
            family,
            &public_key,
            &hex(&case["challenge"]),
            &hex(&case["session_key"]),
            case["password"].as_str().unwrap(),
            &draws,
        )
        .unwrap();
        assert_eq!(to_hex(&blob), case["blob"].as_str().unwrap());
    }
}

#[test]
fn fingerprints_parse_and_resolve() {
    assert_eq!(
        session_key::parse_fingerprint("01:a95850575df7b3de")
            .unwrap()
            .1,
        "A95850575DF7B3DE"
    );
    assert!(session_key::public_key("01:a95850575df7b3de").is_some());
    assert!(session_key::parse_fingerprint("02:A95850575DF7B3DE").is_none());
    assert!(session_key::parse_fingerprint("01-A95850575DF7B3DE").is_none());
    assert!(session_key::public_key("00:0000000000000000").is_none());
    for (name, key) in session_key::keys::PUBLIC_KEYS {
        let expected = if name.starts_with("03") { 128 } else { 80 };
        assert_eq!(key.len(), expected, "{name}");
        assert_eq!(session_key::public_key(name).unwrap().len() * 2, key.len());
    }
}

#[test]
fn random_draws_build_a_blob() {
    let (family, public_key) = family_of("00:E69E7A996524AFAC");
    let (blob, _) =
        session_key::build_blob(family, &public_key, &[7u8; 20], &BlobDraws::random()).unwrap();
    assert_eq!(blob.len(), session_key::BLOB_LENGTH);
}

#[test]
fn wire_payloads_match_python() {
    use s7commplus::keyed;
    for case in cases(&vectors(), "wire") {
        let (family, public_key) = family_of(case["fingerprint"].as_str().unwrap());
        let session_id = case["session_id"].as_u64().unwrap() as u32;
        let security_key = keyed::security_key_struct(
            family,
            &public_key,
            &hex(&case["session_key"]),
            &hex(&case["blob"]),
        );
        assert_eq!(
            to_hex(&security_key),
            case["security_key"].as_str().unwrap()
        );
        let setup = keyed::setup_session_payload(
            session_id,
            &hex(&case["server_session_version"]),
            &security_key,
        );
        assert_eq!(to_hex(&setup), case["setup_payload"].as_str().unwrap());
        assert_eq!(
            to_hex(&keyed::activation_payload(session_id, 3)),
            case["activation_payload"].as_str().unwrap()
        );
        assert_eq!(
            to_hex(&keyed::challenge_read_payload(family, session_id, 4)),
            case["challenge_read_payload"].as_str().unwrap()
        );
        let renewal = s7commplus::message::set_variable_payload(
            session_id,
            keyed::SESSION_SETUP_LEGITIMATION,
            &security_key,
        );
        assert_eq!(to_hex(&renewal), case["renewal_payload"].as_str().unwrap());
        let answer: Vec<u8> = (0..=247u8).collect();
        assert_eq!(
            to_hex(&keyed::legitimation_payload(session_id, &answer)),
            case["legitimation_payload"].as_str().unwrap()
        );
    }
}
