//! Requests compared byte for byte with the Python s7commplus client at the commit the
//! integration test pins (417562b). Each expected value was printed by the Python
//! builder named in the test.

use s7commplus::frame::encode_frame;
use s7commplus::message::{self, db_area, Address};
use s7commplus::protocol::version;
use s7commplus::pvalue;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn read_payload_v1() {
    // _build_read_payload([(1, 0, 4)], 1)
    let payload = message::get_multi_variables(&[Address::bytes(db_area(1), 0, 4)], version::V1);
    assert_eq!(
        payload,
        hex("0000000001070088d0b88001049376030004000004e88969001200000000896a001300896b00040000000000000000")
    );
}

#[test]
fn read_payload_v2_two_items() {
    // _build_read_payload([(1, 0, 4), (300, 1000, 20)], 2)
    let payload = message::get_multi_variables(
        &[
            Address::bytes(db_area(1), 0, 4),
            Address::bytes(db_area(300), 1000, 20),
        ],
        version::V2,
    );
    assert_eq!(
        payload,
        hex("00000000020e0088d0b880010493760300040088d0b8822c04937603876814000004e88969001200000000896a001300896b0004000000000000")
    );
}

#[test]
fn write_payload_v2_two_items() {
    // _build_write_payload([(1, 2, b"\x01\x02", BLOB), (7, 0, b"\xff", BLOB)], 2)
    let blob = |data: &[u8]| {
        let mut out = Vec::new();
        pvalue::encode_blob(&mut out, data);
        out
    };
    let payload = message::set_multi_variables(
        &[
            (Address::bytes(db_area(1), 2, 2), blob(&[1, 2])),
            (Address::bytes(db_area(7), 0, 1), blob(&[0xff])),
        ],
        version::V2,
    );
    assert_eq!(
        payload,
        hex("00000000020e0088d0b880010493760302020088d0b88007049376030001010014000201020200140001ff00000004e88969001200000000896a001300896b0004000000000000")
    );
}

#[test]
fn explore_request() {
    // _build_explore_request(3, [233, 2521])
    assert_eq!(
        message::explore_request(3, &[233, 2521]),
        hex("00000003000101000002816993590000000000")
    );
}

#[test]
fn session_setup_frame() {
    // _build_session_setup_frame(0x12345678, 2, <struct with a device string>, 1)
    let version_value = hex("00170000013a823f001503616263823b00040500");
    let request = message::session_setup_request(0x1234_5678, 2, &version_value, version::V1, None);
    assert_eq!(
        encode_frame(version::V2, &request),
        hex("72020046310000054200000002123456783412345678010182320100170000013a823f001500823b0004050000000004e88969001200000000896a001300896b0004000000000000000072020000")
    );
}

#[test]
fn create_object_frame() {
    // SessionCore._encode_create_object() with sequence number 1
    let request = message::create_object_request(1, "s7commplus");
    assert_eq!(
        encode_frame(version::V1, &request),
        hex("720100b031000004ca0000000100000120360000011d00040000000000a1000000d3821f0000a3816900150a7337636f6d6d706c7573a38221001513313a3a3a362e303a3a7337636f6d6d706c7573a3822800150a7337636f6d6d706c7573a38229001500a3822a00150a7337636f6d6d706c7573a3822b000401a3822c001280c3c901a3822d001500a1000000d3817f0000a38169001515537562736372697074696f6e436f6e7461696e6572a2a20000000072010000")
    );
}
