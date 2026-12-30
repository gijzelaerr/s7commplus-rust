//! Operating-state, clock and identification requests, byte for byte against
//! s7commplus (`_build_set_operating_state_payload`, `clock_write_payload`,
//! `clock_read_payload`, `_build_explore_request`, `identification_reads`).

use s7commplus::device::*;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn requests() {
    assert_eq!(
        operating_state_payload(OperatingStateRequest::Stop),
        unhex("00000034019077000801000004e88969001200000000896a001300896b000400000000000000")
    );
    assert_eq!(
        operating_state_payload(OperatingStateRequest::Run),
        unhex("00000034019077000803000004e88969001200000000896a001300896b000400000000000000")
    );
    assert_eq!(
        clock_write_payload(1_765_000_000_123_456_000),
        unhex(
            "000000320192750010187e8a2613ec4a00000004e88969001200000000896a001300896b000400000000000000"
        )
    );
    assert_eq!(
        clock_read_payload(),
        unhex("000000322004019275000004e88969001200000000896a001300896b00040000000100000000")
    );
    assert_eq!(cpu_state_payload(), unhex("000000340001010000000000000000"));
    let reads: Vec<(u32, Vec<u8>)> = identification_reads();
    let expected = [
        (
            3753,
            "000000312004019d29000004e88969001200000000896a001300896b00040000000100000000",
        ),
        (
            4063,
            "000000312004019f5f000004e88969001200000000896a001300896b00040000000100000000",
        ),
        (
            4064,
            "000000312004019f60000004e88969001200000000896a001300896b00040000000100000000",
        ),
        (
            4065,
            "000000312004019f61000004e88969001200000000896a001300896b00040000000100000000",
        ),
        (
            233,
            "000000322004018169000004e88969001200000000896a001300896b00040000000100000000",
        ),
    ];
    assert_eq!(reads.len(), expected.len());
    for ((key, payload), (k, hex)) in reads.iter().zip(expected) {
        assert_eq!((*key, payload.clone()), (k, unhex(hex)));
    }
}

#[test]
fn refused_and_malformed_identification_replies() {
    let mut id = PlcIdentification::default();
    // ReturnValue ACCESS_DENIED-like nonzero: the read is skipped.
    add_identification_reply(&mut id, 4063, &unhex("8180808000")).unwrap();
    assert_eq!(id, PlcIdentification::default());
    // A WString where an I&M BLOB belongs is an error.
    assert!(add_identification_reply(&mut id, 3753, &unhex("0000150141")).is_err());
    // Truncated replies never panic.
    for n in 0..6 {
        let _ = add_identification_reply(&mut id, 3753, &unhex("000014000a0020")[..n]);
    }
}

/// The replies of a CPU 1214C (firmware V4.7.3) with no project loaded
/// (gijzelaerr/s7commplus-python#352).
#[test]
fn empty_im1_to_im3_records_are_skipped() {
    let mut id = PlcIdentification::default();
    for (key, reply) in [
        (4063, "0000001400000900000000"),
        (4064, "0000001400000b00000000"),
        (4065, "0000001400000d00000000"),
    ] {
        add_identification_reply(&mut id, key, &unhex(reply)).unwrap();
        // A record of one byte is still an error.
        assert!(
            add_identification_reply(&mut id, key, &unhex("000000140001000900000000")).is_err()
        );
    }
    assert_eq!(id, PlcIdentification::default());
    // So is an empty I&M0 record.
    assert!(add_identification_reply(&mut id, 3753, &unhex("0000001400000900000000")).is_err());
}
