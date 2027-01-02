//! Replies of real CPUs about their program and use (`tests/data/lab_program.txt`, which says
//! where they come from), and text lists in alarm texts.

use s7commplus::alarm::interpolate_with;
use s7commplus::cpu_usage::{
    self, CommunicationLimits, CycleTime, MEMORY_CARD_VARIABLES, MEMORY_VARIABLES, MemoryArea,
    MemoryUsage,
};
use s7commplus::message::explore_trees;
use s7commplus::text_library::{TextList, TextLists, parse_languages};
use s7commplus::trace::parse_traces;
use std::time::Duration;

/// A reply by CPU and what it is.
fn lab(name: &str) -> Vec<u8> {
    let line = include_str!("data/lab_program.txt")
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('\t'))
        .unwrap_or_else(|| panic!("no reply {name:?}"));
    let hex = line.split('\t').nth(1).unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn values(name: &str, count: usize) -> Vec<Option<i128>> {
    cpu_usage::variables_from_reply(&lab(name), count)
        .unwrap()
        .1
}

#[test]
fn communication_limits_of_real_cpus() {
    let limits =
        |name| CommunicationLimits::from_values(&values(name, s7commplus::cpu_usage::LIMIT_COUNT));
    assert_eq!(
        limits("CPU 1511-1 PN limits and what is free"),
        CommunicationLimits {
            tags_per_read: Some(250),
            tags_per_write: Some(2000),
            subscriptions: Some(524_288),
            ..CommunicationLimits::default()
        }
    );
    assert_eq!(
        limits("CPU 1211C limits"),
        CommunicationLimits {
            tags_per_read: Some(40),
            tags_per_write: Some(400),
            subscriptions: Some(102_400),
            subscribed_tags: Some(50),
            subscribed_tags_free: Some(50),
            ..CommunicationLimits::default()
        }
    );
}

#[test]
fn cycle_time_and_memory_of_real_cpus() {
    let milliseconds = |n| Some(Duration::from_millis(n));
    assert_eq!(
        CycleTime::from_values(&values("CPU 1211C cycle time", 5)),
        CycleTime {
            current: milliseconds(1),
            shortest: milliseconds(1),
            longest: milliseconds(2),
            minimum: milliseconds(0),
            monitoring: milliseconds(150),
        }
    );
    let usage = |cpu: &str| {
        MemoryUsage::from_values(
            &values(&format!("{cpu} memory"), MEMORY_VARIABLES.len()),
            &values(&format!("{cpu} memory card"), MEMORY_CARD_VARIABLES.len()),
        )
    };
    let area = |total, used| Some(MemoryArea { total, used });
    assert_eq!(
        usage("CPU 1211C"),
        MemoryUsage {
            load: area(1_048_576, 250_183),
            work: area(76_800, 28_801),
            code: None,
            data: None,
            retain: area(14_336, 1656),
        }
    );
    // An S7-1500's load memory is its memory card.
    assert_eq!(
        usage("CPU 1511-1 PN").load.map(|a| a.total),
        Some(4_204_544)
    );
}

/// An S7-1500 sends its languages as an array with the flags 0x20, an S7-1200 only as the
/// objects of their texts.
#[test]
fn languages_and_traces_of_real_cpus() {
    let trees = |name| explore_trees(&lab(name)).unwrap();
    assert_eq!(
        parse_languages(&trees("CPU 1211C languages")).unwrap(),
        [1031]
    );
    assert_eq!(
        parse_languages(&trees("CPU 1511-1 PN languages")).unwrap(),
        [1031, 1033]
    );
    assert_eq!(
        parse_traces(&trees("CPU 1511-1 PN trace jobs")).unwrap(),
        []
    );
}

#[test]
fn text_lists_in_alarm_texts() {
    let list = |number, language_id, texts: &[(u16, &str)]| TextList {
        number,
        language_id,
        texts: texts.iter().map(|(v, t)| (*v, t.to_string())).collect(),
    };
    let mut lists = TextLists {
        languages: vec![1031],
        lists: vec![
            list(2, 1031, &[(4, "STOP"), (8, "RUN @1%d@")]),
            list(3, 0, &[(8, "@1%t#3@")]),
        ],
        names: vec![("Modes".into(), 2)],
    };
    let word = [(0x0200_0004, vec![0, 8])];
    for (text, shown) in [
        ("@1%t#2K@ @1%t#Modes@", "@1%t#2K@ @1%t#Modes@"),
        ("@0%t#2K@, @0%t#Modes@ a@b", "RUN @1%d@, RUN @1%d@ a@b"),
        ("@0%t#3@", "@1%t#3@"),
        ("@0%t#9@", "@0%t#9@"),
        ("@0%04x@ @0%99999d@", "0008 @0%99999d@"),
    ] {
        assert_eq!(interpolate_with(text, &word, Some(&lists), 1031), shown);
    }
    // A list whose text uses the list itself ends at the greatest depth.
    lists.lists[1].texts[0].1 = "@0%t#3@".into();
    assert_eq!(
        interpolate_with("@0%t#3@", &word, Some(&lists), 1031),
        "@0%t#3@"
    );
    lists.lists[1].texts[0].1 = "@0%t#3@".repeat(20);
    assert!(interpolate_with("@0%t#3@", &word, Some(&lists), 1031).len() < 200_000);
}

/// A system diagnostics alarm has one block of bytes, whose elements a token names; expected
/// texts from s7commplus `_interpolate_associated_values`.
#[test]
fn packed_values_in_alarm_texts() {
    let mut bytes = vec![0x12, 0xff, 0x80, 0x01];
    bytes.extend(1.5f32.to_be_bytes());
    bytes.extend(b"\0Motor1\0");
    let values = [(0, vec![1, 2]), (0, bytes)];
    for (text, shown) in [
        ("@2W%d@ @2W%u@ @2W%x@", "-32767 32769 8001"),
        ("@1Y%2X@-@2Y%2X@", "12-FF"),
        ("@2R%.2f@ @2R%g@ @2R%e@", "1.50 1.5 1.500000e+00"),
        ("@5O%d@ @3%d@ @0W%d@", "@5O%d@ @3%d@ @0W%d@"),
        ("@1B%b@ @1B%#x@ @1B%-5d|@", "10010 0x12 18   |"),
    ] {
        assert_eq!(interpolate_with(text, &values, None, 0), shown);
    }
}

/// Typed values as Python's `%` shows them.
#[test]
fn typed_values_in_alarm_texts() {
    let values = [
        (0x0200_0001, vec![1]),
        (0x0200_0005, vec![0xff, 0xfe]),
        (0x0200_0030, 1e-7f64.to_be_bytes().to_vec()),
        (0x0200_0030, (-123_456.5f64).to_be_bytes().to_vec()),
        (0x0200_0030, f64::INFINITY.to_be_bytes().to_vec()),
    ];
    for (text, shown) in [
        ("@0%s@ @0%d@", "True 1"),
        ("@1%x@ @1%#X@ @1%+05d@", "fffe 0XFFFE -0002"),
        ("@2%s@ @2%g@ @2%.1E@", "1e-07 1e-07 1.0E-07"),
        (
            "@3%s@ @3%g@ @3%.3g@ @3%012.2f@",
            "-123456.5 -123456 -1.23e+05 -00123456.50",
        ),
        ("@4%s@ @4%f@ @4%d@", "inf inf @4%d@"),
    ] {
        assert_eq!(interpolate_with(text, &values, None, 0), shown);
    }
}
