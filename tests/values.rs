//! Tag value conversions, with the bytes s7commplus `values.encode` gives for the same
//! values (s7commplus 417562b), and struct and array assembly.

use s7commplus::browse::softdatatype as sdt;
use s7commplus::catalog::{write_form, write_value, WriteForm};
use s7commplus::tree::Value;
use s7commplus::values::{assemble, decode, encode, split, Date, DateTime, TagValue, ValueError};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn dt(
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    nanosecond: u32,
) -> TagValue {
    TagValue::DateTime(DateTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanosecond,
    })
}

#[test]
fn encodings_match_s7commplus_and_decode_back() {
    let cases = [
        (
            sdt::DATE,
            TagValue::Date(Date {
                year: 2024,
                month: 2,
                day: 29,
            }),
            0,
            "30bd",
        ),
        (sdt::TIME, TagValue::Duration(-1_500_000_000), 0, "fffffa24"),
        (
            sdt::LTIME,
            TagValue::Duration(1_234_567_000),
            0,
            "000000004995ff58",
        ),
        (sdt::S5TIME, TagValue::Duration(90_000_000_000), 0, "1900"),
        (
            sdt::S5TIME,
            TagValue::Duration(9_990_000_000_000),
            0,
            "3999",
        ),
        (
            sdt::TIMEOFDAY,
            TagValue::TimeOfDay(49_510_250_000_000),
            0,
            "02f3776a",
        ),
        (
            sdt::LTOD,
            TagValue::TimeOfDay(86_399_999_999_000),
            0,
            "00004e94914efc18",
        ),
        (
            sdt::LDT,
            dt(2025, 12, 6, 5, 46, 40, 123_456_000),
            0,
            "187e8a2613ec4a00",
        ),
        (
            sdt::DATEANDTIME,
            dt(2024, 2, 29, 13, 45, 10, 123_000_000),
            0,
            "2402291345101235",
        ),
        (
            sdt::DATEANDTIME,
            dt(1999, 12, 31, 23, 59, 59, 999_000_000),
            0,
            "9912312359599996",
        ),
        (
            sdt::STRING,
            TagValue::String("abc".into()),
            5,
            "05036162630000",
        ),
        (
            sdt::WSTRING,
            TagValue::String("日本".into()),
            5,
            "0005000265e5672c000000000000",
        ),
        (sdt::INT, TagValue::Int(-2), 0, "fffe"),
        (
            sdt::ULINT,
            TagValue::Int(u64::MAX.into()),
            0,
            "ffffffffffffffff",
        ),
        (sdt::REAL, TagValue::Float(1.5), 0, "3fc00000"),
        (sdt::BOOL, TagValue::Bool(true), 0, "01"),
        (sdt::CHAR, TagValue::Char('é'), 0, "e9"),
        (sdt::WCHAR, TagValue::Char('€'), 0, "20ac"),
    ];
    for (code, value, length, expected) in cases {
        let raw = encode(code, &value, length).unwrap();
        assert_eq!(raw, unhex(expected), "{code} {value:?}");
        assert_eq!(decode(code, &raw), value, "{code} {expected}");
    }
}

#[test]
fn refusals() {
    assert!(matches!(
        encode(sdt::INT, &TagValue::Int(40_000), 0),
        Err(ValueError::Range(_))
    ));
    assert!(matches!(
        encode(sdt::INT, &TagValue::Float(1.0), 0),
        Err(ValueError::Type(_))
    ));
    assert!(matches!(
        encode(sdt::STRING, &TagValue::String("x".into()), 0),
        Err(ValueError::Range(_))
    ));
    assert!(matches!(
        encode(sdt::STRING, &TagValue::String("toolong".into()), 3),
        Err(ValueError::Range(_))
    ));
    assert!(matches!(
        encode(sdt::TIME, &TagValue::Duration(1), 0),
        Err(ValueError::Range(_))
    ));
    assert!(matches!(
        encode(sdt::DATEANDTIME, &dt(2090, 1, 1, 0, 0, 0, 0), 0),
        Err(ValueError::Range(_))
    ));
    assert!(matches!(
        encode(
            sdt::DATE,
            &TagValue::Date(Date {
                year: 2023,
                month: 2,
                day: 29
            }),
            0
        ),
        Err(ValueError::Range(_))
    ));
    assert!(matches!(
        encode(sdt::S5TIME, &TagValue::Int(10_001), 0),
        Err(ValueError::Range(_))
    ));
    // Bytes that are not a value of the type stay raw.
    assert_eq!(decode(sdt::INT, &[1]), TagValue::Raw(vec![1]));
    assert_eq!(
        decode(sdt::DATEANDTIME, &unhex("2413291345101235")),
        TagValue::Raw(unhex("2413291345101235"))
    );
    assert_eq!(
        decode(sdt::STRING, &[2, 3, b'a', b'b', b'c']),
        TagValue::Raw(vec![2, 3, b'a', b'b', b'c'])
    );
}

#[test]
fn write_forms() {
    assert_eq!(write_form(sdt::CHAR), Some(WriteForm::Scalar(0x02)));
    assert_eq!(write_form(sdt::STRING), Some(WriteForm::Array(0x02)));
    assert_eq!(write_form(sdt::WSTRING), Some(WriteForm::Array(0x03)));
    assert_eq!(write_form(sdt::DATEANDTIME), Some(WriteForm::Array(0x02)));
    assert_eq!(write_form(sdt::LTIME), Some(WriteForm::Scalar(0x11)));
    assert_eq!(write_form(sdt::DTL), None);
    let mut out = Vec::new();
    write_value(WriteForm::Scalar(0x08), &unhex("fffffffe"))
        .unwrap()
        .encode(&mut out);
    // A DINT goes out as a VLQ, like s7commplus encode_pvalue_typed.
    assert_eq!(out, unhex("00087e"));
    out.clear();
    write_value(WriteForm::Array(0x03), &unhex("000500020041"))
        .unwrap()
        .encode(&mut out);
    assert_eq!(out, unhex("1003030005000200 41".replace(' ', "").as_str()));
    assert!(write_value(WriteForm::Scalar(0x07), &[1]).is_err());
    assert!(write_value(WriteForm::Array(0x03), &[1, 2, 3]).is_err());
    let _: Value = write_value(WriteForm::Scalar(0x14), b"raw").unwrap();
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn structs_and_arrays() {
    let leaves = vec![
        ("DB.s.a".to_string(), TagValue::Int(1)),
        ("DB.s.arr[1]".to_string(), TagValue::Int(11)),
        ("DB.s.arr[0]".to_string(), TagValue::Int(10)),
        ("DB.s.m[0,1]".to_string(), TagValue::Int(2)),
        ("DB.s.m[0,0]".to_string(), TagValue::Int(1)),
        ("DB.s.m[1,0]".to_string(), TagValue::Int(3)),
        ("DB.s.m[1,1]".to_string(), TagValue::Int(4)),
    ];
    let value = assemble("DB.s", leaves.clone()).unwrap();
    let expected = TagValue::Struct(vec![
        ("a".into(), TagValue::Int(1)),
        (
            "arr".into(),
            TagValue::Array(vec![TagValue::Int(10), TagValue::Int(11)]),
        ),
        (
            "m".into(),
            TagValue::Array(vec![
                TagValue::Array(vec![TagValue::Int(1), TagValue::Int(2)]),
                TagValue::Array(vec![TagValue::Int(3), TagValue::Int(4)]),
            ]),
        ),
    ]);
    assert_eq!(value, expected);
    let leaf_names: Vec<String> = leaves.iter().map(|(n, _)| n.clone()).collect();
    let mut back = split("DB.s", &value, &leaf_names).unwrap();
    back.sort_by(|a, b| a.0.cmp(&b.0));
    let mut sorted = leaves;
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(back, sorted);

    // A struct may give some members; an unknown member or a short array is refused.
    let partial = TagValue::Struct(vec![("a".into(), TagValue::Int(5))]);
    assert_eq!(
        split("DB.s", &partial, &leaf_names).unwrap(),
        vec![("DB.s.a".to_string(), TagValue::Int(5))]
    );
    let unknown = TagValue::Struct(vec![("zz".into(), TagValue::Int(5))]);
    assert!(split("DB.s", &unknown, &leaf_names).is_err());
    let short = TagValue::Struct(vec![(
        "arr".into(),
        TagValue::Array(vec![TagValue::Int(1)]),
    )]);
    assert!(split("DB.s", &short, &leaf_names).is_err());
}

#[test]
fn dtl() {
    let members = [
        "YEAR",
        "MONTH",
        "DAY",
        "WEEKDAY",
        "HOUR",
        "MINUTE",
        "SECOND",
        "NANOSECOND",
    ];
    let fields = [2024, 2, 29, 5, 13, 45, 10, 123_456_789];
    let leaves: Vec<(String, TagValue)> = members
        .iter()
        .zip(fields)
        .map(|(m, v)| (format!("DB.t.{m}"), TagValue::Int(v)))
        .collect();
    let value = assemble("DB.t", leaves.clone()).unwrap();
    assert_eq!(value, dt(2024, 2, 29, 13, 45, 10, 123_456_789));
    // 2024-02-29 is a Thursday: weekday 5 with Sunday = 1.
    let leaf_names: Vec<String> = members.iter().map(|m| format!("DB.t.{m}")).collect();
    assert_eq!(split("DB.t", &value, &leaf_names).unwrap(), leaves);
    // A DateTime is a DTL only where the members are a DTL's.
    assert!(split("DB.s", &value, &names(&["DB.s.a"])).is_err());
}
