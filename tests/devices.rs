//! The device table against s7commplus `devices.py` (tests/fixtures/devices.json,
//! written from it): every order number's family, and PAOM strings parsed.

use s7commplus::devices::{DEVICE_NAMES, device_family, device_name, parse_device_string};

fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!("fixtures/devices.json")).unwrap()
}

#[test]
fn families_match_python() {
    let fixture = fixture();
    let families = fixture["families"].as_array().unwrap();
    assert_eq!(families.len(), DEVICE_NAMES.len());
    for row in families {
        let order = row[0].as_str().unwrap();
        assert_eq!(device_family(order), row[1].as_str(), "{order}");
    }
}

#[test]
fn parses_device_strings_like_python() {
    for row in fixture()["parse"].as_array().unwrap() {
        let parsed = parse_device_string(row[0].as_str().unwrap());
        let expected = row[1].as_array().map(|f| {
            (
                f[0].as_str().unwrap().to_string(),
                f[1].as_str().unwrap().to_string(),
                f[2].as_str(),
                f[3].as_str(),
            )
        });
        let got = parsed.map(|p| (p.order_number, p.firmware, p.name, p.family));
        assert_eq!(got, expected, "{}", row[0]);
    }
    assert_eq!(
        device_name(" 1;6ES7 215-1AG40-0XB0 ;V4.2"),
        Some("CPU 1215C DC/DC/DC")
    );
}
