//! Subscription and alarm requests, byte for byte against what s7commplus builds
//! (`build_subscription_request`, `build_alarm_subscription_request`,
//! `build_alarm_explore_request`, `build_delete_subscription_request`), and alarm
//! text interpolation against `_interpolate_associated_values`.

use s7commplus::alarm::{alarm_explore_payload, alarm_subscription_request, interpolate};
use s7commplus::message::QualifierForm;
use s7commplus::subscription::{
    SubscriptionItem, delete_object_payload, is_s7_1200, subscription_request,
};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn data_subscription_request() {
    let mut second = SubscriptionItem::new(0x52, vec![3]);
    second.reference_id = 9;
    second.symbol_crc = 0x1234;
    let items = [
        SubscriptionItem::from_access_sequence("8A0E0007.A.2").unwrap(),
        second,
    ];
    let (payload, tail) =
        subscription_request(0x7000_0001, &items, 250, 10, 3, 0x7fff_c002).unwrap();
    assert_eq!(
        payload,
        unhex(
            "7000000100040000000000a17fffc00287690000a38169001517537562736372697074696f6e5f32313437343637323636a3883a000200a3876a00030000a3876b000900a38810000214a38811000101a3881820041288808c800000028880908003010088d0b880070093760a028880908002090052a4349d1803a388190004817aa3881b000200a3881c000200a3881d0007000aa3881e0003ffffa3881f000200a200000000"
        )
    );
    assert_eq!(tail, 156);
}

#[test]
fn access_sequences() {
    let item = SubscriptionItem::from_access_sequence("8A0E0007.A.2").unwrap();
    assert_eq!((item.access_area, item.lids), (0x8a0e_0007, vec![0xa, 2]));
    assert!(SubscriptionItem::from_access_sequence("8A0E0007").is_err());
    assert!(SubscriptionItem::from_access_sequence("8A0E0007..2").is_err());
    assert!(SubscriptionItem::from_access_sequence("zz.2").is_err());
}

#[test]
fn delete_requests() {
    assert_eq!(
        delete_object_payload(0x7000_0005, QualifierForm::Fixed),
        unhex("7000000500000004e88969001200000000896a001300896b00040000000000000000")
    );
    assert_eq!(
        delete_object_payload(0x7000_0005, QualifierForm::Vlq),
        unhex("7000000500000004e88969001200000000896a001300896b0004000000000000")
    );
}

#[test]
fn alarm_requests() {
    assert_eq!(
        alarm_subscription_request(0x7000_0001, Some(&[1031, 1033]), Some(&[1, 2]), 10, true)
            .unwrap(),
        unhex(
            "7000000100040000000000a17fffc00187690000a38169001517537562736372697074696f6e5f32313437343637323635a3883a000202a3876a00030000a3876b000900a38810000202a38811000101a3881820040388808480000000a38819000400a3881a000400a3881b000200a3881c000200a3881d0007000aa3881e0003ffffa15101000194660000a381690015125337704472697665725f416c61726d696e67a3876d000203a3946310030a0000000000000000000000000000000000000000a3bc3320030200010002a3bf7520040288078809a3bf6d000101a4946400000008a2a200000000"
        )
    );
    assert_eq!(
        alarm_subscription_request(0x7000_0001, None, None, -1, false).unwrap(),
        unhex(
            "7000000100040000000000a17fffc00187690000a38169001517537562736372697074696f6e5f32313437343637323635a3883a000202a3876a00030000a3876b000900a38810000202a38811000101a3881820040388808480000000a38819000400a3881a000400a3881b000200a3881c000200a3881d0007ffffa3881e0003ffffa15101000194660000a381690015125337704472697665725f416c61726d696e67a3876d000203a3946310030a0000000000000000000000000000000000000000a4946400000008a2a200000000"
        )
    );
    assert!(alarm_subscription_request(1, Some(&[1031]), None, 10, false).is_err());
    assert_eq!(
        alarm_explore_payload(),
        unhex("00000008946b010100000a946e946f9470947194759f6fbd058169bd6d951b0000000000")
    );
}

#[test]
fn alarm_text_interpolation() {
    let values = [
        (0x0200_0008, unhex("41b40000")),
        (0x0200_0005, unhex("fffe")),
        (0x0200_0013, b"\x0a\x03abc".to_vec()),
        (0x0200_0004, unhex("00ff")),
    ];
    assert_eq!(
        interpolate(
            "T=@0%5.1f@ C @1%d@ s=@2%s@ x=@3%04X@ @9%d@ @@ @0%q@",
            &values
        ),
        "T= 22.5 C -2 s=abc x=00FF @9%d@ @@ @0%q@"
    );
}

#[test]
fn s7_1200_device_strings() {
    assert!(is_s7_1200("1;6ES7 214-1AG40-0XB0 ;V4.2"));
    assert!(is_s7_1200("6AG1 211-1AE40-2XB0"));
    assert!(!is_s7_1200("1;6ES7 512-1DK01-0AB0 ;V2.9"));
    assert!(!is_s7_1200("1;6ES7 SIM-01200-VPLC ;V4.2"));
}

/// Corpus case alarm-002 (lean-s7commplus conformance/v1), with the fields
/// s7commplus `parse_alarm_notification` reports for it.
#[test]
fn alarm_notification_fields() {
    use s7commplus::alarm::{AlarmState, decode};
    use s7commplus::cursor::Cursor;
    let message = unhex(
        "3311223344000000000000050c010011223344000081a18a7e000194790000a3946e000d8a7e0001002a0000a3946f000203a3947000030100a39f6f000801a3bd6d000411a381690015064d6f746f7231a3bd0500140003686d69a39471001700000a719b13001000000000075bcd159b141014060109747970652d696e666f9080800500000000000000000302000401000100010090a8817e0000000000000000030bfe093d46362b53322d473100a2a18a7e000194790000a3946e000d8a7e0001002a0000a3946f000203a3947000030100a39f6f000801a3bd6d000411a381690015064d6f746f7231a3bd0500140003686d69a39471001700000a719b13001000000000075bcd159b141014060109747970652d696e666f9080800500000000000000000302000401000100010090a8817e0000000000000000030bfe093d46362b53322d473100a3951b4014a09c80010004496e666fa09c80020011416c61726d204031256440204035257340a0a480020005416c65727400a2",
    );
    let notification = decode(&mut Cursor::new(&message)).unwrap();
    let alarms = notification.alarms(None);
    assert_eq!(alarms.len(), 2);
    let alarm = &alarms[1];
    assert_eq!(alarm.cpu_alarm_id, 9979413828597317632);
    assert_eq!(
        (
            alarm.all_states_info,
            alarm.domain,
            alarm.message_type,
            alarm.sequence_counter
        ),
        (3, 256, 1, 17)
    );
    assert_eq!(alarm.name, "Motor1");
    assert_eq!(alarm.state, AlarmState::Coming);
    assert_eq!(
        (alarm.timestamp, alarm.acknowledge_timestamp),
        (Some(123456789), None)
    );
    assert_eq!(alarm.hmi_info, b"hmi");
    let values: Vec<&[u8]> = alarm
        .associated_values
        .iter()
        .map(|(_, v)| v.as_slice())
        .collect();
    assert_eq!(
        values,
        [
            &b"type-info"[..],
            b"\x00\x04",
            b"",
            b"",
            b"",
            b"\xfe\t=F6+S2-G1"
        ]
    );
    assert!(alarms[0].texts.is_empty());
    assert_eq!(alarm.texts[&1031].info_text, "Info");
    assert_eq!(alarm.texts[&1031].alarm_text, "Alarm 4 =F6+S2-G1");
    assert_eq!(alarm.texts[&1031].additional_texts, vec![String::new(); 9]);
    assert_eq!(alarm.texts[&1033].alarm_text, "Alert");
    assert_eq!(notification.alarms(Some(&[1033]))[1].texts.len(), 1);
}
