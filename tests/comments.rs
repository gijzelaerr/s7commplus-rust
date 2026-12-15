//! Comment resolution, with the cases of s7commplus tests/test_comments.py.

use s7commplus::comments::{resolve_id_path, BlockInterface, Comments, Texts};
use std::collections::BTreeMap;

fn texts(pairs: &[(&str, &str)]) -> Texts {
    pairs
        .iter()
        .map(|(l, t)| (l.to_string(), t.to_string()))
        .collect()
}

fn comments(entries: &[(&str, &[(&str, &str)])]) -> Comments {
    Comments::new(
        entries
            .iter()
            .map(|(n, t)| (n.to_string(), texts(t)))
            .collect(),
    )
}

const DB1_INTERFACE: &str = concat!(
    r#"<BlockInterface><Part Kind="DBSource" Block="DB1"><Payload><Root>"#,
    r#"<Member ID="51" Name="level" RID="0x02000005" LID="1" StdO="0" />"#,
    r#"<Member ID="52" Name="motor" RID="0x91000001" Type='"Motor"' LID="2" StdO="2" />"#,
    r#"<Member ID="53" Name="limits" RID="0x02010005" Type="Array[0..2] of Int" LID="3" StdO="6" />"#,
    r#"<Member ID="54" Name="cfg" RID="0x00000000" SubPartIndex="0" LID="4" StdO="12" />"#,
    r#"</Root></Payload><SubParts><Part Kind="Structure"><Payload><Member>"#,
    r#"<Member ID="51" Name="gain" RID="0x02000008" LID="5" StdO="12" />"#,
    "</Member></Payload></Part></SubParts></Part></BlockInterface>"
);

const PUMP_SOURCE: &str = concat!(
    r#"<Part Kind="BlockSource" Block="Pump"><Payload><Root>"#,
    r#"<Member ID="5" Name="Static" SubPartIndex="0" StdO="0" />"#,
    r#"</Root></Payload><SubParts><Part Kind="StaticSection"><Payload><Member>"#,
    r#"<Member ID="51" Name="running" RID="0x02000001" LID="1" StdO="0" />"#,
    "</Member></Payload></Part></SubParts></Part>"
);

#[test]
fn parses_members_structs_and_types() {
    let interface = BlockInterface::from_xml(DB1_INTERFACE, 250_000, 64).unwrap();
    let names: Vec<(&str, &str, i64)> = interface
        .members
        .iter()
        .map(|m| (m.name.as_str(), m.data_type.as_str(), m.id))
        .collect();
    assert_eq!(
        names,
        [
            ("level", "Int", 51),
            ("motor", "\"Motor\"", 52),
            ("limits", "Array[0..2] of Int", 53),
            ("cfg", "Struct", 54)
        ]
    );
    assert_eq!(interface.members[3].fields[0].name, "gain");
    assert_eq!(interface.members[1].typed_block(), Some("Motor"));
    assert_eq!(interface.members[3].typed_block(), None);
    assert_eq!(interface.members[2].element_type(), "Int");
    assert_eq!(interface.references.iter().collect::<Vec<_>>(), ["Motor"]);
    assert_eq!(interface.source, None);
}

#[test]
fn an_instance_db_takes_the_members_of_its_fb() {
    let xml = format!(
        r#"<BlockInterface><Part Kind="Values" Block="DB2"><SubParts>{PUMP_SOURCE}</SubParts></Part></BlockInterface>"#
    );
    let interface = BlockInterface::from_xml(&xml, 250_000, 64).unwrap();
    assert_eq!(interface.source.as_deref(), Some("Pump"));
    assert_eq!(interface.kind.as_deref(), Some("BlockSource"));
    assert_eq!(interface.members.len(), 1);
    assert_eq!(interface.members[0].name, "running");
    assert_eq!(interface.members[0].section, "Static");
}

#[test]
fn limits_and_malformed_documents_are_errors() {
    assert!(BlockInterface::from_xml(DB1_INTERFACE, 3, 64).is_err());
    assert!(BlockInterface::from_xml("<BlockInterface>", 10, 64).is_err());
    assert!(
        BlockInterface::from_xml(&DB1_INTERFACE.replace("LID=\"1\"", "LID=\"x\""), 10, 64).is_err()
    );
}

#[test]
fn resolves_id_paths() {
    let interface = BlockInterface::from_xml(DB1_INTERFACE, 250_000, 64).unwrap();
    let motor = BlockInterface::from_xml(
        r#"<BlockInterface><Part Kind="DataTypeSource" Block="Motor"><Payload><Root><Member ID="51" Name="speed" RID="0x02000008" /></Root></Payload></Part></BlockInterface>"#,
        100,
        8,
    )
    .unwrap();
    let mut types = BTreeMap::new();
    types.insert("Motor".to_string(), motor.members);
    let resolve = |path: &str| resolve_id_path(&interface.members, path, &types);
    assert_eq!(resolve("51").as_deref(), Some("level"));
    assert_eq!(resolve("54:51").as_deref(), Some("cfg.gain"));
    assert_eq!(resolve("52:51").as_deref(), Some("motor.speed"));
    assert_eq!(resolve("53[2]").as_deref(), Some("limits[2]"));
    assert_eq!(resolve("53[2,1]"), None);
    assert_eq!(resolve("51[0]"), None);
    assert_eq!(resolve("99"), None);
    assert_eq!(resolve("0"), None);
    assert_eq!(resolve("5x"), None);
    assert_eq!(resolve("12345678901"), None);
}

#[test]
fn tag_interfaces_key_tags_by_lid() {
    let tags = BlockInterface::from_tag_xml([concat!(
        r#"<IdentContainer><Ident Name="Start" LID="7"><SimpleType>Bool</SimpleType></Ident><Ident Name="Stop" LID="x" />"#,
        r#"<Ident Name="Drive" LID="9"><UserDataType>Motor</UserDataType></Ident></IdentContainer>"#
    )])
    .unwrap();
    let names: Vec<(&str, i64, &str)> = tags
        .members
        .iter()
        .map(|m| (m.name.as_str(), m.id, m.data_type.as_str()))
        .collect();
    assert_eq!(names, [("Start", 7, ""), ("Drive", 9, "\"Motor\"")]);
}

#[test]
fn find_falls_back_to_the_field_of_every_element() {
    let c = comments(&[
        ("DB1.motors", &[("en-US", "Motors")]),
        ("DB1.motors.speed", &[("en-US", "Motor speed")]),
        ("DB1.motors[2].speed", &[("en-US", "Second motor speed")]),
    ]);
    assert_eq!(
        c.find("DB1.motors[1].speed", None).as_deref(),
        Some("Motor speed")
    );
    assert_eq!(
        c.find("DB1.motors[1,2].speed[3]", None).as_deref(),
        Some("Motor speed")
    );
    assert_eq!(
        c.find("DB1.motors[2].speed", None).as_deref(),
        Some("Second motor speed")
    );
    assert_eq!(c.find("DB1.motors[1].current", None), None);
    assert_eq!(c.find("[0]", None), None);
}

#[test]
fn find_prefers_the_inner_array() {
    let c = comments(&[
        ("DB1.motors.speeds", &[("en-US", "All speeds")]),
        ("DB1.motors.speeds[2]", &[("en-US", "Second speed")]),
        (
            "DB1.motors[3].speeds",
            &[("en-US", "Speeds of the third motor")],
        ),
    ]);
    assert_eq!(
        c.find("DB1.motors[1].speeds[2]", None).as_deref(),
        Some("Second speed")
    );
    assert_eq!(
        c.find("DB1.motors[1].speeds[1]", None).as_deref(),
        Some("All speeds")
    );
    assert_eq!(
        c.find("DB1.motors[3].speeds[2]", None).as_deref(),
        Some("Speeds of the third motor")
    );
    let grid = comments(&[
        ("DB.Grid", &[("en-US", "Grid")]),
        ("DB.Grid[10,1].x", &[("en-US", "First x")]),
    ]);
    assert_eq!(grid.find("DB.Grid[11,3]", None).as_deref(), Some("Grid"));
    assert_eq!(grid.find("DB.Grid[10,2].x", None), None);
}

#[test]
fn find_is_quick_for_many_indexes() {
    let c = comments(&[(&format!("DB{}", ".y".repeat(60)), &[("en-US", "y")])]);
    assert_eq!(
        c.find(&format!("DB{}", ".y[0]".repeat(60)), None)
            .as_deref(),
        Some("y")
    );
    assert_eq!(c.find(&format!("DB{}", ".z[0]".repeat(60)), None), None);
}

#[test]
fn languages_default_to_the_first_seen() {
    let c = comments(&[
        ("DB1.values", &[("de-DE", "Werte")]),
        ("DB1.values[1]", &[("en-US", "First value")]),
    ]);
    assert_eq!(
        c.find("DB1.values[1]", Some("de-DE")).as_deref(),
        Some("Werte")
    );
    assert_eq!(c.find("DB1.values[1]", None).as_deref(), Some("Werte"));
    assert_eq!(
        c.languages("DB1.values[1]"),
        texts(&[("en-US", "First value"), ("de-DE", "Werte")])
    );
    assert!(c.languages("DB1.other[2]").is_empty());
    let c = comments(&[
        ("DB.a", &[("en-US", "A"), ("de-DE", "A-de")]),
        ("DB.b", &[("de-DE", "B-de"), ("en-US", "B")]),
        ("DB.c", &[("de-DE", "C-de")]),
        ("DB.d", &[]),
    ]);
    assert_eq!(c.languages_present, ["en-US", "de-DE"]);
    assert_eq!(c.get("DB.b"), Some("B"));
    assert_eq!(c.get("DB.c"), Some("C-de"));
    assert_eq!(c.get("DB.d"), None);
    assert_eq!(c.len(), 3);
}
