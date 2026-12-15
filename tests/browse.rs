//! `browse` flattening against s7commplus: the type-info reply of an S7-1500
//! (`DB_AllTypes_Std`, s7commplus tests/fixtures/s7_1500_db_alltypes_std.py) and the
//! tags s7commplus `typeinfo.build_tree`/`build_flat_list` make of it.

use s7commplus::browse::{PROCESS_AREAS, Root, build, type_objects_from_explore};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn alltypes_std_matches_s7commplus() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/browse_alltypes_std.json")).unwrap();
    let objects =
        type_objects_from_explore(&unhex(fixture["explore_reply"].as_str().unwrap())).unwrap();
    let mut roots = vec![Root {
        name: "DB_AllTypes_Std".into(),
        access_id: 0x8a0e_0029,
        type_info_rid: 0x9200_0029,
    }];
    roots.extend(PROCESS_AREAS.iter().map(|(n, a, t)| Root {
        name: (*n).into(),
        access_id: *a,
        type_info_rid: *t,
    }));
    let tags = build(&roots, &objects);
    let expected = fixture["tags"].as_array().unwrap();
    assert_eq!(tags.len(), expected.len());
    for (tag, e) in tags.iter().zip(expected) {
        let dims: Vec<(i32, u32)> = e[8]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| (d[0].as_i64().unwrap() as i32, d[1].as_u64().unwrap() as u32))
            .collect();
        assert_eq!(
            (
                tag.name.as_str(),
                tag.access_sequence.as_str(),
                u64::from(tag.softdatatype),
                u64::from(tag.opt_address),
                u64::from(tag.opt_bitoffset),
                u64::from(tag.nonopt_address),
                u64::from(tag.nonopt_bitoffset),
                u64::from(tag.symbol_crc),
                tag.array_dimensions.clone(),
                u64::from(tag.string_length),
            ),
            (
                e[0].as_str().unwrap(),
                e[1].as_str().unwrap(),
                e[2].as_u64().unwrap(),
                e[3].as_u64().unwrap(),
                e[4].as_u64().unwrap(),
                e[5].as_u64().unwrap(),
                e[6].as_u64().unwrap(),
                e[7].as_u64().unwrap(),
                dims,
                e[9].as_u64().unwrap(),
            ),
            "{}",
            tag.name
        );
    }
}
