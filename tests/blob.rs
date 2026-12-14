//! zlib streams with and without a preset dictionary. The LineComm stream is what
//! s7commplus `compress_blob` makes of the text (s7commplus 417562b).

use s7commplus::blob::{
    decompress_blob, dictionary, find_and_decompress, find_preset_stream, preset_headers,
    preset_streams, BlobError, PRESETS,
};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

const LINE_COMM: &str = "787d3c55436ac3e634a810d43c43a0226ce6804d50b2f3cd2fc92f52282e484d4db1d187abb3b3d1879a826021590100ba622a1c";
#[cfg_attr(not(feature = "zlib-dicts"), allow(dead_code))]
const TEXT: &str =
    "<CommentDictionary><Comment Path=\"1\"><DictEntry Language=\"en-US\">Motor speed</DictEntry></Comment></CommentDictionary>";

#[test]
fn standard_stream() {
    let mut data = vec![0xa1, 0x00];
    data.extend(unhex("789cb371c94fb62bc849ccccb3d10731012e3c0564"));
    assert_eq!(
        find_and_decompress(&data).as_deref(),
        Some("<Doc>plain</Doc>")
    );
    assert_eq!(decompress_blob(&[0x78]), Err(BlobError::Corrupt));
}

#[test]
fn headers_are_found_without_the_dictionaries() {
    let mut data = vec![0x12, 0x34];
    data.extend(unhex(LINE_COMM));
    let headers = preset_headers(&data);
    assert_eq!(headers.len(), 1);
    assert_eq!(
        (headers[0].0, headers[0].1.kind, headers[0].1.version),
        (2, "LineComm", 0x9800_0001)
    );
    assert_eq!(find_preset_stream(&data, &["IdentES", "LineComm"]), Some(2));
    assert_eq!(PRESETS.len(), 19);
}

#[cfg(not(feature = "zlib-dicts"))]
#[test]
fn without_the_feature_a_preset_stream_needs_it() {
    assert_eq!(
        decompress_blob(&unhex(LINE_COMM)),
        Err(BlobError::UnknownDictionary(0x3c55_436a))
    );
    assert!(preset_streams(&unhex(LINE_COMM)).is_empty());
    assert_eq!(dictionary(0x3c55_436a), None);
}

#[cfg(feature = "zlib-dicts")]
#[test]
fn with_the_feature() {
    assert_eq!(decompress_blob(&unhex(LINE_COMM)).as_deref(), Ok(TEXT));
    let mut data = vec![0x00];
    data.extend(unhex(LINE_COMM));
    let streams = preset_streams(&data);
    assert_eq!(streams.len(), 1);
    assert_eq!((streams[0].offset, streams[0].text.as_str()), (1, TEXT));
    // Every embedded dictionary has the Adler-32 it is filed under.
    for preset in PRESETS {
        let d = dictionary(preset.adler).unwrap();
        let (mut a, mut b) = (1u32, 0u32);
        for byte in d {
            a = (a + u32::from(*byte)) % 65521;
            b = (b + a) % 65521;
        }
        assert_eq!(b << 16 | a, preset.adler, "{}", preset.kind);
    }
}
