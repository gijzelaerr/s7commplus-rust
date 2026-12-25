//! Decompression of the zlib streams in which S7-1200/1500 PLCs send XML metadata
//! (interface descriptions, comments, IdentES), as s7commplus `blob_decompressor` does.
//!
//! Most streams are compressed against one of 19 Siemens preset dictionaries, named by
//! the Adler-32 in the zlib header. The dictionaries are LGPL-3.0-or-later data from
//! S7CommPlusDriver (see `zlib_dicts/NOTICE-S7CommPlusDriver`) and are embedded only
//! with the `zlib-dicts` feature; without it, [`dictionary`] finds none and streams
//! that need one fail with [`BlobError::UnknownDictionary`].

use crate::inflate::{Inflate, inflate};
use alloc::string::String;
use alloc::vec::Vec;

/// The identity of a preset dictionary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Preset {
    /// Adler-32 of the dictionary, the DICTID of the zlib header.
    pub adler: u32,
    /// Dictionary family, e.g. `LineComm` or `DebugInfo IntfDesc`.
    pub kind: &'static str,
    /// Dictionary version, e.g. `0x98000001`.
    pub version: u32,
}

/// The preset dictionaries the PLCs are known to use.
pub const PRESETS: &[Preset] = &[
    Preset {
        adler: 0x1398a37f,
        kind: "CompilerSettings",
        version: 0x90000001,
    },
    Preset {
        adler: 0x1bac39f0,
        kind: "DebugInfo",
        version: 0x90000001,
    },
    Preset {
        adler: 0x3c55436a,
        kind: "LineComm",
        version: 0x98000001,
    },
    Preset {
        adler: 0x4b8416f0,
        kind: "IntfDesc",
        version: 0x90000001,
    },
    Preset {
        adler: 0x5814b03b,
        kind: "IdentES",
        version: 0x98000001,
    },
    Preset {
        adler: 0x66052b13,
        kind: "DebugInfo IntfDesc",
        version: 0x98000001,
    },
    Preset {
        adler: 0x79b2bda3,
        kind: "LineComm",
        version: 0x90000001,
    },
    Preset {
        adler: 0x81d8db20,
        kind: "IdentES",
        version: 0x90000002,
    },
    Preset {
        adler: 0x845fc605,
        kind: "NWT",
        version: 0x98000001,
    },
    Preset {
        adler: 0x9b6a3a92,
        kind: "ExtRefData",
        version: 0x90000001,
    },
    Preset {
        adler: 0xab6fa31e,
        kind: "NWC",
        version: 0x90000001,
    },
    Preset {
        adler: 0xb0155ff8,
        kind: "IntRefData",
        version: 0x98000001,
    },
    Preset {
        adler: 0xc5d26ac3,
        kind: "NWC",
        version: 0x98000001,
    },
    Preset {
        adler: 0xce9b821b,
        kind: "IntfDescTag",
        version: 0x90000001,
    },
    Preset {
        adler: 0xda4a88f4,
        kind: "IntRefData",
        version: 0x90000001,
    },
    Preset {
        adler: 0xdf91b6bb,
        kind: "IdentES",
        version: 0x90000001,
    },
    Preset {
        adler: 0xe2729ea1,
        kind: "TagLineComm",
        version: 0x90000001,
    },
    Preset {
        adler: 0xefaeae49,
        kind: "BodyDesc",
        version: 0x90000001,
    },
    Preset {
        adler: 0xfd69ac74,
        kind: "NWT",
        version: 0x90000001,
    },
];

#[cfg(feature = "zlib-dicts")]
const DICTIONARIES: &[(u32, &[u8])] = &[
    (
        0x1398a37f,
        include_bytes!("../zlib_dicts/1398a37f_CompilerSettings_90000001.xml"),
    ),
    (
        0x1bac39f0,
        include_bytes!("../zlib_dicts/1bac39f0_DebugInfo_90000001.xml"),
    ),
    (
        0x3c55436a,
        include_bytes!("../zlib_dicts/3c55436a_LineComm_98000001.xml"),
    ),
    (
        0x4b8416f0,
        include_bytes!("../zlib_dicts/4b8416f0_IntfDesc_90000001.xml"),
    ),
    (
        0x5814b03b,
        include_bytes!("../zlib_dicts/5814b03b_IdentES_98000001.xml"),
    ),
    (
        0x66052b13,
        include_bytes!("../zlib_dicts/66052b13_DebugInfo_IntfDesc_98000001.xml"),
    ),
    (
        0x79b2bda3,
        include_bytes!("../zlib_dicts/79b2bda3_LineComm_90000001.xml"),
    ),
    (
        0x81d8db20,
        include_bytes!("../zlib_dicts/81d8db20_IdentES_90000002.xml"),
    ),
    (
        0x845fc605,
        include_bytes!("../zlib_dicts/845fc605_NWT_98000001.xml"),
    ),
    (
        0x9b6a3a92,
        include_bytes!("../zlib_dicts/9b6a3a92_ExtRefData_90000001.xml"),
    ),
    (
        0xab6fa31e,
        include_bytes!("../zlib_dicts/ab6fa31e_NWC_90000001.xml"),
    ),
    (
        0xb0155ff8,
        include_bytes!("../zlib_dicts/b0155ff8_IntRefData_98000001.xml"),
    ),
    (
        0xc5d26ac3,
        include_bytes!("../zlib_dicts/c5d26ac3_NWC_98000001.xml"),
    ),
    (
        0xce9b821b,
        include_bytes!("../zlib_dicts/ce9b821b_IntfDescTag_90000001.xml"),
    ),
    (
        0xda4a88f4,
        include_bytes!("../zlib_dicts/da4a88f4_IntRefData_90000001.xml"),
    ),
    (
        0xdf91b6bb,
        include_bytes!("../zlib_dicts/df91b6bb_IdentES_90000001.xml"),
    ),
    (
        0xe2729ea1,
        include_bytes!("../zlib_dicts/e2729ea1_TagLineComm_90000001.xml"),
    ),
    (
        0xefaeae49,
        include_bytes!("../zlib_dicts/efaeae49_BodyDesc_90000001.xml"),
    ),
    (
        0xfd69ac74,
        include_bytes!("../zlib_dicts/fd69ac74_NWT_90000001.xml"),
    ),
];

/// The preset of a dictionary Adler-32, if known.
pub fn preset(adler: u32) -> Option<Preset> {
    PRESETS.iter().find(|p| p.adler == adler).copied()
}

/// The dictionary with this Adler-32: `None` without the `zlib-dicts` feature.
pub fn dictionary(adler: u32) -> Option<&'static [u8]> {
    #[cfg(feature = "zlib-dicts")]
    {
        DICTIONARIES
            .iter()
            .find(|(a, _)| *a == adler)
            .map(|(_, d)| {
                let mut d: &[u8] = d;
                while let [rest @ .., b'\n'] = d {
                    d = rest;
                }
                d
            })
    }
    #[cfg(not(feature = "zlib-dicts"))]
    {
        let _ = adler;
        None
    }
}

/// Why a stream did not decompress.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlobError {
    /// The stream needs a preset dictionary this build does not have.
    UnknownDictionary(u32),
    /// Not a zlib stream, or corrupt.
    Corrupt,
    /// The text is not UTF-8.
    NotUtf8,
    /// The text is longer than the limit.
    TooLarge,
}

impl core::fmt::Display for BlobError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BlobError::UnknownDictionary(adler) => match preset(*adler) {
                Some(p) if cfg!(not(feature = "zlib-dicts")) => write!(
                    f,
                    "the stream needs the {} {:#010x} preset dictionary; build with the zlib-dicts feature",
                    p.kind, p.version
                ),
                _ => write!(f, "unknown zlib preset dictionary {adler:#010x}"),
            },
            BlobError::Corrupt => f.write_str("corrupt zlib stream"),
            BlobError::NotUtf8 => f.write_str("decompressed text is not UTF-8"),
            BlobError::TooLarge => f.write_str("decompressed text exceeds the limit"),
        }
    }
}

impl core::error::Error for BlobError {}

/// The most bytes one stream may decompress to.
pub const MAX_OUTPUT: usize = 64 << 20;

/// Inflates a raw deflate stream whose window starts with `dictionary`.
pub fn inflate_raw(
    deflate: &[u8],
    dictionary: &[u8],
    max_output: usize,
) -> Result<Vec<u8>, BlobError> {
    match inflate(deflate, dictionary, max_output) {
        (Inflate::Done, text, _) => Ok(text),
        (Inflate::TooLarge, _, _) => Err(BlobError::TooLarge),
        _ => Err(BlobError::Corrupt),
    }
}

/// Adler-32 (RFC 1950) of `data`.
pub fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    b << 16 | a
}

/// Decompresses the zlib stream at the start of `data` to text, with its preset
/// dictionary when the header asks for one. A stream without one must end with the
/// Adler-32 of its output, as `zlib.decompress` checks; after a preset-dictionary
/// stream's final block nothing is read. Bytes after the stream are ignored.
pub fn decompress_blob(data: &[u8]) -> Result<String, BlobError> {
    decompress_with(data, dictionary).map_err(|(error, _)| error)
}

/// [`decompress_blob`] with the dictionaries `lookup` finds by Adler-32. The flag tells
/// whether the error is a preset-dictionary stream cut short.
fn decompress_with<'d>(
    data: &[u8],
    lookup: impl Fn(u32) -> Option<&'d [u8]>,
) -> Result<String, (BlobError, bool)> {
    let corrupt = (BlobError::Corrupt, false);
    let [cmf, flg, ..] = *data else {
        return Err(corrupt);
    };
    if cmf & 0x0f != 8 || (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0 {
        return Err(corrupt);
    }
    let bytes = if flg & 0x20 != 0 {
        let header = data.get(2..6).ok_or(corrupt.clone())?;
        let adler = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let dict = lookup(adler).ok_or((BlobError::UnknownDictionary(adler), false))?;
        match inflate(&data[6..], dict, MAX_OUTPUT) {
            (Inflate::Done, text, _) => text,
            (Inflate::Truncated, _, _) => return Err((BlobError::Corrupt, true)),
            (Inflate::TooLarge, _, _) => return Err((BlobError::TooLarge, false)),
            (Inflate::Corrupt, _, _) => return Err(corrupt),
        }
    } else {
        match inflate(&data[2..], &[], MAX_OUTPUT) {
            (Inflate::Done, text, consumed) => {
                let trailer = data
                    .get(2 + consumed..6 + consumed)
                    .ok_or(corrupt.clone())?;
                if u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]])
                    != adler32(&text)
                {
                    return Err(corrupt);
                }
                text
            }
            (Inflate::TooLarge, _, _) => return Err((BlobError::TooLarge, false)),
            _ => return Err(corrupt),
        }
    };
    String::from_utf8(bytes).map_err(|_| (BlobError::NotUtf8, false))
}

/// The offset and preset of every preset-dictionary zlib header in `data`, in order. A
/// match can be a coincidence inside compressed data, which shows when decompressing
/// from it fails.
pub fn preset_headers(data: &[u8]) -> Vec<(usize, Preset)> {
    let mut out = Vec::new();
    for (position, window) in data.windows(6).enumerate() {
        // CMF 0x78 (deflate, 32K window), FDICT set, and zlib's FCHECK rule.
        if window[0] == 0x78
            && window[1] & 0x20 != 0
            && u16::from_be_bytes([window[0], window[1]]) % 31 == 0
            && let Some(p) = preset(u32::from_be_bytes([
                window[2], window[3], window[4], window[5],
            ]))
        {
            out.push((position, p));
        }
    }
    out
}

/// A decompressed preset-dictionary stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetStream {
    pub preset: Preset,
    pub offset: usize,
    /// The XML document.
    pub text: String,
}

/// Every preset-dictionary stream in `data` that decompresses to a non-empty text.
pub fn preset_streams(data: &[u8]) -> Vec<PresetStream> {
    preset_headers(data)
        .into_iter()
        .filter_map(|(offset, preset)| {
            let text = decompress_blob(&data[offset..]).ok()?;
            (!text.is_empty()).then_some(PresetStream {
                preset,
                offset,
                text,
            })
        })
        .collect()
}

/// The offset of the first preset-dictionary stream of the most preferred kind in
/// `kinds`.
pub fn find_preset_stream(data: &[u8], kinds: &[&str]) -> Option<usize> {
    let headers = preset_headers(data);
    kinds.iter().find_map(|kind| {
        headers
            .iter()
            .find(|(_, p)| p.kind == *kind)
            .map(|(o, _)| *o)
    })
}

/// The first zlib stream in `data` that decompresses, preset-dictionary streams
/// (`78 7D`) first, then the standard headers, each magic at its first occurrence
/// (s7commplus `find_and_decompress`).
pub fn find_and_decompress(data: &[u8]) -> Option<String> {
    find_and_decompress_in(data, dictionary).ok().flatten()
}

/// [`find_and_decompress`] with the given preset dictionaries instead of the built-in
/// ones, refusing (`Err(DecodeError::Truncated)`) a reply whose preset-dictionary stream is cut short: Python's
/// `zlib.decompressobj` returns the part inflated so far, which is no document
/// (s7commplus-lean `ExploreXml.findAndDecompress`). For conformance checks.
#[doc(hidden)]
pub fn find_and_decompress_with(
    data: &[u8],
    dictionaries: &[&[u8]],
) -> Result<Option<String>, crate::DecodeError> {
    find_and_decompress_in(data, |adler| {
        dictionaries.iter().copied().find(|d| adler32(d) == adler)
    })
    .map_err(|()| crate::DecodeError::Truncated)
}

fn find_and_decompress_in<'d>(
    data: &[u8],
    lookup: impl Fn(u32) -> Option<&'d [u8]> + Copy,
) -> Result<Option<String>, ()> {
    for magic in [
        [0x78, 0x7d],
        [0x78, 0x01],
        [0x78, 0x5e],
        [0x78, 0x9c],
        [0x78, 0xda],
    ] {
        let Some(position) = data.windows(2).position(|w| w == magic) else {
            continue;
        };
        match decompress_with(&data[position..], lookup) {
            Ok(text) => return Ok(Some(text)),
            Err((_, true)) => return Err(()),
            Err(_) => {}
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_standard_stream_must_end_with_its_adler32() {
        // A stored block holding "A"; adler32("A") = 0x00420042.
        let good = [
            0x78, 0x01, 0x01, 0x01, 0x00, 0xfe, 0xff, 0x41, 0x00, 0x42, 0x00, 0x42,
        ];
        assert_eq!(adler32(b"A"), 0x0042_0042);
        assert_eq!(decompress_blob(&good).as_deref(), Ok("A"));
        let mut bad = good;
        bad[11] = 0x43;
        assert!(decompress_blob(&bad).is_err());
    }
}
