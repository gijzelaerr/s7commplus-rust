//! Decompression of the zlib streams in which S7-1200/1500 PLCs send XML metadata
//! (interface descriptions, comments, IdentES), as s7commplus `blob_decompressor` does.
//!
//! Most streams are compressed against one of 19 Siemens preset dictionaries, named by
//! the Adler-32 in the zlib header. The dictionaries are LGPL-3.0-or-later data from
//! S7CommPlusDriver (see `zlib_dicts/NOTICE-S7CommPlusDriver`) and are embedded only
//! with the `zlib-dicts` feature; without it, [`dictionary`] finds none and streams
//! that need one fail with [`BlobError::UnknownDictionary`].

use alloc::string::String;
use alloc::vec::Vec;
use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
use miniz_oxide::inflate::TINFLStatus;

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

/// The most bytes one stream may decompress to.
pub const MAX_OUTPUT: usize = 64 << 20;

/// Inflates a raw deflate stream whose window starts with `dictionary`.
pub fn inflate_raw(
    deflate: &[u8],
    dictionary: &[u8],
    max_output: usize,
) -> Result<Vec<u8>, BlobError> {
    let mut state = DecompressorOxide::new();
    let mut out = dictionary.to_vec();
    let mut position = dictionary.len();
    let mut input = deflate;
    out.resize(position + 4096, 0);
    let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    loop {
        let (status, consumed, written) = decompress(&mut state, input, &mut out, position, flags);
        input = &input[consumed..];
        position += written;
        match status {
            TINFLStatus::Done => break,
            TINFLStatus::HasMoreOutput => {
                if position - dictionary.len() >= max_output {
                    return Err(BlobError::TooLarge);
                }
                let grown = (out.len() * 2).min(dictionary.len() + max_output + 1);
                out.resize(grown, 0);
            }
            _ => return Err(BlobError::Corrupt),
        }
    }
    out.truncate(position);
    let text = out.split_off(dictionary.len());
    if text.len() > max_output {
        return Err(BlobError::TooLarge);
    }
    Ok(text)
}

/// Decompresses the zlib stream at the start of `data` to text, with its preset
/// dictionary when the header asks for one. Bytes after the stream are ignored.
pub fn decompress_blob(data: &[u8]) -> Result<String, BlobError> {
    let [cmf, flg, ..] = *data else {
        return Err(BlobError::Corrupt);
    };
    if cmf & 0x0f != 8 || (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0 {
        return Err(BlobError::Corrupt);
    }
    let bytes = if flg & 0x20 != 0 {
        let header = data.get(2..6).ok_or(BlobError::Corrupt)?;
        let adler = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let dict = dictionary(adler).ok_or(BlobError::UnknownDictionary(adler))?;
        inflate_raw(&data[6..], dict, MAX_OUTPUT)?
    } else {
        inflate_raw(&data[2..], &[], MAX_OUTPUT)?
    };
    String::from_utf8(bytes).map_err(|_| BlobError::NotUtf8)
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
        {
            if let Some(p) = preset(u32::from_be_bytes([
                window[2], window[3], window[4], window[5],
            ])) {
                out.push((position, p));
            }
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
/// (`78 7D`) first, then the standard headers (s7commplus `find_and_decompress`).
pub fn find_and_decompress(data: &[u8]) -> Option<String> {
    for magic in [
        [0x78, 0x7d],
        [0x78, 0x01],
        [0x78, 0x5e],
        [0x78, 0x9c],
        [0x78, 0xda],
    ] {
        if let Some(position) = data.windows(2).position(|w| w == magic) {
            if let Ok(text) = decompress_blob(&data[position..]) {
                return Some(text);
            }
        }
    }
    None
}
