//! A DEFLATE (RFC 1951) decoder with a preset dictionary, for the zlib streams in which
//! S7-1200/1500 PLCs send their XML metadata. It decodes bit by bit with canonical
//! Huffman codes, as Mark Adler's puff does, and answers as zlib's streaming inflate
//! does on damaged input: the streams are small, so speed does not matter, but which
//! inputs it refuses and where it stops must match zlib (the conformance corpus's
//! `inflate` kind checks this against Python's `zlib.decompressobj`).

use alloc::vec::Vec;

/// How decoding ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inflate {
    /// The final block ended.
    Done,
    /// The input ended first; the output holds what was decoded.
    Truncated,
    /// The stream is not valid DEFLATE.
    Corrupt,
    /// The output would exceed the limit.
    TooLarge,
}

const MAX_BITS: usize = 15;
const MAX_LITERAL_CODES: usize = 286;
const MAX_DISTANCE_CODES: usize = 30;
const FIXED_LITERAL_CODES: usize = 288;

struct Huffman {
    /// The number of codes of each length.
    count: [u16; MAX_BITS + 1],
    symbol: [u16; FIXED_LITERAL_CODES],
    /// One code of one bit, or none: the other prefixes are invalid.
    incomplete: bool,
}

/// How [`Huffman::construct`] found the code lengths.
#[derive(PartialEq, Eq)]
enum Code {
    OverSubscribed,
    Complete,
    Incomplete,
}

impl Huffman {
    fn construct(lengths: &[u8]) -> (Huffman, Code) {
        let mut h = Huffman {
            count: [0; MAX_BITS + 1],
            symbol: [0; FIXED_LITERAL_CODES],
            incomplete: true,
        };
        for &length in lengths {
            h.count[length as usize] += 1;
        }
        if h.count[0] as usize == lengths.len() {
            return (h, Code::Incomplete); // no codes
        }
        let mut left: i32 = 1;
        for length in 1..=MAX_BITS {
            left <<= 1;
            left -= i32::from(h.count[length]);
            if left < 0 {
                return (h, Code::OverSubscribed);
            }
        }
        let mut offsets = [0u16; MAX_BITS + 1];
        for length in 1..MAX_BITS {
            offsets[length + 1] = offsets[length] + h.count[length];
        }
        for (symbol, &length) in lengths.iter().enumerate() {
            if length != 0 {
                h.symbol[offsets[length as usize] as usize] = symbol as u16;
                offsets[length as usize] += 1;
            }
        }
        h.incomplete = left > 0;
        let code = if left > 0 {
            Code::Incomplete
        } else {
            Code::Complete
        };
        (h, code)
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

struct State<'a> {
    input: &'a [u8],
    position: usize,
    bits: u32,
    bit_count: u32,
    out: Vec<u8>,
    /// Where the decompressed text starts in `out`, after the dictionary.
    output_start: usize,
    max_output: usize,
}

/// `Err` carries how decoding stopped.
type Step<T> = Result<T, Inflate>;

impl State<'_> {
    fn need(&mut self, count: u32) -> Step<u32> {
        let mut bits = self.bits;
        while self.bit_count < count {
            let &byte = self.input.get(self.position).ok_or(Inflate::Truncated)?;
            self.position += 1;
            bits |= u32::from(byte) << self.bit_count;
            self.bit_count += 8;
        }
        self.bits = if count == 32 { 0 } else { bits >> count };
        self.bit_count -= count;
        Ok(bits & ((1u64 << count) - 1) as u32)
    }

    fn put(&mut self, byte: u8) -> Step<()> {
        if self.out.len() - self.output_start >= self.max_output {
            return Err(Inflate::TooLarge);
        }
        self.out.push(byte);
        Ok(())
    }

    /// A stored block: the bytes that are there are copied even when the block is cut
    /// off, as zlib's streaming inflate does.
    fn stored(&mut self) -> Step<()> {
        self.bits = 0;
        self.bit_count = 0; // to the byte boundary
        let header = self
            .input
            .get(self.position..self.position + 4)
            .ok_or(Inflate::Truncated)?;
        let length = usize::from(u16::from_le_bytes([header[0], header[1]]));
        let complement = u16::from_le_bytes([header[2], header[3]]);
        self.position += 4;
        if length != usize::from(!complement) {
            return Err(Inflate::Corrupt);
        }
        let take = length.min(self.input.len() - self.position);
        if self.out.len() - self.output_start + take > self.max_output {
            return Err(Inflate::TooLarge);
        }
        self.out
            .extend_from_slice(&self.input[self.position..self.position + take]);
        self.position += take;
        if take < length {
            Err(Inflate::Truncated)
        } else {
            Ok(())
        }
    }

    fn decode(&mut self, h: &Huffman) -> Step<usize> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0usize);
        for length in 1..=MAX_BITS {
            code |= self.need(1)? as i32;
            let count = i32::from(h.count[length]);
            // zlib's tables refuse the prefix the missing code would have after one bit.
            if h.incomplete && length == 1 && code >= count {
                return Err(Inflate::Corrupt);
            }
            if code - count < first {
                return Ok(usize::from(h.symbol[index + (code - first) as usize]));
            }
            index += count as usize;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(Inflate::Corrupt) // ran out of codes
    }

    fn codes(&mut self, literals: &Huffman, distances: &Huffman) -> Step<()> {
        loop {
            let symbol = self.decode(literals)?;
            if symbol < 256 {
                self.put(symbol as u8)?;
                continue;
            }
            if symbol == 256 {
                return Ok(());
            }
            let symbol = symbol - 257;
            if symbol >= 29 {
                return Err(Inflate::Corrupt);
            }
            let length = usize::from(LENGTH_BASE[symbol])
                + self.need(u32::from(LENGTH_EXTRA[symbol]))? as usize;
            let symbol = self.decode(distances)?;
            if symbol >= 30 {
                return Err(Inflate::Corrupt);
            }
            let distance = usize::from(DISTANCE_BASE[symbol])
                + self.need(u32::from(DISTANCE_EXTRA[symbol]))? as usize;
            if distance > self.out.len() {
                return Err(Inflate::Corrupt); // before the window
            }
            if self.out.len() - self.output_start + length > self.max_output {
                return Err(Inflate::TooLarge);
            }
            for _ in 0..length {
                self.out.push(self.out[self.out.len() - distance]);
            }
        }
    }

    fn fixed(&mut self) -> Step<()> {
        let mut lengths = [0u8; FIXED_LITERAL_CODES];
        lengths[..144].fill(8);
        lengths[144..256].fill(9);
        lengths[256..280].fill(7);
        lengths[280..].fill(8);
        let (literals, _) = Huffman::construct(&lengths);
        // All 32 codes, as zlib's fixed table: 30 and 31 are refused once read.
        let (distances, _) = Huffman::construct(&[5u8; 32]);
        self.codes(&literals, &distances)
    }

    fn dynamic(&mut self) -> Step<()> {
        const ORDER: [usize; 19] = [
            16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
        ];
        let literal_count = self.need(5)? as usize + 257;
        let distance_count = self.need(5)? as usize + 1;
        let code_count = self.need(4)? as usize + 4;
        if literal_count > MAX_LITERAL_CODES || distance_count > MAX_DISTANCE_CODES {
            return Err(Inflate::Corrupt);
        }
        let mut lengths = [0u8; MAX_LITERAL_CODES + MAX_DISTANCE_CODES];
        for &at in &ORDER[..code_count] {
            lengths[at] = self.need(3)? as u8;
        }
        let (length_code, built) = Huffman::construct(&lengths[..19]);
        if built == Code::Incomplete && length_code.count[0] == 19 {
            // No code at all: zlib reads every length as one bit of an invalid code that
            // it takes as 0, then finds no end-of-block code.
            for _ in 0..literal_count + distance_count {
                self.need(1)?;
            }
            return Err(Inflate::Corrupt);
        }
        if built != Code::Complete {
            return Err(Inflate::Corrupt);
        }
        let total = literal_count + distance_count;
        let mut at = 0;
        while at < total {
            let symbol = self.decode(&length_code)?;
            if symbol < 16 {
                lengths[at] = symbol as u8;
                at += 1;
                continue;
            }
            let (repeated, times) = match symbol {
                16 => {
                    let value = self.need(2)?; // zlib reads the count before it checks
                    if at == 0 {
                        return Err(Inflate::Corrupt); // nothing to repeat
                    }
                    (lengths[at - 1], 3 + value as usize)
                }
                17 => (0, 3 + self.need(3)? as usize),
                _ => (0, 11 + self.need(7)? as usize),
            };
            if at + times > total {
                return Err(Inflate::Corrupt);
            }
            lengths[at..at + times].fill(repeated);
            at += times;
        }
        if lengths[256] == 0 {
            return Err(Inflate::Corrupt); // no end-of-block code
        }
        // As zlib: an incomplete code is allowed only when it is one code of one bit, or
        // (for distances) no code at all.
        let usable = |h: &Huffman, built: &Code, n: usize| match built {
            Code::OverSubscribed => false,
            Code::Complete => true,
            Code::Incomplete => usize::from(h.count[1]) == n - usize::from(h.count[0]),
        };
        let (literals, built) = Huffman::construct(&lengths[..literal_count]);
        if !usable(&literals, &built, literal_count) {
            return Err(Inflate::Corrupt);
        }
        let (distances, built) = Huffman::construct(&lengths[literal_count..total]);
        if !usable(&distances, &built, distance_count) {
            return Err(Inflate::Corrupt);
        }
        self.codes(&literals, &distances)
    }

    fn blocks(&mut self) -> Step<()> {
        loop {
            let last = self.need(1)?;
            match self.need(2)? {
                0 => self.stored()?,
                1 => self.fixed()?,
                2 => self.dynamic()?,
                _ => return Err(Inflate::Corrupt),
            }
            if last == 1 {
                return Ok(());
            }
        }
    }
}

/// Decodes the raw DEFLATE stream `input` whose window starts with `dictionary` (its last
/// 32 KiB, as zlib's `inflateSetDictionary`): how decoding ended, the output (what was
/// decoded so far when it did not end with [`Inflate::Done`]) and the number of input
/// bytes up to the end of the last byte read.
pub fn inflate(input: &[u8], dictionary: &[u8], max_output: usize) -> (Inflate, Vec<u8>, usize) {
    let dictionary = &dictionary[dictionary.len().saturating_sub(32768)..];
    let mut state = State {
        input,
        position: 0,
        bits: 0,
        bit_count: 0,
        out: dictionary.to_vec(),
        output_start: dictionary.len(),
        max_output,
    };
    let result = match state.blocks() {
        Ok(()) => Inflate::Done,
        Err(stopped) => stopped,
    };
    let output = state.out.split_off(state.output_start);
    (result, output, state.position)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_fixed_and_dictionary() {
        // A stored block "abc".
        assert_eq!(
            inflate(&[0x01, 0x03, 0x00, 0xfc, 0xff, b'a', b'b', b'c'], &[], 100),
            (Inflate::Done, b"abc".to_vec(), 8)
        );
        // Cut short: what arrived is kept.
        assert_eq!(
            inflate(&[0x01, 0x03, 0x00, 0xfc, 0xff, b'a'], &[], 100),
            (Inflate::Truncated, b"a".to_vec(), 6)
        );
        // A fixed block copying 6 bytes from 6 back, into the dictionary "xyzxyz"
        // (zlib.compressobj(wbits=-15, zdict=b"xyzxyz")).
        let (result, out, _) = inflate(&[0x83, 0x20, 0x00], b"xyzxyz", 100);
        assert_eq!((result, out), (Inflate::Done, b"xyzxyz".to_vec()));
        // The same reference with no dictionary reaches before the window.
        assert_eq!(inflate(&[0x83, 0x20, 0x00], &[], 100).0, Inflate::Corrupt);
        // Block type 3 is refused.
        assert_eq!(inflate(&[0x07], &[], 100).0, Inflate::Corrupt);
    }

    #[test]
    fn empty_code_length_code_reads_one_bit_per_length() {
        // A dynamic block whose code-length code has no codes: zlib reads one bit per
        // length, so this input ends before the 265 lengths (corpus inflate-018-mutated-16).
        assert_eq!(
            inflate(&[0x1d, 0x04, 0x00, 0x00, 0x01], &[], 100).0,
            Inflate::Truncated
        );
        let mut long = alloc::vec![0x1d, 0x04, 0x00, 0x00];
        long.extend_from_slice(&[0; 40]);
        assert_eq!(inflate(&long, &[], 100).0, Inflate::Corrupt);
    }

    #[test]
    fn output_limit() {
        assert_eq!(
            inflate(&[0x01, 0x03, 0x00, 0xfc, 0xff, b'a', b'b', b'c'], &[], 2).0,
            Inflate::TooLarge
        );
    }
}
