//! Decoder oracle for the lean-s7commplus conformance corpus: `KIND HEX` lines in,
//! `ok RESULT CONSUMED` or `err` out, as `DecodeMain.lean` answers. Kinds this crate does
//! not decode yet answer `err`.

use std::io::{self, BufRead, BufWriter, Write};

fn parse_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn render<T: std::fmt::Display>(result: Result<(T, usize), s7commplus::DecodeError>) -> String {
    match result {
        Ok((value, read)) => format!("ok {value} {read}"),
        Err(_) => "err".to_string(),
    }
}

fn answer(line: &str) -> String {
    let line = line.trim_end_matches(['\r', ' ']);
    let (kind, hexed) = line.split_once(' ').unwrap_or((line, ""));
    if hexed.contains(' ') {
        return "err".to_string();
    }
    let Some(data) = parse_hex(hexed) else {
        return "err".to_string();
    };
    match kind {
        "u32" => render(s7commplus::vlq::decode_u32(&data)),
        "u64" => render(s7commplus::vlq::decode_u64(&data)),
        "i32" => render(s7commplus::vlq::decode_i32(&data)),
        "i64" => render(s7commplus::vlq::decode_i64(&data)),
        "pvalue" => match s7commplus::pvalue::decode_scalar(&data) {
            Ok((value, read)) => format!("ok {} {read}", hex(&value.raw())),
            Err(_) => "err".to_string(),
        },
        _ => "err".to_string(),
    }
}

fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let mut out = BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        writeln!(out, "{}", answer(&line?))?;
    }
    out.flush()
}
