//! Siemens order numbers (MLFB) of S7-1200/1500 controllers and their module
//! names, as s7commplus `devices.py` lists them.
//!
//! The PAOM string a PLC reports in its ServerSessionVersion carries the order number
//! (`1;6ES7 215-1AG40-0XB0;V4.2`). s7commplus transcribed the table by hand from TIA
//! Portal's device catalog; it is not independently checkable and not verified against
//! a live PLC, except `6ES7 512-1SM03-0AB0`, which a CPU 1512SP F-1 PN (FW V4.1)
//! reported as `1;6ES7 512-1SM03-0AB0;V4.1`.

use alloc::string::{String, ToString};

/// Order number to module name: S7-1200 and S7-1500 controllers, their SIPLUS
/// variants, the S7-1500 software controllers and PLCSIM, sorted by order number.
pub const DEVICE_NAMES: &[(&str, &str)] = &[
    ("6AG1 212-1AE40-2XB0", "CPU 1212C DC/DC/DC SIPLUS"),
    ("6AG1 212-1AE40-4XB0", "CPU 1212C DC/DC/DC SIPLUS"),
    ("6AG1 212-1BE40-2XB0", "CPU 1212C AC/DC/Rly SIPLUS"),
    ("6AG1 212-1BE40-4XB0", "CPU 1212C AC/DC/Rly SIPLUS"),
    ("6AG1 212-1HE40-2XB0", "CPU 1212C DC/DC/Rly SIPLUS"),
    ("6AG1 212-1HE40-4XB0", "CPU 1212C DC/DC/Rly SIPLUS"),
    ("6AG1 214-1AG40-2XB0", "CPU 1214C DC/DC/DC SIPLUS"),
    ("6AG1 214-1AG40-4XB0", "CPU 1214C DC/DC/DC SIPLUS"),
    ("6AG1 214-1AG40-5XB0", "CPU 1214C DC/DC/DC SIPLUS"),
    ("6AG1 214-1BG40-2XB0", "CPU 1214C AC/DC/Rly SIPLUS"),
    ("6AG1 214-1BG40-4XB0", "CPU 1214C AC/DC/Rly SIPLUS"),
    ("6AG1 214-1BG40-5XB0", "CPU 1214C AC/DC/Rly SIPLUS"),
    ("6AG1 214-1HG40-2XB0", "CPU 1214C DC/DC/Rly SIPLUS"),
    ("6AG1 214-1HG40-4XB0", "CPU 1214C DC/DC/Rly SIPLUS"),
    ("6AG1 214-1HG40-5XB0", "CPU 1214C DC/DC/Rly SIPLUS"),
    ("6AG1 215-1AG40-2XB0", "CPU 1215C DC/DC/DC SIPLUS"),
    ("6AG1 215-1AG40-4XB0", "CPU 1215C DC/DC/DC SIPLUS"),
    ("6AG1 215-1AG40-5XB0", "CPU 1215C DC/DC/DC SIPLUS"),
    ("6AG1 215-1BG40-2XB0", "CPU 1215C AC/DC/Rly SIPLUS"),
    ("6AG1 215-1BG40-4XB0", "CPU 1215C AC/DC/Rly SIPLUS"),
    ("6AG1 215-1BG40-5XB0", "CPU 1215C AC/DC/Rly SIPLUS"),
    ("6AG1 215-1HG40-2XB0", "CPU 1215C DC/DC/Rly SIPLUS"),
    ("6AG1 215-1HG40-4XB0", "CPU 1215C DC/DC/Rly SIPLUS"),
    ("6AG1 215-1HG40-5XB0", "CPU 1215C DC/DC/Rly SIPLUS"),
    ("6AG1 511-1AK00-2AB0", "CPU 1511-1 PN SIPLUS"),
    ("6AG1 511-1AK00-7AB0", "CPU 1511-1 PN SIPLUS"),
    ("6AG1 513-1AL00-2AB0", "CPU 1513-1 PN SIPLUS"),
    ("6AG1 513-1AL00-7AB0", "CPU 1513-1 PN SIPLUS"),
    ("6AG1 516-3AN00-2AB0", "CPU 1516-3 PN/DP SIPLUS"),
    ("6AG1 516-3AN00-7AB0", "CPU 1516-3 PN/DP SIPLUS"),
    ("6ES7 211-1AD30-0XB0", "CPU 1211C DC/DC/DC"),
    ("6ES7 211-1AE31-0XB0", "CPU 1211C DC/DC/DC"),
    ("6ES7 211-1AE40-0XB0", "CPU 1211C DC/DC/DC"),
    ("6ES7 211-1BD30-0XB0", "CPU 1211C AC/DC/Rly"),
    ("6ES7 211-1BE31-0XB0", "CPU 1211C AC/DC/Rly"),
    ("6ES7 211-1BE40-0XB0", "CPU 1211C AC/DC/Rly"),
    ("6ES7 211-1HD30-0XB0", "CPU 1211C DC/DC/Rly"),
    ("6ES7 211-1HE31-0XB0", "CPU 1211C DC/DC/Rly"),
    ("6ES7 211-1HE40-0XB0", "CPU 1211C DC/DC/Rly"),
    ("6ES7 212-1AD30-0XB0", "CPU 1212C DC/DC/DC"),
    ("6ES7 212-1AE31-0XB0", "CPU 1212C DC/DC/DC"),
    ("6ES7 212-1AE40-0XB0", "CPU 1212C DC/DC/DC"),
    ("6ES7 212-1BD30-0XB0", "CPU 1212C AC/DC/Rly"),
    ("6ES7 212-1BE31-0XB0", "CPU 1212C AC/DC/Rly"),
    ("6ES7 212-1BE40-0XB0", "CPU 1212C AC/DC/Rly"),
    ("6ES7 212-1HD30-0XB0", "CPU 1212C DC/DC/Rly"),
    ("6ES7 212-1HE31-0XB0", "CPU 1212C DC/DC/Rly"),
    ("6ES7 212-1HE40-0XB0", "CPU 1212C DC/DC/Rly"),
    ("6ES7 214-1AE30-0XB0", "CPU 1214C DC/DC/DC"),
    ("6ES7 214-1AF40-0XB0", "CPU 1214FC DC/DC/DC"),
    ("6ES7 214-1AG31-0XB0", "CPU 1214C DC/DC/DC"),
    ("6ES7 214-1AG40-0XB0", "CPU 1214C DC/DC/DC"),
    ("6ES7 214-1BE30-0XB0", "CPU 1214C AC/DC/Rly"),
    ("6ES7 214-1BG31-0XB0", "CPU 1214C AC/DC/Rly"),
    ("6ES7 214-1BG40-0XB0", "CPU 1214C AC/DC/Rly"),
    ("6ES7 214-1HE30-0XB0", "CPU 1214C DC/DC/Rly"),
    ("6ES7 214-1HF40-0XB0", "CPU 1214FC DC/DC/RLY"),
    ("6ES7 214-1HG31-0XB0", "CPU 1214C DC/DC/Rly"),
    ("6ES7 214-1HG40-0XB0", "CPU 1214C DC/DC/Rly"),
    ("6ES7 215-1AF40-0XB0", "CPU 1215FC DC/DC/DC"),
    ("6ES7 215-1AG31-0XB0", "CPU 1215C DC/DC/DC"),
    ("6ES7 215-1AG40-0XB0", "CPU 1215C DC/DC/DC"),
    ("6ES7 215-1BG31-0XB0", "CPU 1215C AC/DC/Rly"),
    ("6ES7 215-1BG40-0XB0", "CPU 1215C AC/DC/Rly"),
    ("6ES7 215-1HF40-0XB0", "CPU 1215FC DC/DC/RLY"),
    ("6ES7 215-1HG31-0XB0", "CPU 1215C DC/DC/Rly"),
    ("6ES7 215-1HG40-0XB0", "CPU 1215C DC/DC/Rly"),
    ("6ES7 217-1AG40-0XB0", "CPU 1217C DC/DC/DC"),
    ("6ES7 510-1DJ00-0AB0", "CPU 1510SP-1 PN"),
    ("6ES7 510-1DJ01-0AB0", "CPU 1510SP-1 PN"),
    ("6ES7 510-1SJ00-0AB0", "CPU 1510SP F-1 PN"),
    ("6ES7 510-1SJ01-0AB0", "CPU 1510SP F-1 PN"),
    ("6ES7 511-1AK00-0AB0", "CPU 1511-1 PN"),
    ("6ES7 511-1AK01-0AB0", "CPU 1511-1 PN"),
    ("6ES7 511-1CK00-0AB0", "CPU 1511C-1 PN"),
    ("6ES7 511-1FK00-0AB0", "CPU 1511F-1 PN"),
    ("6ES7 511-1FK01-0AB0", "CPU 1511F-1 PN"),
    ("6ES7 512-1CK00-0AB0", "CPU 1512C-1 PN"),
    ("6ES7 512-1DK00-0AB0", "CPU 1512SP-1 PN"),
    ("6ES7 512-1DK01-0AB0", "CPU 1512SP-1 PN"),
    ("6ES7 512-1SK00-0AB0", "CPU 1512SP F-1 PN"),
    ("6ES7 512-1SK01-0AB0", "CPU 1512SP F-1 PN"),
    ("6ES7 512-1SM03-0AB0", "CPU 1512SP F-1 PN"),
    ("6ES7 513-1AL00-0AB0", "CPU 1513-1 PN"),
    ("6ES7 513-1AL01-0AB0", "CPU 1513-1 PN"),
    ("6ES7 513-1FL00-0AB0", "CPU 1513F-1 PN"),
    ("6ES7 513-1FL01-0AB0", "CPU 1513F-1 PN"),
    ("6ES7 515-2AM00-0AB0", "CPU 1515-2 PN"),
    ("6ES7 515-2AM01-0AB0", "CPU 1515-2 PN"),
    ("6ES7 515-2FM00-0AB0", "CPU 1515F-2 PN"),
    ("6ES7 515-2FM01-0AB0", "CPU 1515F-2 PN"),
    ("6ES7 516-3AN00-0AB0", "CPU 1516-3 PN/DP"),
    ("6ES7 516-3AN01-0AB0", "CPU 1516-3 PN/DP"),
    ("6ES7 516-3FN00-0AB0", "CPU 1516F-3 PN/DP"),
    ("6ES7 516-3FN01-0AB0", "CPU 1516F-3 PN/DP"),
    ("6ES7 517-3AP00-0AB0", "CPU 1517-3 PN/DP"),
    ("6ES7 517-3FP00-0AB0", "CPU 1517F-3 PN/DP"),
    ("6ES7 518-4AP00-0AB0", "CPU 1518-4 PN/DP"),
    ("6ES7 518-4FP00-0AB0", "CPU 1518F-4 PN/DP"),
    ("6ES7 672-5AC00-0YA0", "CPU 1505S"),
    ("6ES7 672-7AC00-0YA0", "CPU 1507S"),
    ("6ES7 677-2AA30-0AA0", "CPU 1515SP PC"),
    ("6ES7 841-0CC05-0YA5", "CPU 841 (PLCSIM)"),
    ("6ES7 SIM-01200-VPLC", "CPU-1200 Simulation"),
    ("6ES7 SIM-01500-VPLC", "CPU-1500 Simulation"),
    ("6ES7 SIM-ET200-VPLC", "CPU-ET200SP Simulation"),
];

/// What a PLC's ServerSessionVersion says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// The PAOM string as sent, e.g. `1;6ES7 512-1SK01-0AB0;V1.8`.
    pub device_string: String,
    /// The article number, e.g. `6ES7 512-1SK01-0AB0`.
    pub order_number: String,
    /// The firmware version as sent, e.g. `V1.8`.
    pub firmware: String,
    /// The module name from [`DEVICE_NAMES`], `None` when unknown.
    pub name: Option<&'static str>,
    /// [`device_family`] of the order number.
    pub family: Option<&'static str>,
}

/// Splits a PAOM device string `<series>;<order number>;<firmware>` (fields may be
/// padded with spaces); `None` without three fields or an order number.
pub fn parse_device_string(device_string: &str) -> Option<DeviceInfo> {
    // Trimmed as Python's `str.strip` does, which also takes the separators 0x1C..0x1F.
    let fields: alloc::vec::Vec<&str> = device_string
        .split(';')
        .map(|f| f.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)))
        .collect();
    if fields.len() < 3 || fields[1].is_empty() {
        return None;
    }
    let order_number = fields[1];
    Some(DeviceInfo {
        device_string: device_string.to_string(),
        order_number: order_number.to_string(),
        firmware: fields[fields.len() - 1].to_string(),
        name: device_name(order_number),
        family: device_family(order_number),
    })
}

/// The module name of an order number, or of the middle field of a PAOM string.
pub fn device_name(order_number: &str) -> Option<&'static str> {
    let mut key = order_number.trim();
    if key.contains(';') {
        let mut fields = key.split(';');
        fields.next();
        if let Some(field) = fields.next() {
            key = field.trim();
        }
    }
    DEVICE_NAMES
        .binary_search_by(|(k, _)| (*k).cmp(key))
        .ok()
        .map(|i| DEVICE_NAMES[i].1)
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `\b1\d{3}SP|\b15\d\dS\b`: an SP controller (`1512SP`) or a software one (`1505S`).
fn is_sp_or_software(name: &str) -> bool {
    let b = name.as_bytes();
    (0..b.len()).any(|i| {
        if i > 0 && is_word(b[i - 1]) {
            return false;
        }
        let digits = |from: usize, n: usize| {
            b.get(from..from + n)
                .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
        };
        let sp = b[i] == b'1' && digits(i + 1, 3) && b.get(i + 4..i + 6) == Some(b"SP");
        let software = b.get(i..i + 2) == Some(b"15")
            && digits(i + 2, 2)
            && b.get(i + 4) == Some(&b'S')
            && !b.get(i + 5).is_some_and(|c| is_word(*c));
        sp || software
    })
}

/// The controller family of an order number: `s7-1200`, `s7-1500`, `s7-1500-sp` (SP
/// and software controllers), `plcsim` or `et200`; `None` when unknown.
pub fn device_family(order_number: &str) -> Option<&'static str> {
    let upper = device_name(order_number)?.to_ascii_uppercase();
    if upper.contains("ET200") {
        Some("et200")
    } else if upper.contains("SIM") {
        Some("plcsim")
    } else if is_sp_or_software(&upper) {
        Some("s7-1500-sp")
    } else if upper.contains("CPU 15") {
        Some("s7-1500")
    } else if upper.contains("CPU 12") {
        Some("s7-1200")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_for_the_binary_search() {
        assert!(DEVICE_NAMES.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn fields_are_stripped_like_python_str_strip() {
        let info = parse_device_string("\x1c1;6ES7 515-2AM01-0AB0\x1f;V2.9 ").unwrap();
        assert_eq!(info.order_number, "6ES7 515-2AM01-0AB0");
        assert_eq!(info.firmware, "V2.9");
    }
}
