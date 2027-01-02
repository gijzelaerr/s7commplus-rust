//! The station name and the settings of the PROFINET interface X1, read from EXPLORE replies as
//! s7commplus's `network` module and s7commplus-lean's `Network.lean` read them
//! (gijzelaerr/s7commplus-python#298). The layouts come from replies of a CPU 1211C FW V4.7, a
//! CPU 1512SP F-1 PN FW V1.8.4, a CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP F-1 PN FW V4.1.6.

use crate::DecodeError;
use crate::explored::{self, blob_data, invalid};
use crate::program::object_name;
use crate::pvalue::datatype;
use crate::tree::{Item, Value};
use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

/// The CPU object, which names the station.
pub const STATION_RID: u32 = 0x30;
/// ObjectVariableTypeName, the station name of the CPU object.
pub const STATION_NAME_ATTRIBUTE: u32 = 233;
/// The network parameters of the PROFINET interface X1.
pub const NETWORK_PARAMETERS_RID: u32 = 0x4d;
/// Their records: a sparse array of BLOBs.
pub const NETWORK_PARAMETERS_ATTRIBUTE: u32 = 3586;

const IP_RECORD: u32 = 4097;
const NAME_RECORD: u32 = 4100;

/// The settings of a PLC's PROFINET interface X1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkParameters {
    /// The IP address.
    pub address: Ipv4Addr,
    /// The subnet mask.
    pub subnet_mask: Ipv4Addr,
    /// The default gateway, 0.0.0.0 when none is set.
    pub router: Ipv4Addr,
    /// The PROFINET device name, when the PLC sent one.
    pub device_name: Option<String>,
}

/// The station name in an EXPLORE reply of the CPU object, `None` when it does not carry it.
pub fn parse_station_name(trees: &[Vec<Item>]) -> Result<Option<String>, DecodeError> {
    let station = explored::object(trees, STATION_RID)?;
    let name = station
        .attribute(STATION_NAME_ATTRIBUTE)
        .and_then(|a| a.value());
    Ok(name.map(|value| object_name(&value.raw_bytes())))
}

/// The name in a record of type 0xA201: its length, `01 00 00 00`, the length of the name, two
/// bytes sent as zero, the ASCII name and zeros up to four bytes.
fn device_name(record: &[u8]) -> Option<String> {
    let (header, body) = record.split_at_checked(12)?;
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let size = usize::from(u16::from_be_bytes([header[8], header[9]]));
    let (name, padding) = body.split_at_checked(size)?;
    let well_formed = header[..2] == [0xa2, 0x01]
        && length == record.len() - 4
        && header[4..8] == [1, 0, 0, 0]
        && name.is_ascii()
        && padding.iter().all(|b| *b == 0);
    well_formed.then(|| name.iter().map(|b| char::from(*b)).collect())
}

/// The network parameters in an EXPLORE reply of [`NETWORK_PARAMETERS_RID`].
pub fn parse_network_parameters(trees: &[Vec<Item>]) -> Result<NetworkParameters, DecodeError> {
    let interface = explored::object(trees, NETWORK_PARAMETERS_RID)?;
    let Some(Value::Sparse {
        datatype: datatype::BLOB,
        entries,
    }) = interface
        .attribute(NETWORK_PARAMETERS_ATTRIBUTE)
        .and_then(|a| a.value())
    else {
        return Err(invalid("the reply does not carry the network parameters"));
    };
    let record = |wanted: u32| {
        entries
            .iter()
            .find(|(key, _)| *key == wanted)
            .and_then(|(_, value)| blob_data(value))
    };
    let malformed = invalid("network parameters without a well-formed IP record");
    let ip = record(IP_RECORD)
        .filter(|ip| ip.len() == 20 && ip[..8] == [0x30, 0, 0, 16, 1, 0, 0, 0])
        .ok_or(malformed)?;
    let address = |at: usize| Ipv4Addr::new(ip[at], ip[at + 1], ip[at + 2], ip[at + 3]);
    let device_name = match record(NAME_RECORD) {
        Some(record) => Some(device_name(record).ok_or(invalid("malformed name record"))?),
        None => None,
    };
    Ok(NetworkParameters {
        address: address(8),
        subnet_mask: address(12),
        router: address(16),
        device_name,
    })
}
