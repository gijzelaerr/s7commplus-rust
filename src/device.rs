//! The CPU's operating state, clock and identification, without I/O, as s7commplus
//! `client.get_cpu_state`, `set_plc_operating_state`, `identification.py` and the
//! clock functions there build and read them.

use crate::DecodeError;
use crate::cursor::Cursor;
use crate::message::{explore_payload, get_var_substreamed_payload, set_variable_payload};
use crate::pvalue::{self, PValue, datatype};
use crate::tree::{Attr, Object, Value};
use crate::vlq;
use alloc::string::String;
use alloc::vec::Vec;

/// Object and attribute ids (s7commplus `protocol.Ids`).
pub mod device_ids {
    pub const NATIVE_THE_IM_DATA_RID: u32 = 49;
    pub const NATIVE_THE_CPU_COMMON_RID: u32 = 50;
    pub const NATIVE_THE_CPU_EXEC_UNIT_RID: u32 = 52;
    pub const IM0_DATA: u32 = 3753;
    pub const IM1_DATA: u32 = 4063;
    pub const IM2_DATA: u32 = 4064;
    pub const IM3_DATA: u32 = 4065;
    pub const CPU_COMMON_TIME: u32 = 2421;
    pub const CPU_EXEC_UNIT_EXECUTING: u32 = 8064;
    pub const CPU_EXEC_UNIT_OPERATING_MODE: u32 = 8065;
    pub const OPERATING_STATE_STRUCT: u32 = 0x8bd;
    pub const OPERATING_STATE_STRUCT_ID: u32 = 0xd99;
    pub const OPERATING_STATE: u32 = 0xd9e;
    pub const OPERATING_STATE_REQ: u32 = 0x877;
}
use device_ids::*;

/// The operating state a CPU reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuState {
    Run,
    Stop,
    /// Startup, hold, conflicting values, or a PLC that does not report it.
    Unknown,
}

/// The operating-state codes observed in RUN and STOP (PLCSIM Advanced CPU 1511 FW V2.9).
const STATE_RUN: i32 = 8;
const STATE_STOP: i32 = 4;

/// The EXPLORE payload that reads theCPUexecUnit.
pub fn cpu_state_payload() -> Vec<u8> {
    explore_payload(NATIVE_THE_CPU_EXEC_UNIT_RID, &[])
}

fn walk_attributes(object: &Object, out: &mut Vec<(u32, Attr)>) {
    out.extend(object.attributes.iter().cloned());
    for child in &object.children {
        walk_attributes(child, out);
    }
}

/// The state in an EXPLORE(theCPUexecUnit) reply payload: the OperatingState member
/// (DInt, 8 RUN, 4 STOP) of struct 0xD99 when present, else the cycle-load
/// attributes 0x1F80/0x1F81 (1/7 RUN, 0/0 STOP), which must agree.
pub fn cpu_state_from_explore(payload: &[u8]) -> Result<CpuState, DecodeError> {
    let mut attributes = Vec::new();
    for items in crate::message::explore_trees(payload)? {
        if let Some(object) = Object::from_items(&items) {
            walk_attributes(&object, &mut attributes);
        }
    }
    let mut codes = Vec::new();
    let mut executing = Vec::new();
    let mut mode = Vec::new();
    for (id, attr) in &attributes {
        match (*id, attr) {
            (OPERATING_STATE_STRUCT, Attr::Struct(OPERATING_STATE_STRUCT_ID, members)) => {
                for (member, value) in members {
                    if let (OPERATING_STATE, Attr::Value(Value::Scalar(PValue::DInt(code)))) =
                        (*member, value)
                    {
                        codes.push(*code);
                    }
                }
            }
            (CPU_EXEC_UNIT_EXECUTING, Attr::Value(Value::Scalar(PValue::UInt(v)))) => {
                executing.push(*v)
            }
            (CPU_EXEC_UNIT_OPERATING_MODE, Attr::Value(Value::Scalar(PValue::UInt(v)))) => {
                mode.push(*v)
            }
            _ => {}
        }
    }
    let all =
        |values: &[i32], wanted: i32| !values.is_empty() && values.iter().all(|v| *v == wanted);
    let all16 =
        |values: &[u16], wanted: u16| !values.is_empty() && values.iter().all(|v| *v == wanted);
    Ok(if !codes.is_empty() {
        if all(&codes, STATE_RUN) {
            CpuState::Run
        } else if all(&codes, STATE_STOP) {
            CpuState::Stop
        } else {
            CpuState::Unknown
        }
    } else if all16(&executing, 1) && all16(&mode, 7) {
        CpuState::Run
    } else if all16(&executing, 0) && all16(&mode, 0) {
        CpuState::Stop
    } else {
        CpuState::Unknown
    })
}

/// Values of CPUexecUnit.OperatingStateREQ. Only `Stop` and `Run` are confirmed on PLCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatingStateRequest {
    Stop = 1,
    ResetRetentive = 2,
    Run = 3,
    RunRedundant = 4,
}

/// The SetVariable payload that requests an operating state (a DInt on theCPUexecUnit).
pub fn operating_state_payload(state: OperatingStateRequest) -> Vec<u8> {
    let mut value = Vec::from([0x00, datatype::DINT]);
    vlq::put_i32(&mut value, state as i32);
    set_variable_payload(NATIVE_THE_CPU_EXEC_UNIT_RID, OPERATING_STATE_REQ, &value)
}

/// The GetVarSubStreamed payload that reads the PLC clock.
pub fn clock_read_payload() -> Vec<u8> {
    get_var_substreamed_payload(NATIVE_THE_CPU_COMMON_RID, CPU_COMMON_TIME)
}

/// The SetVariable payload that sets the PLC clock, in nanoseconds since 1970 UTC.
pub fn clock_write_payload(nanoseconds: u64) -> Vec<u8> {
    let mut value = Vec::from([0x00, datatype::TIMESTAMP]);
    value.extend_from_slice(&nanoseconds.to_be_bytes());
    set_variable_payload(NATIVE_THE_CPU_COMMON_RID, CPU_COMMON_TIME, &value)
}

/// A GetVarSubStreamed reply: a return value, an optional zero byte, one PValue.
/// `Err(DecodeError::Remote)` when the PLC refused the read.
pub fn variable_reply(payload: &[u8]) -> Result<PValue, DecodeError> {
    let mut cursor = Cursor::new(payload);
    let rv = cursor.vlq_u64()?;
    if rv != 0 {
        return Err(DecodeError::Remote(rv));
    }
    let wanted = |flags: u8, dt: u8| {
        flags == 0 && matches!(dt, datatype::BLOB | datatype::WSTRING | datatype::TIMESTAMP)
    };
    let here = cursor.rest();
    if !(here.len() >= 2 && wanted(here[0], here[1])) && here.first() == Some(&0) {
        cursor.u8()?;
    }
    pvalue::decode(&mut cursor)
}

/// The PLC clock from its reply: nanoseconds since 1970 UTC.
pub fn clock_from_reply(payload: &[u8]) -> Result<u64, DecodeError> {
    match variable_reply(payload)? {
        PValue::Timestamp(ns) => Ok(ns),
        _ => Err(DecodeError::Invalid {
            offset: 0,
            what: "expected the PLC time as a Timestamp",
        }),
    }
}

/// What a CPU reports about itself in its I&M records and module name; `None` for
/// a read the PLC refused or answered with an empty record (s7commplus `PlcIdentification`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PlcIdentification {
    pub order_number: Option<String>,
    pub serial_number: Option<String>,
    pub hardware_revision: Option<u16>,
    /// With its prefix, e.g. `V4.5.2`.
    pub firmware: Option<String>,
    pub plant_designation: Option<String>,
    pub location: Option<String>,
    pub installation_date: Option<String>,
    pub additional_information: Option<String>,
    pub module_name: Option<String>,
}

/// The reads of an identification: the four I&M records on object 49, then the
/// module name (ObjectVariableTypeName) on theCPUcommon. The key is the address.
pub fn identification_reads() -> Vec<(u32, Vec<u8>)> {
    let mut reads: Vec<(u32, Vec<u8>)> = [IM0_DATA, IM1_DATA, IM2_DATA, IM3_DATA]
        .iter()
        .map(|a| (*a, get_var_substreamed_payload(NATIVE_THE_IM_DATA_RID, *a)))
        .collect();
    reads.push((
        crate::message::ids::OBJECT_VARIABLE_TYPE_NAME,
        get_var_substreamed_payload(
            NATIVE_THE_CPU_COMMON_RID,
            crate::message::ids::OBJECT_VARIABLE_TYPE_NAME,
        ),
    ));
    reads
}

const HEADER: usize = 6;

fn text(record: &[u8], start: usize, length: usize) -> String {
    let field = &record[start..start + length];
    let s: String = field
        .iter()
        .map(|&b| {
            if b.is_ascii() {
                char::from(b)
            } else {
                '\u{fffd}'
            }
        })
        .collect();
    String::from(s.trim_matches(|c| c == ' ' || c == '\0'))
}

fn check_record(record: &[u8], block_type: u16, size: usize) -> Result<(), DecodeError> {
    if record.len() < size {
        return Err(DecodeError::Invalid {
            offset: record.len(),
            what: "I&M record too short",
        });
    }
    if u16::from_be_bytes([record[0], record[1]]) != block_type {
        return Err(DecodeError::Invalid {
            offset: 0,
            what: "unexpected I&M block type",
        });
    }
    Ok(())
}

/// Adds one identification reply (keyed as in [`identification_reads`]) to `into`.
/// A refused read is skipped, and so is an empty I&M1 to I&M3 record, which a CPU
/// with no project loaded returns; a malformed one is an error.
pub fn add_identification_reply(
    into: &mut PlcIdentification,
    key: u32,
    payload: &[u8],
) -> Result<(), DecodeError> {
    let value = match variable_reply(payload) {
        Err(DecodeError::Remote(_)) => return Ok(()),
        other => other?,
    };
    if key == crate::message::ids::OBJECT_VARIABLE_TYPE_NAME {
        let PValue::WString(name) = value else {
            return Err(DecodeError::Invalid {
                offset: 0,
                what: "expected the module name as a WString",
            });
        };
        into.module_name = Some(String::from_utf8_lossy(&name).into_owned());
        return Ok(());
    }
    let record = match value {
        PValue::Blob { data, .. } | PValue::TypedBlob { data, .. } => data,
        _ => {
            return Err(DecodeError::Invalid {
                offset: 0,
                what: "expected an I&M record as a BLOB",
            });
        }
    };
    if record.is_empty() && key != IM0_DATA {
        return Ok(());
    }
    add_identification_record(into, key, &record)
}

/// Adds one I&M record (the BLOB of an [`identification_reads`] reply) to `into`.
pub fn add_identification_record(
    into: &mut PlcIdentification,
    key: u32,
    record: &[u8],
) -> Result<(), DecodeError> {
    match key {
        IM0_DATA => {
            check_record(record, 0x20, HEADER + 54)?;
            let prefix = record[HEADER + 40];
            if !b"VRPUT".contains(&prefix) {
                return Err(DecodeError::Invalid {
                    offset: HEADER + 40,
                    what: "unknown firmware revision prefix",
                });
            }
            into.order_number = Some(text(record, HEADER + 2, 20));
            into.serial_number = Some(text(record, HEADER + 22, 16));
            into.hardware_revision = Some(u16::from_be_bytes([
                record[HEADER + 38],
                record[HEADER + 39],
            ]));
            into.firmware = Some(alloc::format!(
                "{}{}.{}.{}",
                char::from(prefix),
                record[HEADER + 41],
                record[HEADER + 42],
                record[HEADER + 43]
            ));
        }
        IM1_DATA => {
            check_record(record, 0x21, HEADER + 54)?;
            into.plant_designation = Some(text(record, HEADER, 32));
            into.location = Some(text(record, HEADER + 32, 22));
        }
        IM2_DATA => {
            check_record(record, 0x22, HEADER + 16)?;
            into.installation_date = Some(text(record, HEADER, 16));
        }
        IM3_DATA => {
            check_record(record, 0x23, HEADER + 54)?;
            into.additional_information = Some(text(record, HEADER, 54));
        }
        _ => {}
    }
    Ok(())
}
