//! The CPU's cycle time and memory usage, and what it lets its clients ask for, each from one
//! read of several variables of one object (s7commplus `cpu_usage.py` and `cpu_limits.py`,
//! which say on which CPUs they were seen).

use crate::DecodeError;
use crate::cursor::Cursor;
use crate::explored::invalid;
use crate::message::{QualifierForm, put_object_qualifier};
use crate::pvalue::PValue;
use crate::tree::{Value, decode_value};
use crate::vlq;
use alloc::vec::Vec;
use core::time::Duration;

/// The variables of the CPU execution unit (object 52), in the order TIA Portal asks for them.
pub const CYCLE_TIME_VARIABLES: [u32; 5] = [2171, 2172, 2173, 2174, 2175];
/// The memory variables of `theCPUcommon` (object 50).
pub const MEMORY_VARIABLES: [u32; 10] =
    [2343, 2344, 2416, 2417, 2418, 2419, 4554, 4555, 4556, 4557];
/// The card reader/writer, whose memory card is the load memory of an S7-1500.
pub const NATIVE_THE_CARD_READER_WRITER_RID: u32 = 51;
/// The size and use of the memory card.
pub const MEMORY_CARD_VARIABLES: [u32; 2] = [2116, 2117];

const OBJECT_ROOT: u32 = 201;
const SYSTEM_LIMITS: u32 = 1037;
const FREE_ITEMS: u32 = 1081;
/// The array and element of each field of [`CommunicationLimits`].
const LIMIT_VARIABLES: [(u32, u32); 8] = [
    (SYSTEM_LIMITS, 1000),
    (SYSTEM_LIMITS, 1001),
    (SYSTEM_LIMITS, 0),
    (FREE_ITEMS, 0),
    (SYSTEM_LIMITS, 1),
    (FREE_ITEMS, 1),
    (SYSTEM_LIMITS, 2),
    (FREE_ITEMS, 2),
];
/// How many variables [`limits_read_payload`] asks for.
pub const LIMIT_COUNT: usize = LIMIT_VARIABLES.len();

/// The cycle time of the CPU. A value the PLC did not send is `None`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CycleTime {
    /// The current or last cycle.
    pub current: Option<Duration>,
    /// The shortest cycle measured.
    pub shortest: Option<Duration>,
    /// The longest cycle measured.
    pub longest: Option<Duration>,
    /// The configured minimum cycle time, 0 when none is set.
    pub minimum: Option<Duration>,
    /// The configured cycle monitoring time.
    pub monitoring: Option<Duration>,
}

/// The size of one of the CPU's memories and how much of it is in use, in bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryArea {
    pub total: u64,
    pub used: u64,
}

impl MemoryArea {
    /// The bytes not in use.
    pub fn free(self) -> u64 {
        self.total.saturating_sub(self.used)
    }
}

/// How much of the CPU's memories is in use. A memory the PLC does not report is `None`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryUsage {
    /// The load memory: the memory card of an S7-1500.
    pub load: Option<MemoryArea>,
    /// The work memory; on an S7-1500 `code` and `data` together.
    pub work: Option<MemoryArea>,
    /// The part of an S7-1500's work memory for code.
    pub code: Option<MemoryArea>,
    /// The part of an S7-1500's work memory for data.
    pub data: Option<MemoryArea>,
    pub retain: Option<MemoryArea>,
}

/// What a CPU lets its clients ask for. A limit the PLC did not send is `None`. The
/// subscription limits are those of all clients together.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CommunicationLimits {
    /// The most tags in one read request.
    pub tags_per_read: Option<u64>,
    /// The most tags in one write request.
    pub tags_per_write: Option<u64>,
    pub subscriptions: Option<u64>,
    pub subscriptions_free: Option<u64>,
    /// The most tags in all subscriptions.
    pub subscribed_tags: Option<u64>,
    pub subscribed_tags_free: Option<u64>,
    /// In bytes.
    pub subscription_memory: Option<u64>,
    pub subscription_memory_free: Option<u64>,
}

/// The GetMultiVariables payload that reads several variables of one object.
pub fn variables_read_payload(object_id: u32, variables: &[u32], form: QualifierForm) -> Vec<u8> {
    let mut out = object_id.to_be_bytes().to_vec();
    vlq::put_u32(&mut out, variables.len() as u32);
    vlq::put_u32(&mut out, variables.len() as u32);
    for v in variables {
        vlq::put_u32(&mut out, *v);
    }
    put_object_qualifier(&mut out, form, 0);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// The GetMultiVariables payload that reads the communication limits.
pub fn limits_read_payload(form: QualifierForm) -> Vec<u8> {
    let mut out = Vec::from([0, 0, 0, 0]);
    vlq::put_u32(&mut out, LIMIT_COUNT as u32);
    vlq::put_u32(&mut out, 5 * LIMIT_COUNT as u32);
    for (array, element) in LIMIT_VARIABLES {
        for field in [0, OBJECT_ROOT, 2, array, element] {
            vlq::put_u32(&mut out, field);
        }
    }
    put_object_qualifier(&mut out, form, 0);
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

/// The return value of a reply and the `count` integers it holds, `None` for a variable the
/// PLC refused. The read failed when the return value is not 0 and there is no integer.
pub fn variables_from_reply(
    payload: &[u8],
    count: usize,
) -> Result<(u64, Vec<Option<i128>>), DecodeError> {
    let mut cursor = Cursor::new(payload);
    let return_value = cursor.vlq_u64()?;
    let mut values = alloc::vec![None; count];
    loop {
        let item = cursor.vlq_u32()? as usize;
        if item == 0 {
            return Ok((return_value, values));
        }
        let slot = values
            .get_mut(item - 1)
            .ok_or(invalid("a variable that was not asked for"))?;
        *slot = match decode_value(&mut cursor)? {
            Value::Scalar(
                v @ (PValue::UDInt(_) | PValue::DInt(_) | PValue::ULInt(_) | PValue::Timespan(_)),
            ) => v.as_i128(),
            _ => return Err(invalid("a variable that is not an integer")),
        };
    }
}

fn number(values: &[Option<i128>], index: usize) -> Option<u64> {
    u64::try_from((*values.get(index)?)?).ok()
}

impl CycleTime {
    /// From the values of [`CYCLE_TIME_VARIABLES`].
    pub fn from_values(values: &[Option<i128>]) -> CycleTime {
        let at = |index| number(values, index).map(Duration::from_nanos);
        CycleTime {
            current: at(4),
            shortest: at(3),
            longest: at(2),
            minimum: at(1),
            monitoring: at(0),
        }
    }
}

impl MemoryUsage {
    /// From the values of [`MEMORY_VARIABLES`] and [`MEMORY_CARD_VARIABLES`].
    pub fn from_values(values: &[Option<i128>], card: &[Option<i128>]) -> MemoryUsage {
        // An S7-1200 answers 0 for the size of a memory it does not have.
        let area = |values: &[Option<i128>], size, used| {
            let total = number(values, size).filter(|total| *total != 0)?;
            Some(MemoryArea {
                total,
                used: number(values, used)?,
            })
        };
        let code = area(values, 6, 9);
        MemoryUsage {
            load: area(card, 0, 1)
                .filter(|_| code.is_some())
                .or_else(|| area(values, 0, 1)),
            work: area(values, 4, 5),
            code,
            data: area(values, 7, 8),
            retain: area(values, 2, 3),
        }
    }
}

impl CommunicationLimits {
    /// From the values of a reply to [`limits_read_payload`].
    pub fn from_values(values: &[Option<i128>]) -> CommunicationLimits {
        let at = |index| number(values, index);
        CommunicationLimits {
            tags_per_read: at(0),
            tags_per_write: at(1),
            subscriptions: at(2),
            subscriptions_free: at(3),
            subscribed_tags: at(4),
            subscribed_tags_free: at(5),
            subscription_memory: at(6),
            subscription_memory_free: at(7),
        }
    }
}
