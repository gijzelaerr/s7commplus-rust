//! Trace jobs and block watch jobs of a PLC (experimental, as in s7commplus `trace.py`, which
//! has the sources; only the reads of a PLC without trace jobs were tested on PLCs).
//!
//! A trace job records tags in the PLC when its trigger comes; TIA Portal's trace editor shows
//! it. A watch job reports the values inside a block while it runs; TIA Portal's "Monitoring
//! on" in the block editor uses one. What a job records, and when, is in byte strings of an
//! unpublished format: the request and the trigger, and for a trace the interpretation, which
//! tells how to read its samples. They are sent and returned as they are. Take them from a
//! trace that TIA Portal made or from a recording of TIA Portal.

use crate::DecodeError;
use crate::explored::{self, invalid};
use crate::message::{ids, put_udint_array};
use crate::notification::{Notification, NotificationItem};
use crate::pvalue::{datatype, put_bytes};
use crate::subscription::{InvalidArgument, attribute, element, scalar, sub_ids, wstring};
use crate::tree::{Item, Object};
use crate::vlq;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// The object whose children are the jobs of the PLC.
pub const TIS_JOB_CONTAINER_RID: u32 = 7;
/// The object whose children are the saved measurements.
pub const MEASUREMENTS_RID: u32 = 116;
/// The attribute that enables a job, and the one that says whether it is.
pub const JOB_ENABLED_CONFIGURED: u32 = 2687;
pub const JOB_ENABLED: u32 = 2688;
/// The attribute of a watch's subscription reference that asks for more reports.
pub const WATCH_REFERENCE_ADD_CREDIT: u32 = 2711;

const TRACE_JOB_CLASS: u32 = 8138;
const MEASUREMENT_CLASS: u32 = 8143;
const WATCH_JOB_CLASS: u32 = 2709;
const WATCH_REFERENCE_CLASS: u32 = 2712;
const WATCH_REFERENCE_JOB: u32 = 2697;
/// The relation id that has the PLC choose the id of an object.
const NEW_RID_ON_SERVER: u32 = 211;
const WATCH_SUBSCRIPTION_RID: u32 = 0x7fff_c001;

const JOB_CONTINUING: u32 = 2689;
const JOB_CREATED: u32 = 2690;
const JOB_MODIFYING: u32 = 2691;
const JOB_CREDIT: u32 = 2692;
const JOB_REQUEST: u32 = 2693;
const JOB_TRIGGER: u32 = 2694;
const JOB_RESULT: u32 = 2695;
const JOB_BUFFER_SIZE: u32 = 7647;
const JOB_CLIENT_DATA: u32 = 7648;
const JOB_INTERPRETATION: u32 = 8140;
const JOB_SAMPLES: u32 = 8142;

const MEASUREMENT_ACTIVATED: u32 = 8145;
const MEASUREMENT_INTERPRETATION: u32 = 8147;
const MEASUREMENT_SAMPLES: u32 = 8148;
const MEASUREMENT_BUFFER_SIZE: u32 = 8149;
const MEASUREMENT_SEQUENCE: u32 = 8150;
const MEASUREMENT_REQUEST: u32 = 8151;
const MEASUREMENT_RESULT: u32 = 8152;
const MEASUREMENT_SAVED: u32 = 8153;
const MEASUREMENT_TRIGGER: u32 = 8154;

const RESULT_REFERENCE: u32 = 9;
const CREDIT_REFERENCE: u32 = 10;
const ENABLED_REFERENCE: u32 = 11;

/// The attributes [`parse_traces`] reads; the last two are the recording.
pub const TRACE_ATTRIBUTES: [u32; 12] = [
    ids::OBJECT_VARIABLE_TYPE_NAME,
    JOB_ENABLED_CONFIGURED,
    JOB_ENABLED,
    JOB_CONTINUING,
    JOB_CREATED,
    JOB_REQUEST,
    JOB_TRIGGER,
    JOB_BUFFER_SIZE,
    JOB_CLIENT_DATA,
    JOB_INTERPRETATION,
    JOB_RESULT,
    JOB_SAMPLES,
];
/// The attributes [`parse_stored_traces`] reads; the last two are the recording.
pub const MEASUREMENT_ATTRIBUTES: [u32; 10] = [
    ids::OBJECT_VARIABLE_TYPE_NAME,
    MEASUREMENT_ACTIVATED,
    MEASUREMENT_INTERPRETATION,
    MEASUREMENT_BUFFER_SIZE,
    MEASUREMENT_SEQUENCE,
    MEASUREMENT_REQUEST,
    MEASUREMENT_SAVED,
    MEASUREMENT_TRIGGER,
    MEASUREMENT_RESULT,
    MEASUREMENT_SAMPLES,
];

/// A trace job in a PLC.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Trace {
    /// The object it is in the PLC, which
    /// [`set_trace_enabled`](crate::client::Client::set_trace_enabled) and
    /// [`delete_trace`](crate::client::Client::delete_trace) take.
    pub object_id: u32,
    pub name: String,
    /// Whether it waits for its trigger or records; `None` when the PLC does not say.
    pub enabled: Option<bool>,
    /// Whether it stays when the connection that made it ends; `None` when the PLC does not
    /// say.
    pub permanent: Option<bool>,
    /// In microseconds since 1970, UTC.
    pub created: Option<u64>,
    /// The bytes reserved for its samples.
    pub buffer_size: Option<u64>,
    /// What it records, as the PLC holds it.
    pub request: Vec<u8>,
    /// When it records.
    pub trigger: Vec<u8>,
    /// How to read its samples.
    pub interpretation: Vec<u8>,
    /// What the program that made it stored with it.
    pub client_data: Vec<u8>,
    /// The state of the recording, as the PLC holds it; empty unless it was read.
    pub result: Vec<u8>,
    /// What it recorded, as the PLC holds it; empty unless it was read.
    pub samples: Vec<u8>,
}

impl Trace {
    /// Whether the trigger came and the recording ended, by the first bytes of `result`.
    pub fn completed(&self) -> bool {
        self.result.first() == Some(&0x0c)
            && self
                .result
                .get(16..19)
                .is_some_and(|state| state.iter().all(|b| *b != 0))
    }
}

/// A trace measurement saved on the memory card of a PLC.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredTrace {
    /// The object it is in the PLC, which
    /// [`delete_stored_trace`](crate::client::Client::delete_stored_trace) takes.
    pub object_id: u32,
    pub name: String,
    /// When its trace job was enabled, in microseconds since 1970, UTC.
    pub activated: Option<u64>,
    /// In microseconds since 1970, UTC.
    pub saved: Option<u64>,
    /// Its number among those of the same trace.
    pub sequence_number: Option<u64>,
    pub buffer_size: Option<u64>,
    /// This and the fields below are as in [`Trace`].
    pub request: Vec<u8>,
    pub trigger: Vec<u8>,
    pub interpretation: Vec<u8>,
    pub result: Vec<u8>,
    pub samples: Vec<u8>,
}

/// A timestamp attribute in microseconds since 1970; `None` without it or for a zero.
fn time(object: &Object, id: u32) -> Option<u64> {
    explored::unsigned(object, id)
        .filter(|nanoseconds| *nanoseconds != 0)
        .map(|nanoseconds| nanoseconds / 1000)
}

/// The trace jobs in a reply of [`TIS_JOB_CONTAINER_RID`].
pub fn parse_traces(trees: &[Vec<Item>]) -> Result<Vec<Trace>, DecodeError> {
    let container = explored::object(trees, TIS_JOB_CONTAINER_RID)?;
    let mut objects = Vec::new();
    container.walk(&mut objects);
    Ok(objects
        .into_iter()
        // The class of a trace job is said to differ by firmware.
        .filter(|o| o.class_id == TRACE_JOB_CLASS || o.attribute(JOB_INTERPRETATION).is_some())
        .map(|o| Trace {
            object_id: o.relation_id,
            name: explored::text(o, ids::OBJECT_VARIABLE_TYPE_NAME),
            enabled: explored::boolean(o, JOB_ENABLED)
                .or_else(|| explored::boolean(o, JOB_ENABLED_CONFIGURED)),
            permanent: explored::boolean(o, JOB_CONTINUING),
            created: time(o, JOB_CREATED),
            buffer_size: explored::unsigned(o, JOB_BUFFER_SIZE),
            request: explored::first_blob(o, JOB_REQUEST),
            trigger: explored::first_blob(o, JOB_TRIGGER),
            interpretation: explored::first_blob(o, JOB_INTERPRETATION),
            client_data: explored::first_blob(o, JOB_CLIENT_DATA),
            result: explored::first_blob(o, JOB_RESULT),
            samples: explored::first_blob(o, JOB_SAMPLES),
        })
        .collect())
}

/// The saved measurements in a reply of [`MEASUREMENTS_RID`].
pub fn parse_stored_traces(trees: &[Vec<Item>]) -> Result<Vec<StoredTrace>, DecodeError> {
    let container = explored::object(trees, MEASUREMENTS_RID)?;
    let mut objects = Vec::new();
    container.walk(&mut objects);
    Ok(objects
        .into_iter()
        .filter(|o| o.class_id == MEASUREMENT_CLASS)
        .map(|o| StoredTrace {
            object_id: o.relation_id,
            name: explored::text(o, ids::OBJECT_VARIABLE_TYPE_NAME),
            activated: time(o, MEASUREMENT_ACTIVATED),
            saved: time(o, MEASUREMENT_SAVED),
            sequence_number: explored::unsigned(o, MEASUREMENT_SEQUENCE),
            buffer_size: explored::unsigned(o, MEASUREMENT_BUFFER_SIZE),
            request: explored::first_blob(o, MEASUREMENT_REQUEST),
            trigger: explored::first_blob(o, MEASUREMENT_TRIGGER),
            interpretation: explored::first_blob(o, MEASUREMENT_INTERPRETATION),
            result: explored::first_blob(o, MEASUREMENT_RESULT),
            samples: explored::first_blob(o, MEASUREMENT_SAMPLES),
        })
        .collect())
}

/// An attribute with an untyped BLOB.
fn blob(out: &mut Vec<u8>, id: u32, data: &[u8]) {
    let mut body = Vec::from([0]);
    put_bytes(&mut body, data);
    scalar(out, id, datatype::BLOB, &body);
}

/// The CreateObject payload of one object in `parent`.
fn create_object(
    parent: u32,
    relation_id: u32,
    class_id: u32,
    class_flags: u32,
    body: &[u8],
) -> Vec<u8> {
    let mut out = parent.to_be_bytes().to_vec();
    out.extend_from_slice(&[0, datatype::UDINT, 0, 0, 0, 0, 0, element::START_OF_OBJECT]);
    out.extend_from_slice(&relation_id.to_be_bytes());
    vlq::put_u32(&mut out, class_id);
    vlq::put_u32(&mut out, class_flags);
    out.push(0);
    out.extend_from_slice(body);
    out.extend_from_slice(&[element::TERMINATING_OBJECT, 0, 0, 0, 0]);
    out
}

/// What [`create_trace`](crate::client::Client::create_trace) installs. The request, trigger
/// and interpretation say what to record, when, and how to read the samples; they are those of
/// a trace that TIA Portal made, e.g. of [`traces`](crate::client::Client::traces).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraceJob {
    pub name: String,
    pub request: Vec<u8>,
    pub trigger: Vec<u8>,
    pub interpretation: Vec<u8>,
    /// The bytes to reserve for the samples.
    pub buffer_size: u32,
    /// Anything to store with the job.
    pub client_data: Option<Vec<u8>>,
    /// Remove the job when this connection ends.
    pub temporary: bool,
    /// Do not wait for the trigger until it is enabled.
    pub disabled: bool,
}

impl TraceJob {
    /// The CreateObject payload that installs the job.
    pub fn payload(&self) -> Result<Vec<u8>, InvalidArgument> {
        if self.request.is_empty() || self.trigger.is_empty() || self.interpretation.is_empty() {
            return Err(InvalidArgument(
                "a trace needs a request, a trigger and an interpretation",
            ));
        }
        let mut body = Vec::new();
        wstring(&mut body, ids::OBJECT_VARIABLE_TYPE_NAME, &self.name);
        blob(&mut body, JOB_REQUEST, &self.request);
        blob(&mut body, JOB_TRIGGER, &self.trigger);
        let size = vlq::encode_u32(self.buffer_size);
        scalar(&mut body, JOB_BUFFER_SIZE, datatype::UDINT, &size);
        blob(&mut body, JOB_INTERPRETATION, &self.interpretation);
        if let Some(data) = &self.client_data {
            blob(&mut body, JOB_CLIENT_DATA, data);
        }
        if self.temporary {
            // A trace job is permanent unless told otherwise.
            scalar(&mut body, JOB_CONTINUING, datatype::BOOL, &[0]);
        }
        Ok(create_object(
            TIS_JOB_CONTAINER_RID,
            NEW_RID_ON_SERVER,
            TRACE_JOB_CLASS,
            0x20,
            &body,
        ))
    }
}

/// The CreateObject payload of a block watch job in the session's object.
pub fn watch_job_payload(
    session_id: u32,
    name: &str,
    request: &[u8],
    trigger: &[u8],
) -> Result<Vec<u8>, InvalidArgument> {
    if request.is_empty() || trigger.is_empty() {
        return Err(InvalidArgument(
            "a block watch needs a request and a trigger",
        ));
    }
    let mut body = Vec::new();
    wstring(&mut body, ids::OBJECT_VARIABLE_TYPE_NAME, name);
    blob(&mut body, JOB_REQUEST, request);
    blob(&mut body, JOB_TRIGGER, trigger);
    scalar(&mut body, JOB_MODIFYING, datatype::BOOL, &[0]);
    Ok(create_object(
        session_id,
        NEW_RID_ON_SERVER,
        WATCH_JOB_CLASS,
        0,
        &body,
    ))
}

/// The CreateObject payload of the subscription to a block watch job, with its reference
/// object.
pub fn watch_subscription_payload(
    container_id: u32,
    session_id: u32,
    job_id: u32,
    name: &str,
) -> Vec<u8> {
    let mut references = Vec::from([0x8001_0000, 0, 3]);
    for (reference, variable) in [
        (RESULT_REFERENCE, JOB_RESULT),
        (CREDIT_REFERENCE, JOB_CREDIT),
        (ENABLED_REFERENCE, JOB_ENABLED),
    ] {
        references.extend([0x8012_0001, reference, session_id, job_id, 0, variable]);
    }
    let mut body = Vec::new();
    let out = &mut body;
    let type_name = ids::OBJECT_VARIABLE_TYPE_NAME;
    wstring(out, type_name, &format!("Subscription_{name}"));
    scalar(out, sub_ids::FUNCTION_CLASS_ID, datatype::USINT, &[1]);
    scalar(out, sub_ids::MISSED_SENDINGS, datatype::UINT, &[0, 0]);
    scalar(out, sub_ids::SUBSYSTEM_ERROR, datatype::LINT, &[0]);
    scalar(out, sub_ids::ROUTE_MODE, datatype::USINT, &[1]);
    scalar(out, sub_ids::ACTIVE, datatype::BOOL, &[1]);
    attribute(out, sub_ids::REFERENCE_LIST);
    put_udint_array(out, &references);
    scalar(out, sub_ids::CYCLE_TIME, datatype::UDINT, &[0]);
    scalar(out, sub_ids::DISABLED, datatype::USINT, &[0]);
    scalar(out, sub_ids::COUNT, datatype::USINT, &[0]);
    scalar(out, sub_ids::CREDIT_LIMIT, datatype::INT, &[0xff, 0xff]);
    scalar(out, sub_ids::TICKS, datatype::UINT, &[0xff, 0xff]);
    scalar(out, 1055, datatype::USINT, &[0]);
    out.push(element::START_OF_OBJECT);
    out.extend_from_slice(&NEW_RID_ON_SERVER.to_be_bytes());
    vlq::put_u32(out, WATCH_REFERENCE_CLASS);
    out.extend_from_slice(&[0, 0]);
    wstring(out, type_name, &format!("TisSubscriptionRef_{name}"));
    scalar(out, sub_ids::REFERENCE_TRIGGER_MODE, datatype::USINT, &[1]);
    scalar(out, WATCH_REFERENCE_ADD_CREDIT, datatype::USINT, &[0]);
    out.push(element::RELATION);
    vlq::put_u32(out, WATCH_REFERENCE_JOB);
    out.extend_from_slice(&job_id.to_be_bytes());
    out.push(element::TERMINATING_OBJECT);
    create_object(
        container_id,
        WATCH_SUBSCRIPTION_RID,
        sub_ids::CLASS_SUBSCRIPTION,
        0,
        &body,
    )
}

/// One report of a block watch job.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockWatchResult {
    /// The watch that [`create_block_watch`](crate::client::Client::create_block_watch)
    /// returned.
    pub watch_id: u32,
    pub sequence_number: u32,
    /// Whether the job is enabled; `None` when the PLC did not send it.
    pub enabled: Option<bool>,
    /// The values, at the offsets its request gave them.
    pub data: Vec<u8>,
}

/// A watch point in a [`BlockWatchResult`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchPoint {
    /// How often it was reached.
    pub executions: u32,
    /// The result of logic operation; `None` when it was not reached.
    pub rlo: Option<bool>,
}

impl BlockWatchResult {
    /// The report in a notification.
    pub fn from_notification(notification: &Notification) -> BlockWatchResult {
        let mut result = BlockWatchResult {
            watch_id: notification.subscription_id,
            sequence_number: notification.sequence_number,
            ..BlockWatchResult::default()
        };
        for item in &notification.items {
            let (NotificationItem::Value(reference, value)
            | NotificationItem::ValueVlq(reference, value)) = item
            else {
                continue;
            };
            match *reference {
                RESULT_REFERENCE => result.data = value.raw_bytes(),
                ENABLED_REFERENCE => {
                    result.enabled = value.raw_bytes().first().map(|enabled| *enabled != 0);
                }
                _ => {}
            }
        }
        result
    }

    /// Reads the watch point at an offset of `data`.
    pub fn watch_point(&self, offset: usize) -> Result<WatchPoint, DecodeError> {
        let word = self
            .data
            .get(offset..)
            .and_then(|rest| rest.first_chunk::<4>())
            .ok_or(invalid("no watch point at this offset"))?;
        let word = u32::from_be_bytes(*word);
        Ok(WatchPoint {
            executions: word & 0x3fff_ffff,
            rlo: (word != 0).then_some(word >> 31 != 0),
        })
    }
}
