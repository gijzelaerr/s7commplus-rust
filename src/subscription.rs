//! Data-change subscriptions: the CreateObject request, notification routing and
//! credits, as s7commplus `subscription.py` and `client.create_subscription` do them.

use crate::message::{QualifierForm, ids, put_object_qualifier, set_variable_payload};
use crate::notification::{Notification, NotificationItem};
use crate::pvalue::datatype;
use crate::vlq;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

/// Element tags of an object tree.
pub mod element {
    pub const START_OF_OBJECT: u8 = 0xa1;
    pub const TERMINATING_OBJECT: u8 = 0xa2;
    pub const ATTRIBUTE: u8 = 0xa3;
    pub const RELATION: u8 = 0xa4;
}

/// Subscription class and attribute ids (s7commplus `protocol.Ids`).
pub mod sub_ids {
    pub const CLASS_SUBSCRIPTION: u32 = 1001;
    pub const MISSED_SENDINGS: u32 = 1002;
    pub const SUBSYSTEM_ERROR: u32 = 1003;
    pub const REFERENCE_TRIGGER_MODE: u32 = 1005;
    pub const ROUTE_MODE: u32 = 1040;
    pub const ACTIVE: u32 = 1041;
    pub const REFERENCE_LIST: u32 = 1048;
    pub const CYCLE_TIME: u32 = 1049;
    pub const DELAY_TIME: u32 = 1050;
    pub const DISABLED: u32 = 1051;
    pub const COUNT: u32 = 1052;
    pub const CREDIT_LIMIT: u32 = 1053;
    pub const TICKS: u32 = 1054;
    pub const FUNCTION_CLASS_ID: u32 = 1082;
}

/// The relation id of the first subscription a session creates.
pub const FIRST_RELATION_ID: u32 = 0x7fff_c001;

/// An argument out of range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidArgument(pub &'static str);

impl core::fmt::Display for InvalidArgument {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for InvalidArgument {}

/// One variable of a subscription: an access area and its LID path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionItem {
    pub access_area: u32,
    pub lids: Vec<u32>,
    pub access_sub_area: Option<u32>,
    pub symbol_crc: u32,
    /// 0 means the item's 1-based position.
    pub reference_id: u32,
}

impl SubscriptionItem {
    /// An item for an access area and LID path.
    pub fn new(access_area: u32, lids: Vec<u32>) -> Self {
        SubscriptionItem {
            access_area,
            lids,
            access_sub_area: None,
            symbol_crc: 0,
            reference_id: 0,
        }
    }

    /// Parses a `browse` access sequence such as `8A0E0007.A.2`.
    pub fn from_access_sequence(sequence: &str) -> Result<Self, InvalidArgument> {
        let mut parts = sequence.split('.');
        let area = parts.next().unwrap_or("");
        let hex = |p: &str| {
            if p.is_empty() {
                return Err(InvalidArgument("access sequence parts must be hexadecimal"));
            }
            u32::from_str_radix(p, 16)
                .map_err(|_| InvalidArgument("access sequence parts must be hexadecimal"))
        };
        let access_area = hex(area)?;
        let lids = parts.map(hex).collect::<Result<Vec<_>, _>>()?;
        if lids.is_empty() {
            return Err(InvalidArgument(
                "an access sequence needs an access area and at least one LID",
            ));
        }
        Ok(SubscriptionItem::new(access_area, lids))
    }

    /// The explicit sub-area, else DB actual values for a DB, else the controller area's.
    pub fn resolved_sub_area(&self) -> u32 {
        match self.access_sub_area {
            Some(area) => area,
            None if self.access_area & 0xffff_0000 == ids::DB_ACCESS_AREA_BASE => {
                ids::DB_VALUE_ACTUAL
            }
            None => ids::CONTROLLER_AREA_VALUE_ACTUAL,
        }
    }
}

/// Gives every item without a reference id its 1-based position, and rejects duplicates.
pub fn number_items(items: &[SubscriptionItem]) -> Result<Vec<SubscriptionItem>, InvalidArgument> {
    let mut used = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        if item.lids.is_empty() {
            return Err(InvalidArgument(
                "a subscription item needs at least one LID",
            ));
        }
        let mut item = item.clone();
        if item.reference_id == 0 {
            item.reference_id = index as u32 + 1;
        }
        if !used.insert(item.reference_id) {
            return Err(InvalidArgument("duplicate subscription reference id"));
        }
        out.push(item);
    }
    Ok(out)
}

pub(crate) fn attribute(out: &mut Vec<u8>, id: u32) {
    out.push(element::ATTRIBUTE);
    vlq::put_u32(out, id);
}

pub(crate) fn scalar(out: &mut Vec<u8>, id: u32, dt: u8, body: &[u8]) {
    attribute(out, id);
    out.extend_from_slice(&[0x00, dt]);
    out.extend_from_slice(body);
}

pub(crate) fn wstring(out: &mut Vec<u8>, id: u32, text: &str) {
    attribute(out, id);
    out.extend_from_slice(&[0x00, datatype::WSTRING]);
    vlq::put_u32(out, text.len() as u32);
    out.extend_from_slice(text.as_bytes());
}

fn reference_list(out: &mut Vec<u8>, items: &[SubscriptionItem], change_counter: u8) {
    let mut values = Vec::from([
        0x8000_0000 | (u32::from(change_counter) << 16),
        0,
        items.len() as u32,
    ]);
    for (index, item) in items.iter().enumerate() {
        let reference = if item.reference_id == 0 {
            index as u32 + 1
        } else {
            item.reference_id
        };
        values.extend_from_slice(&[
            0x8004_0000 | (1 + item.lids.len() as u32),
            reference,
            0,
            item.access_area,
            item.symbol_crc,
            item.resolved_sub_area(),
        ]);
        values.extend_from_slice(&item.lids);
    }
    out.extend_from_slice(&[0x20, datatype::UDINT]);
    vlq::put_u32(out, values.len() as u32);
    for v in values {
        vlq::put_u32(out, v);
    }
}

/// Decodes a subscription's reference list attribute value (a UDInt array: the list
/// header with the change counter, then per item its header, reference id, access area,
/// symbol CRC, sub-area and LIDs), the inverse of what [`subscription_request`] sends:
/// the change counter and the items (s7commplus-lean `Subscription.decodeReferenceList`).
pub fn decode_reference_list(
    cursor: &mut crate::cursor::Cursor,
) -> Result<(u8, Vec<SubscriptionItem>), crate::DecodeError> {
    let start = cursor.offset();
    if cursor.u8()? != 0x20 || cursor.u8()? != datatype::UDINT {
        return Err(crate::DecodeError::Invalid {
            offset: start,
            what: "the reference list is not a UDInt array",
        });
    }
    let count = cursor.vlq_u32()?;
    let mut values = Vec::new();
    for _ in 0..count {
        values.push(cursor.vlq_u32()?);
    }
    let malformed = crate::DecodeError::Invalid {
        offset: cursor.offset(),
        what: "malformed subscription reference list",
    };
    let [header, 0, count, rest @ ..] = values.as_slice() else {
        return Err(malformed);
    };
    if header & 0xffff != 0 || header >> 24 != 0x80 {
        return Err(malformed);
    }
    let mut items = Vec::new();
    let mut rest = rest;
    for _ in 0..*count {
        let [
            item_header,
            reference_id,
            0,
            access_area,
            symbol_crc,
            sub_area,
            tail @ ..,
        ] = rest
        else {
            return Err(malformed);
        };
        let ids = (item_header & 0xffff) as usize;
        if item_header >> 16 != 0x8004 || ids < 2 || ids - 1 > tail.len() {
            return Err(malformed);
        }
        items.push(SubscriptionItem {
            access_area: *access_area,
            lids: tail[..ids - 1].to_vec(),
            access_sub_area: Some(*sub_area),
            symbol_crc: *symbol_crc,
            reference_id: *reference_id,
        });
        rest = &tail[ids - 1..];
    }
    if !rest.is_empty() {
        return Err(malformed);
    }
    Ok((((header >> 16) & 0xff) as u8, items))
}

/// The settings of a data subscription.
///
/// ```
/// use s7commplus::subscription::SubscriptionSettings;
///
/// let settings = SubscriptionSettings::new().cycle_ms(50);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SubscriptionSettings {
    /// Sampling cycle in milliseconds.
    pub cycle_ms: u32,
    /// Notification credits: -1 for unlimited, else 0..=32767. Real S7-1500s accept 10.
    pub credit_limit: i16,
    /// Credits added before a finite limit runs out (0..=255).
    pub credit_step: u8,
    /// Notifications buffered per subscription.
    pub queue_size: usize,
}

impl SubscriptionSettings {
    /// The default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`cycle_ms`](Self::cycle_ms).
    pub fn cycle_ms(mut self, cycle_ms: u32) -> Self {
        self.cycle_ms = cycle_ms;
        self
    }

    /// Sets [`credit_limit`](Self::credit_limit).
    pub fn credit_limit(mut self, limit: i16) -> Self {
        self.credit_limit = limit;
        self
    }

    /// Sets [`credit_step`](Self::credit_step).
    pub fn credit_step(mut self, step: u8) -> Self {
        self.credit_step = step;
        self
    }

    /// Sets [`queue_size`](Self::queue_size).
    pub fn queue_size(mut self, size: usize) -> Self {
        self.queue_size = size;
        self
    }
}

impl Default for SubscriptionSettings {
    fn default() -> Self {
        SubscriptionSettings {
            cycle_ms: 100,
            credit_limit: 10,
            credit_step: 5,
            queue_size: 100,
        }
    }
}

/// The CreateObject payload of a data subscription and its IntegrityId tail: the
/// IntegrityId goes between the request set and the object tree.
pub fn subscription_request(
    container_id: u32,
    items: &[SubscriptionItem],
    cycle_ms: u32,
    credit_limit: i16,
    change_counter: u8,
    relation_id: u32,
) -> Result<(Vec<u8>, usize), InvalidArgument> {
    if items.is_empty() {
        return Err(InvalidArgument("a subscription needs at least one item"));
    }
    if credit_limit < -1 {
        return Err(InvalidArgument("credit_limit must be -1 or not negative"));
    }
    if change_counter == 0 {
        return Err(InvalidArgument("change_counter must be between 1 and 255"));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&container_id.to_be_bytes());
    out.extend_from_slice(&[0x00, datatype::UDINT, 0x00]);
    out.extend_from_slice(&0u32.to_be_bytes());
    let request_set = out.len();
    out.push(element::START_OF_OBJECT);
    out.extend_from_slice(&relation_id.to_be_bytes());
    vlq::put_u32(&mut out, sub_ids::CLASS_SUBSCRIPTION);
    vlq::put_u32(&mut out, 0);
    vlq::put_u32(&mut out, 0);
    wstring(
        &mut out,
        ids::OBJECT_VARIABLE_TYPE_NAME,
        &alloc::format!("Subscription_{relation_id}"),
    );
    scalar(&mut out, sub_ids::FUNCTION_CLASS_ID, datatype::USINT, &[0]);
    scalar(&mut out, sub_ids::MISSED_SENDINGS, datatype::UINT, &[0, 0]);
    scalar(&mut out, sub_ids::SUBSYSTEM_ERROR, datatype::LINT, &[0]);
    scalar(&mut out, sub_ids::ROUTE_MODE, datatype::USINT, &[0x14]);
    scalar(&mut out, sub_ids::ACTIVE, datatype::BOOL, &[1]);
    attribute(&mut out, sub_ids::REFERENCE_LIST);
    reference_list(&mut out, items, change_counter);
    scalar(
        &mut out,
        sub_ids::CYCLE_TIME,
        datatype::UDINT,
        &vlq::encode_u32(cycle_ms),
    );
    scalar(&mut out, sub_ids::DISABLED, datatype::USINT, &[0]);
    scalar(&mut out, sub_ids::COUNT, datatype::USINT, &[0]);
    scalar(
        &mut out,
        sub_ids::CREDIT_LIMIT,
        datatype::INT,
        &credit_limit.to_be_bytes(),
    );
    scalar(&mut out, sub_ids::TICKS, datatype::UINT, &[0xff, 0xff]);
    scalar(&mut out, 1055, datatype::USINT, &[0]);
    out.push(element::TERMINATING_OBJECT);
    out.extend_from_slice(&0u32.to_be_bytes());
    let tail = out.len() - request_set;
    Ok((out, tail))
}

/// The DeleteObject payload for one subscription object.
pub fn delete_object_payload(object_id: u32, form: QualifierForm) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&object_id.to_be_bytes());
    out.push(0);
    put_object_qualifier(&mut out, form, 0);
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

/// The SetVariable payload that replenishes a subscription's credits (sent with
/// transport flags 0x74, without a reply).
pub fn credit_payload(subscription_id: u32, credit_limit: u8) -> Vec<u8> {
    let mut value = Vec::from([0x00, datatype::INT]);
    value.extend_from_slice(&i16::from(credit_limit).to_be_bytes());
    set_variable_payload(subscription_id, sub_ids::CREDIT_LIMIT, &value)
}

/// A notification routed to its subscription: the values by reference id as raw
/// bytes (s7commplus `SubscriptionNotification`).
#[derive(Debug, Clone, PartialEq)]
pub struct SubscriptionNotification {
    pub subscription_id: u32,
    pub credit_tick: u8,
    pub sequence_number: u32,
    pub change_counter: u8,
    /// Microseconds, when the PLC sent a timestamp.
    pub timestamp: Option<u64>,
    pub values: BTreeMap<u32, Vec<u8>>,
    /// The item status (0x03 or 0x13) of each reference the PLC could not read.
    pub errors: BTreeMap<u32, u8>,
}

impl From<&Notification> for SubscriptionNotification {
    fn from(n: &Notification) -> Self {
        let mut values = BTreeMap::new();
        let mut errors = BTreeMap::new();
        for item in &n.items {
            match item {
                NotificationItem::Value(r, v) | NotificationItem::ValueVlq(r, v) => {
                    values.insert(*r, v.raw_bytes());
                }
                NotificationItem::Error(status, r) => {
                    errors.insert(*r, *status);
                }
            }
        }
        SubscriptionNotification {
            subscription_id: n.subscription_id,
            credit_tick: n.credit_tick,
            sequence_number: n.sequence_number,
            change_counter: n.change_counter,
            timestamp: n.timestamp,
            values,
            errors,
        }
    }
}

/// Queue and sequence counters of one subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SubscriptionDiagnostics {
    pub queued: usize,
    pub dropped: u64,
    pub missed_sequence_updates: u64,
}

#[derive(Debug, Clone)]
struct State {
    items: Vec<SubscriptionItem>,
    settings: SubscriptionSettings,
    change_counter: u8,
    credit_limit: i16,
    credit_step: u8,
    next_credit_limit: u8,
    queue_size: usize,
    queue: VecDeque<SubscriptionNotification>,
    dropped: u64,
    missed: u64,
    last_sequence: Option<u32>,
}

/// Routes notifications to bounded per-subscription queues and decides when to
/// replenish credits (s7commplus `SubscriptionRegistry`).
#[derive(Debug, Clone, Default)]
pub struct Registry {
    states: BTreeMap<u32, State>,
    orphans: VecDeque<SubscriptionNotification>,
    retired: BTreeSet<u32>,
    /// Notifications for no live subscription that were dropped.
    pub unmatched: u64,
}

const ORPHAN_QUEUE: usize = 100;

impl Registry {
    pub fn register(
        &mut self,
        id: u32,
        items: Vec<SubscriptionItem>,
        change_counter: u8,
        settings: SubscriptionSettings,
    ) {
        let mut state = State {
            items,
            settings,
            change_counter,
            credit_limit: settings.credit_limit,
            credit_step: settings.credit_step,
            next_credit_limit: settings.credit_limit.clamp(0, 255) as u8,
            queue_size: settings.queue_size.max(1),
            queue: VecDeque::new(),
            dropped: 0,
            missed: 0,
            last_sequence: None,
        };
        self.retired.remove(&id);
        let mut kept = VecDeque::new();
        while let Some(n) = self.orphans.pop_front() {
            if n.subscription_id == id && n.change_counter == change_counter {
                enqueue(&mut state, n);
            } else {
                kept.push_back(n);
            }
        }
        self.orphans = kept;
        self.states.insert(id, state);
    }

    pub fn unregister(&mut self, id: u32) {
        if self.states.remove(&id).is_some() {
            self.retired.insert(id);
        }
    }

    pub fn contains(&self, id: u32) -> bool {
        self.states.contains_key(&id)
    }

    pub fn ids(&self) -> Vec<u32> {
        self.states.keys().copied().collect()
    }

    /// The items a subscription was created with, numbered.
    pub fn items(&self, id: u32) -> Option<&[SubscriptionItem]> {
        self.states.get(&id).map(|s| s.items.as_slice())
    }

    /// Queues a notification; returns whether it matched a live subscription and the
    /// new credit limit to send, if any.
    pub fn route(&mut self, n: SubscriptionNotification) -> (bool, Option<u8>) {
        let Some(state) = self.states.get_mut(&n.subscription_id) else {
            if self.retired.contains(&n.subscription_id) {
                self.unmatched += 1;
            } else {
                if self.orphans.len() == ORPHAN_QUEUE {
                    self.orphans.pop_front();
                    self.unmatched += 1;
                }
                self.orphans.push_back(n);
            }
            return (false, None);
        };
        if n.change_counter != state.change_counter {
            state.dropped += 1;
            return (false, None);
        }
        if let Some(last) = state.last_sequence
            && n.sequence_number > last.saturating_add(1)
        {
            state.missed += u64::from(n.sequence_number - last - 1);
        }
        state.last_sequence = Some(n.sequence_number);
        let tick = n.credit_tick;
        enqueue(state, n);
        let mut update = None;
        if state.credit_limit > 0
            && state.credit_step > 0
            && i32::from(tick) >= i32::from(state.next_credit_limit) - 1
        {
            let next = (u32::from(state.next_credit_limit) + u32::from(state.credit_step)) % 255;
            state.next_credit_limit = if next == 0 {
                state.credit_step
            } else {
                next as u8
            };
            update = Some(state.next_credit_limit);
        }
        (true, update)
    }

    pub fn pop(&mut self, id: u32) -> Option<SubscriptionNotification> {
        self.states.get_mut(&id)?.queue.pop_front()
    }

    pub fn diagnostics(&self, id: u32) -> Option<SubscriptionDiagnostics> {
        let s = self.states.get(&id)?;
        Some(SubscriptionDiagnostics {
            queued: s.queue.len(),
            dropped: s.dropped,
            missed_sequence_updates: s.missed,
        })
    }

    /// Every live subscription's id, items and settings, to create again on a new
    /// session.
    pub fn specs(&self) -> Vec<(u32, Vec<SubscriptionItem>, SubscriptionSettings)> {
        self.states
            .iter()
            .map(|(id, s)| (*id, s.items.clone(), s.settings))
            .collect()
    }

    pub fn clear(&mut self) {
        self.states.clear();
        self.orphans.clear();
    }
}

fn enqueue(state: &mut State, n: SubscriptionNotification) {
    if state.queue.len() >= state.queue_size {
        state.queue.pop_front();
        state.dropped += 1;
    }
    state.queue.push_back(n);
}

/// Splits items, in order, into groups whose CreateObject request fits
/// `max_request_bytes` once `overhead` bytes of framing are added.
pub fn plan_groups(
    container_id: u32,
    items: &[SubscriptionItem],
    cycle_ms: u32,
    credit_limit: i16,
    max_request_bytes: usize,
    overhead: usize,
) -> Result<Vec<Vec<SubscriptionItem>>, InvalidArgument> {
    if items.is_empty() {
        return Err(InvalidArgument("a subscription needs at least one item"));
    }
    let numbered = number_items(items)?;
    let fits = |group: &[SubscriptionItem]| -> Result<bool, InvalidArgument> {
        let (payload, _) = subscription_request(
            container_id,
            group,
            cycle_ms,
            credit_limit,
            1,
            FIRST_RELATION_ID,
        )?;
        Ok(max_request_bytes == 0 || payload.len() + overhead <= max_request_bytes)
    };
    let mut groups: Vec<Vec<SubscriptionItem>> = Vec::new();
    let mut current: Vec<SubscriptionItem> = Vec::new();
    for item in numbered {
        current.push(item);
        if !fits(&current)? {
            let item = current.pop().expect("just pushed");
            if current.is_empty() {
                return Err(InvalidArgument(
                    "one subscription item alone exceeds max_request_bytes",
                ));
            }
            groups.push(core::mem::take(&mut current));
            current.push(item);
            if !fits(&current)? {
                return Err(InvalidArgument(
                    "one subscription item alone exceeds max_request_bytes",
                ));
            }
        }
    }
    groups.push(current);
    Ok(groups)
}

/// `Subscription_<relation id>`, the name s7commplus gives a subscription object.
pub fn subscription_name(relation_id: u32) -> String {
    alloc::format!("Subscription_{relation_id}")
}

/// The return value and object ids at the start of a CreateObject reply payload.
pub fn created_objects(payload: &[u8]) -> Result<(u64, Vec<u32>), crate::DecodeError> {
    let mut cursor = crate::cursor::Cursor::new(payload);
    let return_value = cursor.vlq_u64()?;
    let count = if cursor.is_empty() { 0 } else { cursor.u8()? };
    let mut ids = Vec::new();
    for _ in 0..count {
        ids.push(cursor.vlq_u32()?);
    }
    Ok((return_value, ids))
}

/// The subscription id of a notification message (from its opcode).
pub fn notification_subscription_id(message: &[u8]) -> Option<u32> {
    if message.len() < 5 || message[0] != crate::notification::OPCODE {
        return None;
    }
    Some(u32::from_be_bytes([
        message[1], message[2], message[3], message[4],
    ]))
}

/// Whether a device string names an S7-1200 (order number `6ES7 21x-` or `6AG1 21x-`),
/// which refuses the alarm domain filter and texts.
pub fn is_s7_1200(device: &str) -> bool {
    device.split(';').any(|part| {
        let part = part.trim_start();
        let rest = part
            .strip_prefix("6ES7 21")
            .or_else(|| part.strip_prefix("6AG1 21"));
        matches!(rest.map(|r| r.as_bytes()), Some([d, b'-', ..]) if d.is_ascii_digit())
    })
}
