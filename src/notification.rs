//! Subscription notifications (opcode `0x33`), following s7commplus-lean
//! `Notification.lean` (s7commplus `subscription.parse_subscription_notification`).

use crate::DecodeError;
use crate::cursor::Cursor;
use crate::tree::{Value, decode_value};
use alloc::vec::Vec;

/// The opcode of a notification.
pub const OPCODE: u8 = 0x33;

/// One item of a notification.
#[derive(Debug, Clone, PartialEq)]
pub enum NotificationItem {
    /// Status `0x92`: a value for the item with this reference.
    Value(u32, Value),
    /// Status `0x9B`: a value for the item whose reference is a VLQ.
    ValueVlq(u32, Value),
    /// Status `0x03` or `0x13`: the item could not be read.
    Error(u8, u32),
}

impl NotificationItem {
    /// The item reference.
    pub fn reference(&self) -> u32 {
        match self {
            NotificationItem::Value(r, _) | NotificationItem::ValueVlq(r, _) => *r,
            NotificationItem::Error(_, r) => *r,
        }
    }
}

/// A decoded notification.
#[derive(Debug, Clone, PartialEq)]
pub struct Notification {
    pub subscription_id: u32,
    pub reserved: [u16; 3],
    pub credit_tick: u8,
    pub sequence_number: u32,
    /// Microseconds; present when the byte after the sequence number is 0.
    pub timestamp: Option<u64>,
    pub change_counter: u8,
    pub items: Vec<NotificationItem>,
}

fn decode_item(cursor: &mut Cursor) -> Result<Option<NotificationItem>, DecodeError> {
    let status = cursor.u8()?;
    Ok(Some(match status {
        0x00 => return Ok(None),
        0x92 => {
            let reference = cursor.u32be()?;
            NotificationItem::Value(reference, decode_value(cursor)?)
        }
        0x9b => {
            let reference = cursor.vlq_u32()?;
            NotificationItem::ValueVlq(reference, decode_value(cursor)?)
        }
        0x03 | 0x13 => NotificationItem::Error(status, cursor.u32be()?),
        _ => {
            return Err(DecodeError::Invalid {
                offset: cursor.offset() - 1,
                what: "unsupported notification item status",
            });
        }
    }))
}

/// Decodes a notification from its opcode to the end of its item list.
pub fn decode(cursor: &mut Cursor) -> Result<Notification, DecodeError> {
    if cursor.u8()? != OPCODE {
        return Err(cursor.invalid("not a notification"));
    }
    let subscription_id = cursor.u32be()?;
    let reserved = [cursor.u16be()?, cursor.u16be()?, cursor.u16be()?];
    let credit_tick = cursor.u8()?;
    let sequence_number = cursor.vlq_u32()?;
    let (timestamp, change_counter) = if cursor.peek().ok_or(DecodeError::Truncated)? == 0 {
        let t = cursor.u64be()?;
        (Some(t), cursor.u8()?)
    } else {
        (None, cursor.u8()?)
    };
    let mut items = Vec::new();
    while let Some(item) = decode_item(cursor)? {
        items.push(item);
    }
    Ok(Notification {
        subscription_id,
        reserved,
        credit_tick,
        sequence_number,
        timestamp,
        change_counter,
        items,
    })
}
