//! Alarm notifications, following lean-s7commplus `Alarm.lean`
//! (s7commplus `alarm.parse_alarm_notification`).

use crate::cursor::Cursor;
use crate::notification::{self, Notification};
use crate::tree::{decode_tree, Item, Object};
use crate::DecodeError;
use alloc::vec::Vec;

/// The class of an alarm object (s7commplus `Ids.ALARM_DAI_CLASS_RID`).
pub const ALARM_CLASS_ID: u32 = 2681;
const RETURN_VALUE: u8 = 0x81;

/// Attribute ids of an alarm object.
pub mod attr {
    pub const CPU_ALARM_ID: u32 = 2670;
    pub const ALL_STATES_INFO: u32 = 2671;
    pub const ALARM_DOMAIN: u32 = 2672;
    pub const MESSAGE_TYPE: u32 = 4079;
    pub const SEQUENCE_COUNTER: u32 = 7917;
}

/// The alarm part of a notification.
#[derive(Debug, Clone, PartialEq)]
pub struct AlarmSection {
    pub subscription_id: u32,
    pub reserved: u16,
    /// Each alarm object as its tree items.
    pub objects: Vec<Vec<Item>>,
}

/// A decoded alarm notification.
#[derive(Debug, Clone, PartialEq)]
pub struct AlarmNotification {
    /// The head; its item list is empty.
    pub head: Notification,
    pub alarms: Option<AlarmSection>,
}

impl AlarmNotification {
    /// The subscription id s7commplus reports: the alarm part's when the head's is 0.
    pub fn subscription_id(&self) -> u32 {
        match &self.alarms {
            Some(s) if self.head.subscription_id == 0 => s.subscription_id,
            _ => self.head.subscription_id,
        }
    }

    /// The alarm objects, built from their items.
    pub fn alarm_objects(&self) -> Vec<Object> {
        let Some(section) = &self.alarms else {
            return Vec::new();
        };
        section
            .objects
            .iter()
            .filter_map(|items| Object::from_items(items))
            .filter(|o| o.class_id == ALARM_CLASS_ID)
            .collect()
    }
}

/// Decodes an alarm notification from its opcode.
pub fn decode(cursor: &mut Cursor) -> Result<AlarmNotification, DecodeError> {
    let head = notification::decode(cursor)?;
    if !head.items.is_empty() {
        return Err(cursor.invalid("alarm notification with data-change values"));
    }
    match cursor.peek() {
        None | Some(0) => Ok(AlarmNotification { head, alarms: None }),
        Some(_) => {
            let subscription_id = cursor.u32be()?;
            let reserved = cursor.u16be()?;
            if cursor.u8()? != RETURN_VALUE {
                return Err(cursor.invalid("unsupported alarm return value"));
            }
            let mut objects = Vec::new();
            while cursor.peek() == Some(0xa1) {
                objects.push(decode_tree(cursor)?);
            }
            Ok(AlarmNotification {
                head,
                alarms: Some(AlarmSection {
                    subscription_id,
                    reserved,
                    objects,
                }),
            })
        }
    }
}
