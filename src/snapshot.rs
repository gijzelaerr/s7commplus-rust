//! Snapshots of a data block's values and its start values, as TIA Portal's "Snapshot of the
//! actual values" and "Load snapshots as actual values" move them (s7commplus `snapshot.py`,
//! which has the captures this comes from). The PLC keeps the values in up to three parts
//! below the block: 3 those with a fixed place, all of a standard-access block's, 4 the
//! retentive and 5 the other ones of an optimized block.

use crate::DecodeError;
use crate::cursor::Cursor;
use crate::explored::invalid;
use crate::pvalue::{self, PValue};
use alloc::vec::Vec;

/// DB.ValueInitial: the start values.
pub const DB_VALUE_INITIAL: u32 = 2548;
/// The variable of its session that TIA Portal writes before and after loading values.
pub const SESSION_COLLABORATION_TOKEN: u32 = 1845;
/// The type info below the values of a data block.
pub const TYPE_INFO: u32 = 1;
/// The stamp of the block's layout.
pub const LAYOUT_STAMP: u32 = 6;
/// The size of a part, below it.
pub const PART_SIZE: u32 = 0xffff_fff9;
/// The id of each part of the values and its name.
pub const PARTS: [(u32, &str); 3] = [(3, "classic"), (4, "retain"), (5, "volatile")];

/// All values of a data block at one moment. They are the PLC's own bytes, which only fit a
/// data block with the same number and layout.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DataBlockSnapshot {
    pub number: u16,
    /// With `layout_stamp`, tells whether a block still has the layout of the snapshot.
    pub type_info_rid: u32,
    pub layout_stamp: u64,
    /// The values with a fixed place: all of a block with standard access.
    pub classic: Vec<u8>,
    /// The retentive values of a block with optimized access.
    pub retain: Vec<u8>,
    /// The other values of a block with optimized access.
    pub volatile: Vec<u8>,
}

impl DataBlockSnapshot {
    /// The values by part, in the order of [`PARTS`].
    pub fn parts(&self) -> [&[u8]; 3] {
        [&self.classic, &self.retain, &self.volatile]
    }
}

/// The value of a GetVarSubstreamed reply: the return value, a zero byte and one scalar of
/// `datatype`.
pub fn value_from_reply(payload: &[u8], datatype: u8) -> Result<PValue, DecodeError> {
    let mut cursor = Cursor::new(payload);
    let return_value = cursor.vlq_u64()?;
    if return_value != 0 {
        return Err(DecodeError::Remote(return_value));
    }
    if cursor.bytes(3)? != [0, 0, datatype] {
        return Err(invalid("a value of another datatype than asked for"));
    }
    pvalue::decode_body(datatype, &mut cursor)
}
