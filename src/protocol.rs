//! Protocol constants, from s7commplus `protocol.py` (which cites the Wireshark
//! S7CommPlus dissector and thomas-v2/S7CommPlusDriver for them) and lean-s7commplus
//! `Protocol.lean`.

/// The first byte of every frame and of its trailer.
pub const PROTOCOL_ID: u8 = 0x72;

/// Frame version bytes.
pub mod version {
    pub const V1: u8 = 0x01;
    pub const V2: u8 = 0x02;
    pub const V3: u8 = 0x03;
    pub const SYSTEM_EVENT: u8 = 0xfe;
}

/// The first byte of the application data.
pub mod opcode {
    pub const REQUEST: u8 = 0x31;
    pub const RESPONSE: u8 = 0x32;
    pub const NOTIFICATION: u8 = 0x33;
    pub const RESPONSE2: u8 = 0x02;
}

/// Function codes.
pub mod function {
    pub const ERROR: u16 = 0x04b1;
    pub const EXPLORE: u16 = 0x04bb;
    pub const CREATE_OBJECT: u16 = 0x04ca;
    pub const DELETE_OBJECT: u16 = 0x04d4;
    pub const SET_VARIABLE: u16 = 0x04f2;
    pub const GET_VARIABLE: u16 = 0x04fc;
    pub const ADD_LINK: u16 = 0x0506;
    pub const REMOVE_LINK: u16 = 0x051a;
    pub const GET_LINK: u16 = 0x0524;
    pub const NOTIFY: u16 = 0x052e;
    pub const SET_MULTI_VARIABLES: u16 = 0x0542;
    pub const GET_MULTI_VARIABLES: u16 = 0x054c;
    pub const BEGIN_SEQUENCE: u16 = 0x0556;
    pub const END_SEQUENCE: u16 = 0x0560;
    pub const INVOKE: u16 = 0x056b;
    pub const SET_VAR_SUBSTREAMED: u16 = 0x057c;
    pub const GET_VAR_SUBSTREAMED: u16 = 0x0586;
    pub const GET_VARIABLES_ADDRESS: u16 = 0x0590;
    pub const ABORT: u16 = 0x059a;
    pub const ERROR2: u16 = 0x05a9;
    pub const INIT_SSL: u16 = 0x05b3;

    /// Requests whose IntegrityId comes from the read counter (s7commplus
    /// `READ_FUNCTION_CODES`); every other request uses the write counter.
    pub fn is_read(code: u16) -> bool {
        matches!(
            code,
            GET_VARIABLES_ADDRESS
                | GET_LINK
                | GET_VARIABLE
                | GET_VAR_SUBSTREAMED
                | EXPLORE
                | GET_MULTI_VARIABLES
        )
    }

    /// Requests sent with transport flags `0x34` rather than `0x36` (s7commplus
    /// `FLAGS_34_FUNCTION_CODES`).
    pub fn uses_flags_34(code: u16) -> bool {
        matches!(
            code,
            SET_MULTI_VARIABLES
                | SET_VARIABLE
                | DELETE_OBJECT
                | GET_VAR_SUBSTREAMED
                | EXPLORE
                | GET_MULTI_VARIABLES
        )
    }
}

/// Element tags of an object tree.
pub mod element {
    pub const START_OF_OBJECT: u8 = 0xa1;
    pub const TERMINATING_OBJECT: u8 = 0xa2;
    pub const ATTRIBUTE: u8 = 0xa3;
    pub const RELATION: u8 = 0xa4;
    pub const ERROR: u8 = 0xa5;
    pub const INCLUDE_OBJECT: u8 = 0xa6;
    pub const START_OF_TAG_DESCRIPTION: u8 = 0xa7;
    pub const TERMINATING_TAG_DESCRIPTION: u8 = 0xa8;
    pub const VARTYPE_LIST: u8 = 0xab;
    pub const VARNAME_LIST: u8 = 0xac;
}

/// PValue datatypes.
pub mod datatype {
    pub const NULL: u8 = 0x00;
    pub const BOOL: u8 = 0x01;
    pub const USINT: u8 = 0x02;
    pub const UINT: u8 = 0x03;
    pub const UDINT: u8 = 0x04;
    pub const ULINT: u8 = 0x05;
    pub const SINT: u8 = 0x06;
    pub const INT: u8 = 0x07;
    pub const DINT: u8 = 0x08;
    pub const LINT: u8 = 0x09;
    pub const BYTE: u8 = 0x0a;
    pub const WORD: u8 = 0x0b;
    pub const DWORD: u8 = 0x0c;
    pub const LWORD: u8 = 0x0d;
    pub const REAL: u8 = 0x0e;
    pub const LREAL: u8 = 0x0f;
    pub const TIMESTAMP: u8 = 0x10;
    pub const TIMESPAN: u8 = 0x11;
    pub const RID: u8 = 0x12;
    pub const AID: u8 = 0x13;
    pub const BLOB: u8 = 0x14;
    pub const WSTRING: u8 = 0x15;
    pub const VARIANT: u8 = 0x16;
    pub const STRUCT: u8 = 0x17;
    pub const S7STRING: u8 = 0x19;
}

/// Object, class and attribute ids.
pub mod ids {
    pub const GET_NEW_RID_ON_SERVER: u32 = 0xd3;
    pub const CLASS_SUBSCRIPTIONS: u32 = 0xff;
    pub const OBJECT_VARIABLE_TYPE_NAME: u32 = 0xe9;
    pub const OBJECT_SERVER_SESSION_CONTAINER: u32 = 0x11d;
    pub const CLASS_SERVER_SESSION: u32 = 0x11f;
    pub const OBJECT_NULL_SERVER_SESSION: u32 = 0x120;
    pub const SERVER_SESSION_ROLE: u32 = 0x12b;
    pub const SERVER_SESSION_CLIENT_RID: u32 = 0x12c;
    pub const SERVER_SESSION_REQUEST: u32 = 303;
    pub const SERVER_SESSION_RESPONSE: u32 = 304;
    pub const SERVER_SESSION_ROLES: u32 = 0x131;
    pub const SERVER_SESSION_VERSION: u32 = 0x132;
    pub const SESSION_VERSION_SYSTEM_PAOM_STRING: u32 = 0x13f;
    pub const OBJECT_QUALIFIER: u32 = 0x4e8;
    pub const PARENT_RID: u32 = 0x4e9;
    pub const COMPOSITION_AID: u32 = 0x4ea;
    pub const KEY_QUALIFIER: u32 = 0x4eb;
    pub const EFFECTIVE_PROTECTION_LEVEL: u32 = 0x732;
    pub const LEGITIMATE: u32 = 1846;
    pub const DB_VALUE_ACTUAL: u32 = 0x9f6;
    pub const CONTROLLER_AREA_VALUE_ACTUAL: u32 = 0xe98;
    pub const DB_ACCESS_AREA_BASE: u32 = 0x8a0e_0000;
    pub const LID_OMS_STB_CLASSIC_BLOB: u32 = 0x3;
    pub const NATIVE_THE_I_AREA_RID: u32 = 0x50;
    pub const NATIVE_THE_Q_AREA_RID: u32 = 0x51;
    pub const NATIVE_THE_M_AREA_RID: u32 = 0x52;
    pub const NATIVE_THE_S7_COUNTERS_RID: u32 = 0x53;
    pub const NATIVE_THE_S7_TIMERS_RID: u32 = 0x54;
    pub const NATIVE_THE_PLC_PROGRAM_RID: u32 = 0x3;
    pub const NATIVE_THE_CPU_EXEC_UNIT_RID: u32 = 0x34;
    pub const LEGITIMATION_PAYLOAD_STRUCT: u32 = 0x9dd0;
    pub const LEGITIMATION_PAYLOAD_TYPE: u32 = 0x9dd1;
    pub const LEGITIMATION_PAYLOAD_USERNAME: u32 = 0x9dd2;
    pub const LEGITIMATION_PAYLOAD_PASSWORD: u32 = 0x9dd3;
}
