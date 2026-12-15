"""The program documents of s7commplus tests/test_comments.py, served by the emulator for the comment checks.

Copied from gijzelaerr/s7commplus-python tests/test_comments.py so that `get_comments`
is compared with the Python client on the same program: data blocks, an FB with an
instance DB, UDTs (one named "Struct") and the I area.
"""

INTERFACE = 0x66052B13  # DebugInfo IntfDesc
LINE_COMMENTS = 0x3C55436A  # LineComm
TAG_INTERFACE = 0xCE9B821B  # IntfDescTag
TAG_COMMENTS = 0xE2729EA1  # TagLineComm

DB1, DB2, DB3 = 0x8A0E0001, 0x8A0E0002, 0x8A0E0003
PUMP, IDLE, MOTOR, STRUCT_UDT = 0x8A120001, 0x8A120002, 0x89FD0001, 0x89FD0002
CALC = 0x8A130001

# DB1: an Int, a member of the UDT "Motor" that the interface does not embed, an array and an inline Struct
DB1_INTERFACE = (
    '<BlockInterface><Part Kind="DBSource" Block="DB1"><Payload><Root>'
    '<Member ID="51" Name="level" RID="0x02000005" LID="1" StdO="0" />'
    '<Member ID="52" Name="motor" RID="0x91000001" Type=\'"Motor"\' LID="2" StdO="2" />'
    '<Member ID="53" Name="limits" RID="0x02010005" Type="Array[0..2] of Int" LID="3" StdO="6" />'
    '<Member ID="54" Name="cfg" RID="0x00000000" SubPartIndex="0" LID="4" StdO="12" />'
    '</Root></Payload><SubParts><Part Kind="Structure"><Payload><Member>'
    '<Member ID="51" Name="gain" RID="0x02000008" LID="5" StdO="12" />'
    "</Member></Payload></Part></SubParts></Part></BlockInterface>"
)
# The DB's own comment on motor.speed wins over the one the UDT carries
DB1_LINE_COMMENTS = (
    '<InterfaceLineComments><Part Kind="Comments">'
    '<Comment Path="51"><DictEntry Language="en-US">Tank level</DictEntry>'
    '<DictEntry Language="de-DE">Füllstand</DictEntry></Comment>'
    '<Comment Path="53"><DictEntry Language="en-US">Limits</DictEntry></Comment>'
    '<Comment Path="54:51"><DictEntry Language="en-US">Gain</DictEntry></Comment>'
    '<Comment Path="52:51"><DictEntry Language="en-US">Plant motor speed</DictEntry></Comment>'
    '<Comment Path="99"><DictEntry Language="en-US">No such member</DictEntry></Comment>'
    "</Part></InterfaceLineComments>"
)
MOTOR_SOURCE = (
    '<Part Kind="DataTypeSource" Block="Motor"><Payload><Root>'
    '<Member ID="51" Name="speed" RID="0x02000008" LID="1" StdO="0" />'
    '<Member ID="52" Name="current" RID="0x02000008" LID="2" StdO="4" />'
    "</Root></Payload></Part>"
)
MOTOR_INTERFACE = f"<BlockInterface>{MOTOR_SOURCE}</BlockInterface>"
MOTOR_LINE_COMMENTS = (
    '<InterfaceLineComments><Part Kind="Comments">'
    '<Comment Path="51"><DictEntry Language="en-US">Motor speed</DictEntry>'
    '<DictEntry Language="de-DE">Drehzahl</DictEntry></Comment>'
    '<Comment Path="52"><DictEntry Language="en-US">Motor current</DictEntry></Comment>'
    "</Part></InterfaceLineComments>"
)
# DB3 is declared of the UDT "Motor" and overrides one language of its speed comment
DB3_INTERFACE = f'<BlockInterface><Part Kind="Values" Block="DB3"><SubParts>{MOTOR_SOURCE}</SubParts></Part></BlockInterface>'
DB3_LINE_COMMENTS = (
    '<InterfaceLineComments><Part Kind="Comments">'
    '<Comment Path="51"><DictEntry Language="de-DE">Pumpendrehzahl</DictEntry></Comment>'
    "</Part></InterfaceLineComments>"
)
PUMP_SOURCE = (
    '<Part Kind="BlockSource" Block="Pump"><Payload><Root>'
    '<Member ID="5" Name="Static" SubPartIndex="0" StdO="0" />'
    '</Root></Payload><SubParts><Part Kind="StaticSection"><Payload><Member>'
    '<Member ID="51" Name="running" RID="0x02000001" LID="1" StdO="0" />'
    "</Member></Payload></Part></SubParts></Part>"
)
PUMP_INTERFACE = f"<BlockInterface>{PUMP_SOURCE}</BlockInterface>"
# DB2 is an instance of the FB "Pump": it repeats the FB's interface, but none of its comments
DB2_INTERFACE = f'<BlockInterface><Part Kind="Values" Block="DB2"><SubParts>{PUMP_SOURCE}</SubParts></Part></BlockInterface>'
PUMP_LINE_COMMENTS = (
    '<InterfaceLineComments><Part Kind="Comments">'
    '<Comment Path="51"><DictEntry Language="en-US">Pump running</DictEntry></Comment>'
    "</Part></InterfaceLineComments>"
)
# A UDT named "Struct", which TIA accepts: the inline Struct DB1.cfg is not typed with it, so must not take its comment
STRUCT_UDT_INTERFACE = (
    '<BlockInterface><Part Kind="DataTypeSource" Block="Struct"><Payload><Root>'
    '<Member ID="51" Name="x" RID="0x02000005" LID="1" StdO="0" />'
    "</Root></Payload></Part></BlockInterface>"
)
STRUCT_UDT_LINE_COMMENTS = (
    '<InterfaceLineComments><Part Kind="Comments">'
    '<Comment Path="51"><DictEntry Language="en-US">UDT Struct x</DictEntry></Comment>'
    "</Part></InterfaceLineComments>"
)
# A tag typed with a UDT has <UserDataType> in place of <SimpleType>, as the I/Q areas of the .51 S7-1500 send it
I_AREA_TAGS = (
    '<IdentContainer><Ident Name="Start" LID="7"><SimpleType>Bool</SimpleType></Ident><Ident Name="Stop" LID="8" />'
    '<Ident Name="Drive" LID="9"><UserDataType>Motor</UserDataType></Ident></IdentContainer>'
)
I_AREA_TAG_COMMENTS = (
    "<CommentDictionary><TagLineComments>"
    '<Comment RefID="7"><DictEntry Language="en-US">Start button</DictEntry></Comment>'
    "</TagLineComments></CommentDictionary>"
)


# (rid, class id, name) of the blocks the emulator registers as program objects
FB_CLASS, UDT_CLASS = 2578, 3932
PROGRAM_OBJECTS = [
    (PUMP, FB_CLASS, "Pump"),
    (IDLE, FB_CLASS, "Idle"),
    (MOTOR, UDT_CLASS, "Motor"),
    (STRUCT_UDT, UDT_CLASS, "Struct"),
]
I_AREA = 80
INTERFACE_DESCRIPTION, LINE_COMMENTS_ATTRIBUTE = 2544, 2546
DOCUMENTS = {
    DB1: [(INTERFACE, DB1_INTERFACE), (LINE_COMMENTS, DB1_LINE_COMMENTS)],
    DB2: [(INTERFACE, DB2_INTERFACE)],
    DB3: [(INTERFACE, DB3_INTERFACE), (LINE_COMMENTS, DB3_LINE_COMMENTS)],
    PUMP: [(INTERFACE, PUMP_INTERFACE), (LINE_COMMENTS, PUMP_LINE_COMMENTS)],
    MOTOR: [(INTERFACE, MOTOR_INTERFACE), (LINE_COMMENTS, MOTOR_LINE_COMMENTS)],
    STRUCT_UDT: [
        (INTERFACE, STRUCT_UDT_INTERFACE),
        (LINE_COMMENTS, STRUCT_UDT_LINE_COMMENTS),
    ],
    I_AREA: [(TAG_INTERFACE, I_AREA_TAGS), (TAG_COMMENTS, I_AREA_TAG_COMMENTS)],
}
ATTRIBUTE = {
    INTERFACE: INTERFACE_DESCRIPTION,
    TAG_INTERFACE: INTERFACE_DESCRIPTION,
    LINE_COMMENTS: LINE_COMMENTS_ATTRIBUTE,
    TAG_COMMENTS: LINE_COMMENTS_ATTRIBUTE,
}
