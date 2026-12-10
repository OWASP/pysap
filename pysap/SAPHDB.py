# encoding: utf-8
# pysap - Python library for crafting SAP's network protocols packets
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# Author:
#   Martin Gallo (@martingalloar)
#   Code contributed by SecureAuth to the OWASP CBAS project
#

# Standard imports
import ssl
import socket
import struct
import hashlib
import hmac
import os
import re
from datetime import date, datetime, time, timedelta, timezone
from decimal import Decimal
# External imports
from cryptography.hazmat.backends import default_backend
from cryptography import x509
from cryptography.hazmat.primitives import hashes, padding as symmetric_padding
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding as asymmetric_padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import Encoding, load_pem_private_key, load_pem_public_key
from scapy.layers.inet import TCP
from scapy.packet import Packet, bind_layers, Raw
from scapy.supersocket import SSLStreamSocket
from scapy.fields import (ByteField, ConditionalField, EnumField, FieldLenField, YesNoByteField,
                          IntField, PacketListField, LongField, PadField, LEIntField, LESignedIntField,
                          StrFixedLenField, ShortField, MultipleTypeField, StrField, MultiEnumField, Field,
                          LELongField, LEThreeBytesField)
# Custom imports
import pysap
from pysap.SAPRouter import SAPRoutedStreamSocket
from pysap.utils.crypto import SCRAM_SHA256, SCRAM_PBKDF2SHA256
from pysap.utils.fields import (PacketNoPadded, AdjustableFieldLenField, LESignedByteField,
                                LESignedShortField, LESignedLongField)
from pysap.utils.lz4 import compress_block, decompress_block, LZ4BlockError


hdb_packetoptions_values = {
    0: "Uncompressed",
    2: "Compressed",
}
"""SAP HDB Packet Options Values"""


hdb_segmentkind_values = {
    0: "Invalid",
    1: "Request",
    2: "Reply",
    5: "Error",
}
"""SAP HDB Segment Kind Values"""


hdb_message_type_values = {
    0: "NIL",
    2: "EXECUTEDIRECT",
    3: "PREPARE",
    4: "ABAPSTREAM",
    5: "XA_START",
    6: "XA_JOIN",
    7: "XA_COMMIT",
    8: "XA_ROLLBACK",
    9: "EXECUTENEXTITAB",
    13: "EXECUTE",
    16: "READLOB",
    17: "WRITELOB",
    18: "FINDLOB",
    25: "PING",
    65: "AUTHENTICATE",
    66: "CONNECT",
    67: "COMMIT",
    68: "ROLLBACK",
    69: "CLOSERESULTSET",
    70: "DROPSTATEMENTID",
    71: "FETCHNEXT",
    72: "FETCHABSOLUTE",
    73: "FETCHRELATIVE",
    74: "FETCHFIRST",
    75: "FETCHLAST",
    76: "FETCHLASTWITHROWNO",
    77: "DISCONNECT",
    78: "EXECUTEITAB",
    79: "FETCHNEXTITAB",
    80: "INSERTNEXTITAB",
    81: "BATCHPREPARE",
    82: "DBCONNECTINFO",
    83: "XOPEN_XASTART",
    84: "XOPEN_XAEND",
    85: "XOPEN_XAPREPARE",
    86: "XOPEN_XACOMMIT",
    87: "XOPEN_XAROLLBACK",
    88: "XOPEN_XARECOVER",
    89: "XOPEN_XAFORGET",
    90: "PREPAREANDEXECUTE",
    91: "INSERTNEXTPARAMETER",
    92: "CLEANPOOLEDCONNECTION",
    93: "CLIENTREATTACH",
    94: "CLIENTPING",
}
"""SAP HDB Segment Message Type Values"""


hdb_function_code_values = {
    0: "NIL",
    1: "DDL",
    2: "INSERT",
    3: "UPDATE",
    4: "DELETE",
    5: "SELECT",
    6: "SELECTFORUPDATE",
    7: "EXPLAIN",
    8: "DBPROCEDURECALL",
    9: "DBPROCEDURECALLWITHRESULT",
    10: "FETCH",
    11: "COMMIT",
    12: "ROLLBACK",
    13: "SAVEPOINT",
    14: "CONNECT",
    15: "WRITELOB",
    16: "READLOB",
    17: "PING",
    18: "DISCONNECT",
    19: "CLOSECURSOR",
    20: "FINDLOB",
    21: "ABAPSTREAM",
    22: "XASTART",
    23: "XAJOIN",
    24: "ITABWRITE",
    25: "XOPEN_XACONTROL",
    26: "XOPEN_XAPREPARE",
    27: "XOPEN_XARECOVER",
    28: "PARAMETERSTREAMING",
    29: "REQUESTINGREATTACH",
    30: "CLIENTPINGREQUESTED",
}
"""SAP HDB Segment Function Code Values"""


hdb_partkind_values = {
    0: "NIL",
    3: "COMMAND",
    5: "RESULTSET",
    6: "ERROR",
    9: "COLUMNRESULT",
    10: "STATEMENTID",
    11: "TRANSACTIONID",
    12: "ROWSAFFECTED",
    13: "RESULTSETID",
    15: "TOPOLOGYINFORMATION",
    16: "TABLELOCATION",
    17: "READLOBREQUEST",
    18: "READLOBREPLY",
    24: "ITABPARAMETER",
    25: "ABAPISTREAM",
    26: "ABAPOSTREAM",
    27: "COMMANDINFO",
    28: "WRITELOBREQUEST",
    29: "CLIENTCONTEXT",
    30: "WRITELOBREPLY",
    32: "PARAMETERS",
    33: "AUTHENTICATION",
    34: "SESSIONCONTEXT",
    35: "CLIENTID",
    38: "PROFILE",
    39: "STATEMENTCONTEXT",
    40: "PARTITIONINFORMATION",
    41: "OUTPUTPARAMETERS",
    42: "CONNECTOPTIONS",
    43: "COMMITOPTIONS",
    44: "FETCHOPTIONS",
    45: "FETCHSIZE",
    47: "PARAMETERMETADATA",
    48: "RESULTSETMETADATA",
    49: "FINDLOBREQUEST",
    50: "FINDLOBREPLY",
    51: "ITABSHM",
    53: "ITABCHUNKMETADATA",
    55: "ITABMETADATA",
    56: "ITABRESULTCHUNK",
    57: "CLIENTINFO",
    58: "STREAMDATA",
    59: "OSTREAMRESULT",
    60: "FDAREQUESTMETADATA",
    61: "FDAREPLYMETADATA",
    62: "BATCHPREPARE",
    63: "BATCHEXECUTE",
    64: "TRANSACTIONFLAGS",
    65: "ROWSLOTIMAGEPARAMMETADATA",
    66: "ROWSLOTIMAGERESULTSET",
    67: "DBCONNECTINFO",
    68: "LOBFLAGS",
    69: "RESULTSETOPTIONS",
    70: "XATRANSACTIONINFO",
    71: "SESSIONVARIABLE",
    72: "WORKLOADREPLAYCONTEXT",
    73: "SQLREPLYOPTIONS",
    74: "SQLPRINTOPTIONS",
    75: "DROPSTATEMENTID",
    76: "TABLEPARAMETER",
    77: "INCOMPLETEPARAMETER",
    78: "CLIENTROUTINGINFO",
    79: "TABLEPARAMETERLOBREPLY/CLEANPOOLEDCONNOPTIONS",
    80: "SESSIONCOOKIE",
    81: "SESSIONREATTACH",
    82: "CLIENTPING",
}
"""SAP HDB Part Kind Values"""


hdb_data_type_vals = {
    0: "NULL",
    1: "TINYINT",
    2: "SMALLINT",
    3: "INT",
    4: "BIGINT",
    5: "DECIMAL",
    6: "REAL",
    7: "DOUBLE",
    8: "CHAR",
    9: "VARCHAR1",
    10: "NCHAR",
    11: "NVARCHAR",
    12: "BINARY",
    13: "VARBINARY",
    14: "DATE",
    15: "TIME",
    16: "TIMESTAMP",
    17: "TIME_TZ",
    18: "TIME_LTZ",
    19: "TIMESTAMP_TZ",
    20: "TIMESTAMP_LTZ",
    21: "INTERVAL_YM",
    22: "INTERVAL_DS",
    23: "ROWID",
    24: "UROWID",
    25: "CLOB",
    26: "NCLOB",
    27: "BLOB",
    28: "BOOLEAN",
    29: "STRING",
    30: "NSTRING",
    31: "LOCATOR",
    32: "NLOCATOR",
    33: "BSTRING",
    34: "DECIMAL_DIGIT_ARRAY",
    35: "VARCHAR2",
    36: "VARCHAR3",
    37: "NVARCHAR3",
    38: "VARBINARY3",
    39: "VARGROUP",
    40: "TINYINT_NOTNULL",
    41: "SMALLINT_NOTNULL",
    42: "INT_NOTNULL",
    43: "BIGINT_NOTNULL",
    44: "ARGUMENT",
    45: "TABLE",
    46: "CURSOR",
    47: "SMALLDECIMAL",
    48: "ABAPSTREAM",
    49: "ABAPSTRUCT",
    50: "ARRAY",
    51: "TEXT",
    52: "SHORTTEXT",
    53: "FIXEDSTRING",
    54: "FIXEDPOINTDECIMAL",
    55: "ALPHANUM",
    56: "TLOCATOR",
    61: "LONGDATE",
    62: "SECONDDATE",
    63: "DAYDATE",
    64: "SECONDTIME",
    65: "CSDATE",
    66: "CSTIME",
    71: "BLOB_DISK",
    72: "CLOB_DISK",
    73: "NCLOB_DISK",
    74: "GEOMETRY",
    75: "POINT",
    76: "FIXED16",
    77: "ABAP_ITAB",
    78: "RECORD_ROW_STORE",
    79: "RECORD_COLUMN_STORE",
    80: "POINTZ",
    81: "FIXED8",
    82: "FIXED12",
    90: "CIPHERTEXT",
    127: "TABLEROWS",
    176: "SECONDTIME_NULL",
}
"""SAP HDB Data Type Values"""


def hdb_segment_is_request(segment):
    """Returns if the segment is a request

    :param segment: segment to look at
    :type segment: :class:`SAPHDBSegment`

    :return: if the segment is a request
    :rtype: ``bool``
    """
    return segment.segmentkind == 1


def hdb_segment_is_reply(segment):
    """Returns if the segment is a reply

    :param segment: segment to look at
    :type segment: :class:`SAPHDBSegment`

    :return: if the segment is a reply
    :rtype: ``bool``
    """
    return segment.segmentkind == 2


# Registry of Part classes and Option Part key values
hdb_part_kind_classes = {}
hdb_option_part_key_vals = {}
hdb_multi_option_part_key_vals = {}


def hdb_register_part_kind(cls):
    """Helper function to use as a decorator when defining Part classes. It will register
    the class with the proper Part Kind so dissection can find it. It will also register
    the keys for the options defined in each Part Kind.

    :param cls: Part class to register
    :type cls: type

    :return: Registered Part class
    :rtype: type
    """
    if hasattr(cls, "part_kind") and cls.part_kind:
        hdb_part_kind_classes[cls.part_kind] = cls
        if hasattr(cls, "option_keys") and hasattr(cls, "option_part") and cls.option_part:
            hdb_option_part_key_vals[cls.part_kind] = cls.option_keys
        elif hasattr(cls, "option_keys") and hasattr(cls, "multi_option_part") and cls.multi_option_part:
            hdb_multi_option_part_key_vals[cls.part_kind] = cls.option_keys
    return cls


def hdb_get_part_kind_option(part, key):
    """Helper function to obtain the value of an Option Part kind

    :param part: part kind object
    :type part: :class:`SAPHDBOptionPartRow`

    :param key: key to look at
    :type key: int

    :return: value from the Option Part kind
    """
    for option in part.buffer:
        if hasattr(option, "key") and option.key == key:
            return option.value
    return None


class SAPHDBOptionPartRow(PacketNoPadded):
    """SAP HANA SQL Command Network Protocol Option Part Row

    This packet represents a row in an Option Part.

    Each row is comprised of a key, type and value.
    """
    part_kind = None
    option_keys = None
    option_part = True
    name = "SAP HANA SQL Command Network Protocol Option Part Row"
    fields_desc = [
        MultiEnumField("key", 0, hdb_option_part_key_vals, depends_on=lambda x: x.part_kind, fmt="<b"),
        EnumField("type", 0, hdb_data_type_vals, fmt="<b"),
        ConditionalField(FieldLenField("length", None, length_of="value", fmt="<h"), lambda x: x.type in [29, 30, 33]),
        MultipleTypeField(
            [
                (LESignedByteField("value", 0), lambda x: x.type == 1),
                (LESignedShortField("value", 0), lambda x: x.type == 2),
                (LESignedIntField("value", 0), lambda x: x.type == 3),
                (LESignedLongField("value", 0), lambda x: x.type == 4),
                (Field("value", 0, fmt="<d"), lambda x: x.type == 7),
                (YesNoByteField("value", 0), lambda x: x.type == 28),
                (StrFixedLenField("value", None, length_from=lambda x: x.length), lambda x: x.type in [29, 30, 33]),
            ],
            StrField("value", ""),
        ),
    ]


class SAPHDBMultiLineOptionPartRow(PacketNoPadded):
    """SAP HANA SQL Command Network Protocol Multi-line Option Part

    This packet represents a collection of Option Part Rows
    """
    partkind = None
    multi_option_part = True
    name = "SAP HANA SQL Command Network Protocol Multi-line Option Part"
    fields_desc = [
        FieldLenField("argcount", None, count_of="rows", fmt="<h"),
        PacketListField("rows", None, SAPHDBOptionPartRow, count_from=lambda x: x.argcount),
    ]


@hdb_register_part_kind
class SAPHDBPartCommand(PacketNoPadded):
    """SAP HANA SQL Command Network Protocol Command Part
    """
    part_kind = 3
    name = "SAP HANA SQL Command Network Protocol Command Part"
    fields_desc = [
        StrField("command", None),
    ]


@hdb_register_part_kind
class SAPHDBPartStatementID(PacketNoPadded):
    """Eight-byte statement identifier."""
    part_kind = 10
    name = "SAP HANA Statement ID"
    fields_desc = [LELongField("statement_id", 0)]


@hdb_register_part_kind
class SAPHDBPartDropStatementID(PacketNoPadded):
    """One eight-byte identifier in a part 75 lazy-drop list."""
    part_kind = 75
    name = "SAP HANA Drop Statement ID"
    fields_desc = [LELongField("statement_id", 0)]


@hdb_register_part_kind
class SAPHDBPartRowsAffected(PacketNoPadded):
    """One signed row count or batch status per argument."""
    part_kind = 12
    name = "SAP HANA Rows Affected"
    fields_desc = [LESignedIntField("rows_affected", 0)]


@hdb_register_part_kind
class SAPHDBPartTableLocation(PacketNoPadded):
    """Site byte and 24-bit volume identifier in one little-endian word."""
    part_kind = 16
    name = "SAP HANA Table Location"
    fields_desc = [LEThreeBytesField("volume_id", 0), ByteField("site_id", 0)]


@hdb_register_part_kind
class SAPHDBPartResultsetID(PacketNoPadded):
    """Eight-byte result-set identifier."""
    part_kind = 13
    name = "SAP HANA Resultset ID"
    fields_desc = [LELongField("resultset_id", 0)]


@hdb_register_part_kind
class SAPHDBPartReadLobRequest(PacketNoPadded):
    """Request one chunk of a LOB by locator and offset."""
    part_kind = 17
    name = "SAP HANA Read LOB Request"
    fields_desc = [
        LELongField("locator_id", 0),
        LESignedLongField("offset", 0),
        LESignedIntField("chunk_size", 0),
        StrFixedLenField("reserved", b"\x00" * 4, 4),
    ]


@hdb_register_part_kind
class SAPHDBPartReadLobReply(PacketNoPadded):
    """LOB chunk; interpretation of character data needs LOB type context."""
    part_kind = 18
    name = "SAP HANA Read LOB Reply"
    fields_desc = [
        LELongField("locator_id", 0),
        ByteField("lob_options", 0),
        FieldLenField("data_length", None, length_of="data", fmt="<i"),
        StrFixedLenField("reserved", b"\x00" * 3, 3),
        StrFixedLenField("data", b"", length_from=lambda pkt: pkt.data_length),
    ]


@hdb_register_part_kind
class SAPHDBPartFindLobRequest(PacketNoPadded):
    """Find a byte pattern in a LOB; the pattern slot is 260 bytes."""
    part_kind = 49
    name = "SAP HANA Find LOB Request"
    fields_desc = [
        LELongField("locator_id", 0),
        LESignedLongField("find_offset", 0),
        LEIntField("pattern_length", 0),
        StrFixedLenField("pattern", b"", 260),
    ]

    @classmethod
    def from_pattern(cls, locator_id, find_offset, pattern):
        if not isinstance(pattern, bytes) or len(pattern) > 256:
            raise ValueError("HDB FindLOB pattern must be at most 256 bytes")
        return cls(locator_id=locator_id, find_offset=find_offset,
                   pattern_length=len(pattern), pattern=pattern)


@hdb_register_part_kind
class SAPHDBPartFindLobReply(PacketNoPadded):
    """One signed match offset returned by FindLOB."""
    part_kind = 50
    name = "SAP HANA Find LOB Reply"
    fields_desc = [LESignedLongField("offset", -1)]


@hdb_register_part_kind
class SAPHDBPartWriteLobRequest(PacketNoPadded):
    """One variable-length LOB write descriptor."""
    part_kind = 28
    name = "SAP HANA Write LOB Request"
    fields_desc = [
        LELongField("locator_id", 0),
        ByteField("lob_options", 0),
        LESignedLongField("offset", -1),
        FieldLenField("data_length", None, length_of="data", fmt="<i"),
        StrFixedLenField("data", b"", length_from=lambda pkt: pkt.data_length),
    ]


@hdb_register_part_kind
class SAPHDBPartWriteLobReply(PacketNoPadded):
    """One locator ID returned for an incomplete LOB write."""
    part_kind = 30
    name = "SAP HANA Write LOB Reply"
    fields_desc = [LELongField("locator_id", 0)]


class SAPHDBLobOutDescriptor(PacketNoPadded):
    """LOB value descriptor carried in a typed result row."""
    name = "SAP HANA LOB Output Descriptor"
    fields_desc = [
        ByteField("lob_type_code", 0),
        ByteField("lob_options", 0),
        LESignedShortField("reserved", 0),
        LESignedLongField("character_length", 0),
        LESignedLongField("byte_length", 0),
        LELongField("locator_id", 0),
        FieldLenField("data_length", None, length_of="data", fmt="<i"),
        StrFixedLenField("data", b"", length_from=lambda pkt: pkt.data_length),
    ]


class SAPHDBLobInDescriptor:
    """One initial LOB input chunk in a Parameters part.

    The data follows all parameter descriptors in its row on the wire.
    ``lob_options=6`` marks a complete inline LOB value.
    """
    def __init__(self, data=b"", lob_options=6, position=0):
        if not isinstance(data, bytes):
            raise TypeError("HDB LOB input data must be bytes")
        if len(data) > 2147483647 or not 0 <= lob_options <= 255:
            raise ValueError("invalid HDB LOB input descriptor")
        self.data = data
        self.lob_options = lob_options
        self.position = position


@hdb_register_part_kind
class SAPHDBPartFetchSize(PacketNoPadded):
    """Requested number of result rows per fetch."""
    part_kind = 45
    name = "SAP HANA Fetch Size"
    fields_desc = [LESignedIntField("fetch_size", 0)]


class SAPHDBLengthIndicatorField(Field):
    """Length-indicated HDB bytes (1, 3, or 5 byte prefix).

    Values remain bytes because the wire uses CESU-8 for ClientInfo strings.
    A null indicator is represented as ``None``.
    """
    def __init__(self, name, default=b""):
        Field.__init__(self, name, default, "s")

    def any2i(self, pkt, value):
        if value is None or isinstance(value, bytes):
            return value
        if isinstance(value, str):
            code_units = value.encode("utf-16-le", "surrogatepass")
            return b"".join(chr(int.from_bytes(code_units[i:i + 2], "little"))
                            .encode("utf-8", "surrogatepass")
                            for i in range(0, len(code_units), 2))
        return bytes(value)

    def addfield(self, pkt, s, value):
        value = self.any2i(pkt, value)
        if value is None:
            return s + b"\xff"
        length = len(value)
        if length <= 245:
            prefix = bytes([length])
        elif length <= 65535:
            prefix = b"\xf6" + struct.pack("<H", length)
        elif length <= 2147483647:
            prefix = b"\xf7" + struct.pack("<i", length)
        else:
            raise ValueError("HDB length-indicated field is too large")
        return s + prefix + value

    def getfield(self, pkt, s):
        if not s:
            raise ValueError("truncated HDB length indicator")
        indicator = s[0]
        if indicator == 255:
            return s[1:], None
        if indicator <= 245:
            prefix_size, length = 1, indicator
        elif indicator == 246 and len(s) >= 3:
            prefix_size, length = 3, struct.unpack("<H", s[1:3])[0]
        elif indicator == 247 and len(s) >= 5:
            prefix_size, length = 5, struct.unpack("<i", s[1:5])[0]
        else:
            raise ValueError("invalid or truncated HDB length indicator")
        if length < 0 or length > len(s) - prefix_size:
            raise ValueError("HDB length-indicated value exceeds part buffer")
        return s[prefix_size + length:], s[prefix_size:prefix_size + length]

    def i2len(self, pkt, value):
        value = self.any2i(pkt, value)
        if value is None:
            return 1
        length = len(value)
        return length + (1 if length <= 245 else 3 if length <= 65535 else 5)


@hdb_register_part_kind
class SAPHDBPartClientInfo(PacketNoPadded):
    """One CESU-8 key/value entry in a ClientInfo part."""
    part_kind = 57
    name = "SAP HANA Client Info Entry"
    fields_desc = [
        SAPHDBLengthIndicatorField("key"),
        SAPHDBLengthIndicatorField("value"),
    ]


class SAPHDBParameterMetadataField(PacketNoPadded):
    """One 16-byte parameter metadata record (part kind 47)."""
    name = "SAP HANA Parameter Metadata Field"
    fields_desc = [
        ByteField("parameter_options", 0),
        EnumField("type_code", 0, hdb_data_type_vals, fmt="B"),
        ByteField("parameter_mode", 0),
        ByteField("reserved1", 0),
        LEIntField("name_offset", 0xffffffff),
        LESignedShortField("precision", 0),
        LESignedShortField("scale", 0),
        LEIntField("reserved2", 0),
    ]


class SAPHDBResultMetadataField(PacketNoPadded):
    """One 24-byte result metadata record (part kind 48)."""
    name = "SAP HANA Result Metadata Field"
    fields_desc = [
        ByteField("column_options", 0),
        EnumField("type_code", 0, hdb_data_type_vals, fmt="B"),
        LESignedShortField("scale", 0),
        LESignedShortField("precision", 0),
        LESignedShortField("reserved", 0),
        LEIntField("table_name_offset", 0xffffffff),
        LEIntField("schema_name_offset", 0xffffffff),
        LEIntField("column_name_offset", 0xffffffff),
        LEIntField("display_name_offset", 0xffffffff),
    ]


_HDB_JULIAN_EPOCH = 1721423
_HDB_LONGDATE_DAY_TICKS = 86400 * 10000000
_HDB_TEMPORAL_NULLS = {61: 3155380704000000001, 62: 315538070401,
                       63: 3652062}


def _hdb_daydate_from_date(value):
    """Encode HANA's Julian-day offset, including its pre-Gregorian dates."""
    month = value.month
    offset = (14 - month) // 12
    year = value.year + 4800 - offset
    month = month + 12 * offset - 3
    day = value.day + (153 * month + 2) // 5 + 365 * year + year // 4
    if value < date(1582, 10, 15):
        return day - 32083 - _HDB_JULIAN_EPOCH
    return day - year // 100 + year // 400 - 32045 - _HDB_JULIAN_EPOCH


def _hdb_date_from_daydate(value):
    julian = value + _HDB_JULIAN_EPOCH
    if julian < 2299161:
        factor = julian + 1401
    else:
        factor = julian + 1401 + (((4 * julian + 274277) // 146097) * 3) // 4 - 38
    era = 4 * factor + 3
    day_group = (era % 1461) // 4
    month_group = 5 * day_group + 2
    day = (month_group % 153) // 5 + 1
    month = (month_group // 153 + 2) % 12 + 1
    year = era // 1461 - 4716 + (14 - month) // 12
    return date(year, month, day)


def _hdb_decode_temporal(type_code, data):
    size = 4 if type_code == 63 else 8
    if len(data) < size:
        raise ValueError("truncated HDB temporal result")
    value = int.from_bytes(data[:size], "little", signed=True)
    if value == _HDB_TEMPORAL_NULLS[type_code]:
        return None, size
    if type_code == 63:
        return _hdb_date_from_daydate(value), size
    if value < 1:
        raise ValueError("invalid HDB temporal value")
    if type_code == 62:
        day, seconds = divmod(value - 1, 86400)
        return datetime.combine(_hdb_date_from_daydate(day + 1), time()) + \
            timedelta(seconds=seconds), size
    day, ticks = divmod(value - 1, _HDB_LONGDATE_DAY_TICKS)
    return datetime.combine(_hdb_date_from_daydate(day + 1), time()) + \
        timedelta(microseconds=ticks // 10), size


def _hdb_encode_temporal(type_code, value):
    if type_code == 63:
        if not isinstance(value, date):
            raise TypeError("HDB DAYDATE parameter requires date")
        return struct.pack("<i", _hdb_daydate_from_date(value))
    if not isinstance(value, datetime) or value.tzinfo is not None:
        raise TypeError("HDB temporal parameter requires a naive datetime")
    day = _hdb_daydate_from_date(value.date()) - 1
    seconds = (value.hour * 60 + value.minute) * 60 + value.second
    if type_code == 62:
        if value.microsecond:
            raise ValueError("HDB SECONDDATE has whole-second precision")
        return struct.pack("<q", (day * 86400 + seconds) + 1)
    return struct.pack("<q", (day * 86400 + seconds) * 10000000 +
                       value.microsecond * 10 + 1)


def _hdb_decode_result_value(type_code, data, scale=0):
    """Decode one supported result value, returning value and consumed bytes."""
    if not data:
        raise ValueError("truncated HDB result value")
    if type_code in (1, 2, 3, 4):
        if data[0] == 0:
            return None, 1
        formats = {1: "<B", 2: "<h", 3: "<i", 4: "<q"}
        size = struct.calcsize(formats[type_code])
        if len(data) < size + 1:
            raise ValueError("truncated HDB integer result")
        return struct.unpack_from(formats[type_code], data, 1)[0], size + 1
    if type_code == 28:
        return {0: False, 1: None}.get(data[0], True), 1
    if type_code in (6, 7):
        fmt = "<f" if type_code == 6 else "<d"
        size = struct.calcsize(fmt)
        if len(data) < size:
            raise ValueError("truncated HDB floating-point result")
        if data[:size] == b"\xff" * size:
            return None, size
        return struct.unpack_from(fmt, data)[0], size
    if type_code in (76, 81, 82):
        size = {76: 16, 81: 8, 82: 12}[type_code]
        if data[0] == 0:
            return None, 1
        if len(data) < size + 1:
            raise ValueError("truncated HDB fixed decimal result")
        value = int.from_bytes(data[1:size + 1], "little", signed=True)
        return Decimal(value).scaleb(-scale), size + 1
    if type_code == 64:
        if len(data) < 4:
            raise ValueError("truncated HDB secondtime result")
        seconds = struct.unpack_from("<i", data)[0]
        if seconds == 86402:
            return None, 4
        if not 1 <= seconds <= 86400:
            raise ValueError("invalid HDB secondtime value")
        hour, remainder = divmod(seconds - 1, 3600)
        minute, second = divmod(remainder, 60)
        return time(hour, minute, second), 4
    if type_code in (61, 62, 63):
        return _hdb_decode_temporal(type_code, data)
    if type_code in (8, 9, 10, 11, 12, 13, 29, 30, 33, 52, 55):
        remaining, value = SAPHDBLengthIndicatorField("value").getfield(None, data)
        return value, len(data) - len(remaining)
    if type_code in (25, 26, 27, 31, 32, 51, 53):
        if len(data) < 2:
            raise ValueError("truncated HDB LOB result")
        if data[1] & 1:
            return None, 2
        if len(data) < 32:
            raise ValueError("truncated HDB LOB descriptor")
        size = struct.unpack_from("<i", data, 28)[0]
        if size < 0 or size > len(data) - 32:
            raise ValueError("HDB LOB data exceeds result buffer")
        return SAPHDBLobOutDescriptor(data[:32 + size]), 32 + size
    raise NotImplementedError("HDB result type code %d" % type_code)


_HDB_SUPPORTED_PARAMETER_TYPES = frozenset((
    1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13,
    25, 26, 27, 28, 29, 30, 31, 32, 33, 51, 52, 53, 55,
    61, 62, 63, 64, 76, 81, 82, 90,
))


def _hdb_encode_parameter_value(type_code, value, scale=0):
    """Encode one input parameter using its PREPARE metadata type."""
    if type_code not in _HDB_SUPPORTED_PARAMETER_TYPES:
        raise NotImplementedError("HDB input parameter type code %d" % type_code)
    if value is None and type_code != 28:
        return bytes([176 if type_code == 64 else type_code | 0x80])
    prefix = bytes([type_code])
    if type_code == 28:
        if value is not None and not isinstance(value, bool):
            raise TypeError("HDB BOOLEAN parameter requires bool or None")
        return prefix + bytes([1 if value is None else 2 if value else 0])
    if type_code in (1, 2, 3, 4):
        formats = {1: "<B", 2: "<h", 3: "<i", 4: "<q"}
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError("HDB integer parameter requires int")
        return prefix + struct.pack(formats[type_code], value)
    if type_code in (6, 7):
        return prefix + struct.pack("<f" if type_code == 6 else "<d", value)
    if type_code in (76, 81, 82):
        size = {76: 16, 81: 8, 82: 12}[type_code]
        if isinstance(value, bool) or not isinstance(value, (int, str, Decimal)):
            raise TypeError("HDB fixed decimal parameter requires int, str, or Decimal")
        scaled = Decimal(value).scaleb(scale)
        if not scaled.is_finite() or scaled != scaled.to_integral_value():
            raise ValueError("HDB fixed decimal exceeds metadata scale")
        try:
            return prefix + int(scaled).to_bytes(size, "little", signed=True)
        except OverflowError as error:
            raise ValueError("HDB fixed decimal exceeds field width") from error
    if type_code == 64:
        if not isinstance(value, time) or value.microsecond or value.tzinfo:
            raise TypeError("HDB secondtime requires a naive time without fractions")
        seconds = (value.hour * 60 + value.minute) * 60 + value.second + 1
        return prefix + struct.pack("<i", seconds)
    if type_code in (61, 62, 63):
        return prefix + _hdb_encode_temporal(type_code, value)
    if type_code in (8, 9, 10, 11, 12, 13, 29, 30, 33, 52, 55):
        return prefix + SAPHDBLengthIndicatorField("value").addfield(None, b"", value)
    if type_code == 90:
        if not isinstance(value, bytes):
            raise TypeError("HDB ciphertext parameter requires bytes")
        return prefix + SAPHDBLengthIndicatorField("value").addfield(None, b"", value)
    if type_code in (25, 26, 27, 31, 32, 51, 53):
        if not isinstance(value, SAPHDBLobInDescriptor):
            raise TypeError("HDB LOB parameter requires SAPHDBLobInDescriptor")
        encoded_type = 26 if type_code in (31, 51, 53) else type_code
        return bytes([encoded_type]) + struct.pack("<Bii", value.lob_options,
                                                    len(value.data), value.position)
    raise NotImplementedError("HDB input parameter type code %d" % type_code)


def _hdb_decode_parameter_value(type_code, data, scale=0):
    """Decode one input parameter, checking its encoded type byte."""
    if type_code not in _HDB_SUPPORTED_PARAMETER_TYPES:
        raise NotImplementedError("HDB input parameter type code %d" % type_code)
    if not data:
        raise ValueError("truncated HDB input parameter")
    encoded_type = data[0]
    if type_code == 64 and encoded_type == 176:
        return None, 1
    if encoded_type & 0x80:
        if encoded_type != type_code | 0x80:
            raise ValueError("HDB input parameter null type does not match metadata")
        return None, 1
    expected_type = 26 if type_code in (31, 51, 53) else type_code
    if encoded_type != expected_type:
        raise ValueError("HDB input parameter type does not match metadata")
    if type_code == 90:
        remaining, value = SAPHDBLengthIndicatorField("value").getfield(None, data[1:])
        return value, len(data) - len(remaining)
    if type_code in (1, 2, 3, 4):
        # Result integers carry a presence byte; input integers do not.
        formats = {1: "<B", 2: "<h", 3: "<i", 4: "<q"}
        size = struct.calcsize(formats[type_code])
        if len(data) < size + 1:
            raise ValueError("truncated HDB integer parameter")
        return struct.unpack_from(formats[type_code], data, 1)[0], size + 1
    if type_code in (76, 81, 82):
        size = {76: 16, 81: 8, 82: 12}[type_code]
        if len(data) < size + 1:
            raise ValueError("truncated HDB fixed decimal parameter")
        value = int.from_bytes(data[1:size + 1], "little", signed=True)
        return Decimal(value).scaleb(-scale), size + 1
    if type_code in (25, 26, 27, 31, 32, 51, 53):
        if len(data) < 10:
            raise ValueError("truncated HDB LOB input descriptor")
        options, size, position = struct.unpack_from("<Bii", data, 1)
        if size < 0:
            raise ValueError("invalid HDB LOB input length")
        descriptor = SAPHDBLobInDescriptor(lob_options=options, position=position)
        descriptor.data_length = size
        return descriptor, 10
    value, consumed = _hdb_decode_result_value(type_code, data[1:], scale)
    return value, consumed + 1


hdb_error_level_vals = {
    0: "WARNING",
    1: "ERROR",
    2: "FATALERROR",
}
"""SAP HDB Error Level Values"""


@hdb_register_part_kind
class SAPHDBPartError(PacketNoPadded):
    """SAP HANA SQL Command Network Protocol Error Part
    """
    part_kind = 6
    name = "SAP HANA SQL Command Network Protocol Error Part"
    fields_desc = [
        LESignedIntField("error_code", 0),
        LESignedIntField("error_position", 0),
        FieldLenField("error_text_length", None, length_of="error_text", fmt="<i"),
        EnumField("error_level", 0, hdb_error_level_vals, fmt="<b"),
        StrFixedLenField("sql_state", b"HY000", 5),
        PadField(StrFixedLenField("error_text", b"", length_from=lambda pkt: pkt.error_text_length), 8),
    ]


@hdb_register_part_kind
class SAPHDBPartTopologyInformation(SAPHDBMultiLineOptionPartRow):
    """SAP HANA SQL Command Network Protocol Topology Information Part
    """
    part_kind = 15
    name = "SAP HANA SQL Command Network Protocol Topology Information Part"
    option_keys = {
        1: "Host Name",
        2: "Host Port Number",
        3: "Tenant Name",
        4: "Load Factor",
        5: "Site Volume ID",
        6: "Is Master",
        7: "Is Current Session",
        8: "Service Type",
        9: "Network Domain",
        10: "Is Stand-By",
        11: "All IP Addresses",
        12: "All Host Names",
        13: "Site Type"
    }


@hdb_register_part_kind
class SAPHDBPartCommandInfo(SAPHDBOptionPartRow):
    """SAP HANA SQL Command Network Protocol Command Information Part
    """
    part_kind = 27
    name = "SAP HANA SQL Command Network Protocol Command Information Part"
    option_keys = {
        1: "Line Number",
        2: "Source Module",
    }


@hdb_register_part_kind
class SAPHDBPartClientContext(SAPHDBOptionPartRow):
    """SAP HANA SQL Command Network Protocol Client Context Part
    """
    part_kind = 29
    name = "SAP HANA SQL Command Network Protocol Client Context Part"
    option_keys = {
        1: "Client Version",
        2: "Client Type",
        3: "Application Name",
    }


@hdb_register_part_kind
class SAPHDBPartSessionContext(SAPHDBOptionPartRow):
    """SAP HANA SQL Command Network Protocol Session Context Part
    """
    part_kind = 34
    name = "SAP HANA SQL Command Network Protocol Session Context Part"
    option_keys = {
        1: "Primary Connection ID",
        2: "Primary Host Name",
        3: "Primary Host Port Number",
        4: "Master Connection ID",
        5: "Master Host Name",
        6: "Master Host Port Number",
    }


@hdb_register_part_kind
class SAPHDBPartClientId(PacketNoPadded):
    """SAP HANA SQL Command Network Protocol Client ID Part
    """
    part_kind = 35
    name = "SAP HANA SQL Command Network Protocol Client ID Part"
    fields_desc = [
        StrField("clientid", None),
    ]


@hdb_register_part_kind
class SAPHDBPartStatementContext(SAPHDBOptionPartRow):
    """SAP HANA SQL Command Network Protocol Statement Context Part
    """
    part_kind = 39
    name = "SAP HANA SQL Command Network Protocol Statement Context Part"
    option_keys = {
        1: "Statement Sequence Info",
        2: "Server Processing Time",
        3: "Schema Name",
        4: "Flag Set",
        5: "Query Time Out",
        6: "Client Reconnection Wait Timeout",
        7: "Server CPU Time",
        8: "Server Memory Usage",
    }


@hdb_register_part_kind
class SAPHDBPartConnectOptions(SAPHDBOptionPartRow):
    """SAP HANA SQL Command Network Protocol Connect Options Part
    """
    part_kind = 42
    name = "SAP HANA SQL Command Network Protocol Connect Options Part"
    option_types = {26: 33, 49: 3, 57: 3, 58: 29, 59: 3, 60: 29, 61: 3, 62: 29}
    option_keys = {
        1: "Connection ID",
        2: "Complete Array Execution",
        3: "Client Locale",
        4: "Supports Large Bulk Operations",
        5: "Distribution Enabled",
        6: "Primary Connection ID",
        7: "Primary Connection Host",
        8: "Primary Connection Port",
        9: "Complete Data Type Support",
        10: "Large Number of Parameters Support",
        11: "System ID",
        12: "Data Format Version",
        13: "ABAP VARCHAR Mode",
        14: "Select for Update Supported",
        15: "Client Distribution Mode",
        16: "Engine Data Format Version",
        17: "Distribution Protocol Version",
        18: "Split Batch Commands",
        19: "Use Transaction Flags Only",
        20: "Row and Column Optimized Format",
        21: "Ignore Unknown Parts",
        22: "Table Output Parameter",               # This is set to True in SAPR3 mode
        23: "Data Format Version 2",
        24: "ITAB Parameter",
        25: "Describe Table Output Parameter",      # This is set to True in SAPR3 mode
        26: "Columnar Result Set",
        27: "Scrollable Result Set",
        28: "Client Info NULL Value Supported",
        29: "Associated Connection ID",
        30: "Non-Transactional Prepare",
        31: "Fast Data Access Enabled",
        32: "OS User",
        33: "Row Slot Image Result",
        34: "Endianness",
        35: "Update Topology Anwhere",
        36: "Enable Array Type",
        37: "Implicit LOB Streaming",
        38: "Cached View Property",
        39: "X OpenXA Protocol Supported",
        40: "Master Commit Redirection Supported",
        41: "Active/Active Protocol Version",
        42: "Active/Active Connection Origin Site",
        43: "Query Timeout Supported",
        44: "Full Version String",
        45: "Database Name",
        46: "Build Platform",
        47: "Implicit XA Session Supported",
        48: "Client Side Column Encryption Version",
        49: "Compression Level And Flags",
        50: "Client Side Re-Execution Supported",
        51: "Client Reconnect Wait Timeout",
        52: "Original Anchor Connection ID",
        53: "Flag Set 1",
        54: "Topology Network Group",
        55: "IP Address",
        56: "LRR Ping Time",
        57: "Redirection Type",
        58: "Redirected Host",
        59: "Redirected Port",
        60: "End Point Host",
        61: "End Point Port",
        62: "End Point List",
        63: "Client Local Port",
        64: "Connection Diagnostic Metric Flag Set 1",
        65: "Cloud Version String",
        66: "Client Packet Size Limit",
        67: "Default Schema",
    }



@hdb_register_part_kind
class SAPHDBPartCommitOptions(SAPHDBOptionPartRow):
    """SAP HANA SQL Command Network Protocol Commit Options Part
    """
    part_kind = 43
    name = "SAP HANA SQL Command Network Protocol Commit Options Part"
    option_keys = {
        1: "Hold Cursors Over Commit",
    }


@hdb_register_part_kind
class SAPHDBPartFetchOptions(SAPHDBOptionPartRow):
    """SAP HANA SQL Command Network Protocol Fetch Options Part
    """
    part_kind = 44
    name = "SAP HANA SQL Command Network Protocol Fetch Options Part"
    option_keys = {
        1: "Result Set Pos",
    }


@hdb_register_part_kind
class SAPHDBPartTransactionFlags(SAPHDBOptionPartRow):
    """SAP HANA SQL Command Network Protocol Transaction Flags Part
    """
    part_kind = 64
    name = "SAP HANA SQL Command Network Protocol Transaction Flags Part"
    option_keys = {
        0: "Rolled Back",
        1: "Commited",
        2: "New Isolation Level",
        3: "DDL Commit Mode Changed",
        4: "Write Transaction Started",
        5: "No Write Transaction Started",
        6: "Session Closing Transaction Error",
        7: "Read Only Mode",
    }


@hdb_register_part_kind
class SAPHDBPartDBConnectInfo(SAPHDBOptionPartRow):
    """SAP HANA SQL Command Network Protocol DB Connect Information Part
    """
    part_kind = 67
    name = "SAP HANA SQL Command Network Protocol DB Connect Information Part"
    option_keys = {
        1: "Database Name",
        2: "Host",
        3: "Port",
        4: "Is Connected",
    }


@hdb_register_part_kind
class SAPHDBPartLOBFlags(SAPHDBOptionPartRow):
    """SAP HANA SQL Command Network Protocol LOB Flags Part
    """
    part_kind = 68
    name = "SAP HANA SQL Command Network Protocol LOB Flags Part"
    option_keys = {
        0: "Implicit Streaming",
    }


@hdb_register_part_kind
class SAPHDBPartSQLReplyOptions(SAPHDBMultiLineOptionPartRow):
    """SAP HANA SQL Command Network Protocol SQL Reply Options Part."""
    part_kind = 73
    name = "SAP HANA SQL Command Network Protocol SQL Reply Options Part"
    option_keys = {
        1: "SQL Statement Type",
        2: "Column Encryption Key Name",
        3: "Column Encryption Key ID",
        4: "Encryption Algorithm Name",
        5: "Client Key Pair Name",
        6: "Client Key Pair ID",
        7: "Encoded Public Key Value",
        8: "Pre Column Encryption Key ID",
        9: "New Column Encryption Key ID",
        10: "Table Name",
        11: "Column Name",
        12: "Hidden Column Name",
        13: "Second Hidden Column Name",
        14: "Encryption Type",
        15: "Primary Key",
        16: "Schema Name",
        17: "Encrypted Server Token",
    }
    option_types = {
        1: 3, 2: 29, 3: 33, 4: 29, 5: 29, 6: 33,
        7: 33, 8: 33, 9: 33, 10: 29, 11: 29, 12: 29,
        13: 29, 14: 3, 15: 29, 16: 29, 17: 33,
    }


@hdb_register_part_kind
class SAPHDBPartSQLPrintOptions(SAPHDBMultiLineOptionPartRow):
    """SAP HANA SQL Command Network Protocol SQL Print Options Part."""
    part_kind = 74
    name = "SAP HANA SQL Command Network Protocol SQL Print Options Part"
    option_keys = {1: "Print Line"}


@hdb_register_part_kind
class SAPHDBPartClientRoutingInfo(SAPHDBMultiLineOptionPartRow):
    """SAP HANA SQL Command Network Protocol Client Routing Info Part."""
    part_kind = 78
    name = "SAP HANA SQL Command Network Protocol Client Routing Info Part"
    option_keys = {
        1: "Description Type",
        2: "Description",
        3: "Flag",
    }


class SAPHDBPartCleanPooledConnOptions(SAPHDBOptionPartRow):
    """Part 79 Clean Pooled Connection Options row; select it explicitly.

    Table Parameter LOB Reply also uses this part kind, so automatic
    decoding of an unqualified part 79 would be ambiguous.
    """
    part_kind = 79
    name = "SAP HANA SQL Command Network Protocol Clean Pooled Connection Options Part"
    option_keys = {}


@hdb_register_part_kind
class SAPHDBPartSessionCookie(SAPHDBOptionPartRow):
    """SAP HANA SQL Command Network Protocol Session Cookie Part."""
    part_kind = 80
    name = "SAP HANA SQL Command Network Protocol Session Cookie Part"
    option_keys = {1: "Session Cookie"}
    option_types = {1: 29}


@hdb_register_part_kind
class SAPHDBPartSessionReattach(SAPHDBOptionPartRow):
    """SAP HANA SQL Command Network Protocol Session Reattach Part."""
    part_kind = 81
    name = "SAP HANA SQL Command Network Protocol Session Reattach Part"
    option_keys = {
        1: "Reattach Type",
        2: "Reattach Token",
        3: "Session ID",
        4: "Server Reattach Status",
        5: "Client Reattach Status",
        6: "Reattach Failure Reason",
        7: "New Client Local Port",
    }
    option_types = {1: 3, 2: 33, 3: 4, 4: 3, 5: 28, 6: 29, 7: 3}


class SAPHDBPartAuthenticationField(PacketNoPadded):
    """SAP HANA SQL Command Network Protocol Authentication Part Field

    This packet represents a field in the Authentication Part.
    """
    name = "SAP HANA SQL Command Network Protocol Authentication Field"
    fields_desc = [
        AdjustableFieldLenField("length", None, length_of="value",
                                allow_little_endian=True, short_limit=245),
        StrFixedLenField("value", None, length_from=lambda pkt: pkt.length),
    ]


class SAPHDBPartAuthenticationClientField(SAPHDBPartAuthenticationField):
    """Client authentication field with the standard HDB length indicators."""

    fields_desc = [
        AdjustableFieldLenField("length", None, length_of="value",
                                allow_little_endian=True, short_limit=245,
                                write_little_endian=True),
        StrFixedLenField("value", None, length_from=lambda pkt: pkt.length),
    ]


@hdb_register_part_kind
class SAPHDBPartAuthentication(PacketNoPadded):
    """SAP HANA SQL Command Network Protocol Authentication Part

    This packet represents an Authentication Part. The Authentication part consists of a count value and then
    a number of key/value pairs expressed with field values.

    Authentication methods documented in the specification are:
        - "GSS" - Provides GSS/Kerberos authentication.
        - "PLAINPASSWORD" - Reserved. Do not use.
        - "SAML" - Provides SAML authentication.
        - "SCRAMMD5" - Reserved. Do not use.
        - "SCRAMSHA256" - Provides password-based authentication.

    Non-documented methods are:
        - "JWT"
        - "SAPLogon"
        - "SCRAMPBKDF2SHA256"
        - "SessionCookie"
        - "X509Internal"

    Known authentication key values are:
        - GSS Authentication:
            - USERNAME - User name
            - METHODNAME - Method name
            - CLIENTCHALLENGE - Client challenge
                - KRB5OID - KRB5 object ID
                - TYPEOID - Type object ID
                - CLIENTGSSNAME - Client GSS Name
            - SERVERTOKEN - Server-specific Kerberos tokens
            - CLIENTOKEN - Client-specific Kerberos tokens
        - LDAP Authentication:
            - USERNAME - User name
            - METHODNAME - Method name ("LDAP")
            - CLIENTCHALLENGE - Client challenge
            - SERVERCHALLENGE - Server Challenge
                - CLIENTNONCE - Specifies the client nonce that was sent in the initial request.
                - SERVERNONCE - Specifies the server nonce.
                - SERVERPUBLICKEY - Specifies the server public key.
                - CAPABILITYRESULT - Specifies the capability, chosen by the server, from the client request.
            - CLIENTPROOF - Specifies the client proof.
                - ENCRYPTEDSESSKEY - Specifies the encrypted session key. This is specified as: RSAEncrypt(public key, SESSIONKEY + SERVERNONCE).
                - ENCRYPTEDPASSWORD - Specifies the encrypted password. This is specified as: AES256Encrypt(SESSIONKEY, PASSWORD + SERVERNONCE).
            - SERVERPROOF - Specifies the authentication result from the LDAP server. This is specified as either SUCCESS or FAIL.
        - SAML Authentication:
            - USERNAME - Specifies the user name (always empty user name).
            - METHODNAME - Specifies the method name.
            - SAMLASSERTION - Specifies the SAML assertion.
            - SAMLUSER - Specifies the user name associated with the SAML assertion.
            - FINALDATA - Specifies the final data (this is empty).
            - SESSIONCOOKIE - Specifies the session cookie used for the reconnect.
        - SCRAMSHA256 Authentication:
            - USERNAME - Specifies the user name.
            - METHODNAME - Specifies the method name.
            - CLIENTCHALLENGE - Specifies the client challenge. (64 bytes)
            - SERVERCHALLENGEDATA - Specifies the server challenge.
                - SALT - Specifies the password salt.
                - SERVERCHALLENGE - Specifies the server challenge.
            - CLIENTPROOF - Specifies the client proof. (35 bytes)
                - SCRAMMESSAGE - Specifies the SCRAM HMAC message, the actual Client Proof that is sent to the server. (32 bytes)
            - SERVERPROOF - Specifies the server proof.
        - Session Cookie Authentication:
            - USERNAME - Specifies the user name.
            - METHODNAME - Specifies the method name.
            - SESSIONCOOKIE - Specifies the session cookie, process ID, and hostname.
            - SERVERREPLY - Specifies the server reply (this is empty).
            - FINALDATA - Specifies the final data (this is empty).
    """
    part_kind = 33
    name = "SAP HANA SQL Command Network Protocol Authentication Part"
    fields_desc = [
        FieldLenField("count", None, count_of="auth_fields", fmt="<H"),
        PacketListField("auth_fields", None, SAPHDBPartAuthenticationField, count_from=lambda x: x.count),
    ]


def saphdb_determine_part_class(pkt, lst, cur, remain):
    """Determines the class of the buffer elements based on the Part Kind value.
    """
    if pkt.partkind in hdb_part_kind_classes:
        return hdb_part_kind_classes[pkt.partkind]
    return Raw


class SAPHDBPart(PacketNoPadded):
    """SAP HANA SQL Command Network Protocol Part

    This packet represents a part within a HDB packet.

    The part header is comprised of 16 bytes.
    """
    name = "SAP HANA SQL Command Network Protocol Part"
    fields_desc = [
        EnumField("partkind", 0, hdb_partkind_values, fmt="<b"),
        LESignedByteField("partattributes", 0),
        FieldLenField("argumentcount", None, count_of="buffer", fmt="<h"),
        LESignedIntField("bigargumentcount", 0),
        FieldLenField("bufferlength", None, length_of="buffer", fmt="<i"),
        LESignedIntField("buffersize", 2**17 - 32 - 24),
        PadField(PacketListField("buffer", [], next_cls_cb=saphdb_determine_part_class,
                                 count_from=lambda x: x.argumentcount,
                                 length_from=lambda x: x.bufferlength), 8),
    ]

    @classmethod
    def from_table_parameter_lob_reply(cls, locator_ids):
        """Build the part 79 Table Parameter LOB Reply layout."""
        locator_ids = tuple(locator_ids)
        if not locator_ids or len(locator_ids) > 0x7fff:
            raise ValueError("expected 1..32767 table parameter LOB locators")
        body = b"\x00" * 4 + b"".join(struct.pack("<Q", value)
                                     for value in locator_ids)
        return cls(partkind=79, argumentcount=len(locator_ids), buffer=Raw(body))

    def decode_table_parameter_lob_reply(self):
        """Read the part 79 Table Parameter LOB Reply layout."""
        if self.partkind != 79:
            raise ValueError("part is not kind 79")
        count = self.bigargumentcount if self.argumentcount == -1 else self.argumentcount
        body = b"".join(bytes(item) for item in self.buffer)
        if count < 0 or len(body) != self.bufferlength:
            raise ValueError("invalid table parameter LOB reply length")
        if count == 0 and not body:
            return []
        if len(body) != 4 + count * 8 or body[:4] != b"\x00" * 4:
            raise ValueError("part 79 does not match the Table Parameter LOB Reply layout")
        return [struct.unpack_from("<Q", body, 4 + i * 8)[0] for i in range(count)]

    @classmethod
    def from_table_parameter_rows(cls, parameter_index, metadata_fields, rows):
        """Build part 76 from a table parameter index and column metadata."""
        if not 0 <= parameter_index <= 0x7fffffff:
            raise ValueError("invalid table parameter index")
        parameters = cls.from_parameter_rows(metadata_fields, rows)
        body = struct.pack("<i", parameter_index) + bytes(parameters.buffer[0])
        return cls(partkind=76, argumentcount=parameters.argumentcount,
                   buffer=Raw(body))

    def decode_table_parameter_rows(self, metadata_fields):
        """Decode part 76 rows using the table's column metadata."""
        if self.partkind != 76:
            raise ValueError("part is not a table parameter")
        body = b"".join(bytes(item) for item in self.buffer)
        if len(body) < 4 or (self.bufferlength is not None and
                             len(body) != self.bufferlength):
            raise ValueError("table parameter header exceeds part buffer")
        parameter_index = struct.unpack_from("<i", body)[0]
        parameters = self.__class__(partkind=32, argumentcount=self.argumentcount,
                                    bigargumentcount=self.bigargumentcount,
                                    buffer=Raw(body[4:]))
        return parameter_index, parameters.decode_parameters(metadata_fields)

    @classmethod
    def from_parameter_rows(cls, metadata_fields, rows):
        """Build a Parameters (32) part from PREPARE input metadata and rows."""
        fields = tuple(metadata_fields)
        rows = tuple(tuple(row) for row in rows)
        if not fields:
            raise ValueError("input parameter metadata is empty")
        body = bytearray()
        for row in rows:
            if len(row) != len(fields):
                raise ValueError("input parameter row does not match metadata")
            for field, value in zip(fields, row):
                body.extend(_hdb_encode_parameter_value(field.type_code, value, field.scale))
            for value in row:
                if isinstance(value, SAPHDBLobInDescriptor):
                    body.extend(value.data)
        return cls(partkind=32, argumentcount=len(rows), buffer=Raw(bytes(body)))

    def decode_parameters(self, metadata_fields):
        """Decode Parameters (32) rows using prior PREPARE input metadata."""
        if self.partkind != 32:
            raise ValueError("part is not input parameters")
        fields = tuple(metadata_fields)
        if not fields:
            raise ValueError("input parameter metadata is empty")
        count = self.bigargumentcount if self.argumentcount == -1 else self.argumentcount
        if count < 0:
            raise ValueError("invalid input parameter row count")
        data = b"".join(bytes(item) for item in self.buffer)
        if self.bufferlength is not None and len(data) != self.bufferlength:
            raise ValueError("input parameter rows exceed part buffer")
        rows = []
        for _ in range(count):
            row = []
            for field in fields:
                value, consumed = _hdb_decode_parameter_value(field.type_code, data, field.scale)
                row.append(value)
                data = data[consumed:]
            for value in row:
                if isinstance(value, SAPHDBLobInDescriptor):
                    if value.data_length > len(data):
                        raise ValueError("HDB LOB input chunk exceeds part buffer")
                    value.data = data[:value.data_length]
                    data = data[value.data_length:]
            rows.append(row)
        if data:
            raise ValueError("unconsumed bytes in HDB input parameters")
        return rows

    def decode_metadata(self):
        """Return metadata field records and their CESU-8 name bytes.

        The name offsets are relative to the area following the records.
        Values stay as wire bytes so callers can choose their CESU-8 policy.
        """
        if self.partkind == 47:
            field_class, record_size = SAPHDBParameterMetadataField, 16
            offset_names = ("name_offset",)
        elif self.partkind == 48:
            field_class, record_size = SAPHDBResultMetadataField, 24
            offset_names = ("table_name_offset", "schema_name_offset",
                            "column_name_offset", "display_name_offset")
        else:
            raise ValueError("part is not parameter or result metadata")

        count = self.bigargumentcount if self.argumentcount == -1 else self.argumentcount
        if count < 0:
            raise ValueError("invalid metadata field count")
        body = b"".join(bytes(item) for item in self.buffer)
        if len(body) != self.bufferlength or count * record_size > len(body):
            raise ValueError("metadata records exceed part buffer")

        fields = [field_class(body[i:i + record_size])
                  for i in range(0, count * record_size, record_size)]
        name_area = body[count * record_size:]
        names = {}
        name_field = SAPHDBLengthIndicatorField("name")
        offsets = {getattr(field, offset_name) for field in fields
                   for offset_name in offset_names}
        offsets.discard(0xffffffff)
        extension_end = 0
        for field in fields:
            if extension_end >= len(name_area):
                extension_end = 0
                break
            marker = name_area[extension_end]
            if marker == 0:
                extension_end += 1
            elif marker == 3 and len(name_area) >= extension_end + 17:
                field.cse_key_id = name_area[extension_end + 1:extension_end + 17]
                extension_end += 17
            else:
                extension_end = 0
                break
        bases = (extension_end, 0) if extension_end else (0,)
        for base in bases:
            try:
                names = {}
                for offset in offsets:
                    if offset + base >= len(name_area):
                        raise ValueError("metadata name offset exceeds part buffer")
                    _, names[offset] = name_field.getfield(
                        None, name_area[offset + base:])
                return fields, names
            except ValueError:
                if base == 1 or name_area[:1] != b"\x00":
                    raise
        raise ValueError("invalid metadata name offsets")

    def decode_resultset(self, metadata_fields):
        """Decode supported result or output-parameter rows using prior metadata.

        Strings remain wire bytes; LOBs are output-descriptor packets. Unknown
        type codes raise rather than guessing how many bytes to consume.
        """
        if self.partkind not in (5, 41):
            raise ValueError("part is not a resultset or output parameters")
        count = self.bigargumentcount if self.argumentcount == -1 else self.argumentcount
        if count < 0:
            raise ValueError("invalid result row count")
        data = b"".join(bytes(item) for item in self.buffer)
        if len(data) != self.bufferlength:
            raise ValueError("result rows exceed part buffer")
        rows = []
        for _ in range(count):
            row = []
            for field in metadata_fields:
                value, consumed = _hdb_decode_result_value(field.type_code, data, field.scale)
                row.append(value)
                data = data[consumed:]
            rows.append(row)
        if data:
            raise ValueError("unconsumed bytes in HDB resultset")
        return rows


class SAPHDBSegment(PacketNoPadded):
    """SAP HANA SQL Command Network Protocol Segment

    This packet represents a segment within a HDB packet.

    The segment header is comprised of 24 byte, being the first 13 bytes always the same fields and the remaining 11
    bytes depend on the segment kind field.
    """
    name = "SAP HANA SQL Command Network Protocol Segment"
    fields_desc = [
        # Segment length needs to be calculated counting the segment header
        FieldLenField("segmentlength", None, length_of="parts", fmt="<i", adjust=lambda x, l:l+24),
        LESignedIntField("segmentofs", 0),
        FieldLenField("noofparts", None, count_of="parts", fmt="<h"),
        LESignedShortField("segmentno", 1),
        EnumField("segmentkind", 1, hdb_segmentkind_values, fmt="<b"),
        ConditionalField(EnumField("messagetype", 0, hdb_message_type_values, fmt="<b"), hdb_segment_is_request),
        ConditionalField(LESignedByteField("commit", 0), hdb_segment_is_request),
        ConditionalField(LESignedByteField("commandoptions", 0), hdb_segment_is_request),
        ConditionalField(LongField("reserved1", 0), hdb_segment_is_request),
        ConditionalField(ByteField("reserved2", 0), hdb_segment_is_reply),
        ConditionalField(EnumField("functioncode", 0, hdb_function_code_values, fmt="<h"), hdb_segment_is_reply),
        ConditionalField(LongField("reserved3", 0), hdb_segment_is_reply),
        ConditionalField(StrFixedLenField("reserved4", None, 11), lambda pkt: not (hdb_segment_is_reply(pkt) or hdb_segment_is_request(pkt))),
        PacketListField("parts", None, SAPHDBPart, count_from=lambda x: x.noofparts),
    ]


class SAPHDB(Packet):
    """SAP HANA SQL Command Network Protocol packet

    This packet is used for the HANA SQL Command Network Protocol.

    The message header is comprised of 32 bytes.
    """
    name = "SAP HANA SQL Command Network Protocol"
    fields_desc = [
        LESignedLongField("sessionid", -1),
        LESignedIntField("packetcount", 0),
        FieldLenField("varpartlength", None, length_of="segments", fmt="<I"),
        LEIntField("varpartsize", 2**17 - 32),
        FieldLenField("noofsegm", None, count_of="segments", fmt="<h"),
        EnumField("packetoptions", 0, hdb_packetoptions_values, fmt="b"),
        ByteField("reserved1", None),
        LEIntField("compressionvarpartlength", 0),
        IntField("reserved2", None),
        PacketListField("segments", None, SAPHDBSegment, count_from=lambda x: x.noofsegm),
    ]

    MAX_DECOMPRESSED_VARPART = 64 * 1024 * 1024

    def pre_dissect(self, data):
        if len(data) < 32 or not data[22] & 2:
            return data
        wire_length = struct.unpack_from("<I", data, 12)[0]
        plain_length = struct.unpack_from("<I", data, 24)[0]
        if wire_length < 24 or plain_length < 24 or plain_length > self.MAX_DECOMPRESSED_VARPART:
            raise LZ4BlockError("invalid HDB compressed varpart length")
        wire_end = 32 + wire_length
        if len(data) < wire_end:
            raise LZ4BlockError("truncated HDB compressed packet")
        plain = decompress_block(data[56:wire_end], plain_length - 24)
        return data[:56] + plain + data[wire_end:]

    def do_build(self):
        if self.packetoptions & 2 and self.raw_packet_cache is not None:
            # Scapy cached the expanded bytes from pre_dissect, not the wire block.
            self.clear_cache()
        return super(SAPHDB, self).do_build()

    def post_build(self, packet, payload):
        packet += payload
        if not self.packetoptions & 2:
            return packet
        if len(packet) < 56:
            raise LZ4BlockError("HDB compressed packet has no segment header")
        plain_length = len(packet) - 32
        if plain_length > self.MAX_DECOMPRESSED_VARPART:
            raise LZ4BlockError("HDB compressed varpart is too large")
        compressed = compress_block(packet[56:])
        result = bytearray(packet[:56] + compressed)
        struct.pack_into("<I", result, 12, 24 + len(compressed))
        struct.pack_into("<I", result, 24, plain_length)
        return bytes(result)


class SAPHDBInitializationRequest(Packet):
    """SAP HANA SQL Command Network Protocol Initialization Request packet

    This packet is used for the HANA SQL Command Network Protocol during initialization.
    """
    name = "SAP HANA SQL Command Network Protocol Initialization Request"
    fields_desc = [
        StrFixedLenField("initialization", b"\xff\xff\xff\xff\x04\x20\x00\x04\x01\x00\x00\x01\x01\x01", 14),
    ]


class SAPHDBInitializationReply(Packet):
    """SAP HANA SQL Command Network Protocol Initialization Reply packet

    This packet is used for the HANA SQL Command Network Protocol during initialization.
    """
    name = "SAP HANA SQL Command Network Protocol Initialization Reply"
    fields_desc = [
        LESignedByteField("product_major", 0),
        ShortField("product_minor", 0),
        LESignedByteField("protocol_major", 0),
        ShortField("protocol_minor", 0),
        ShortField("padding", 0),
    ]


class SAPHDBAuthenticationError(Exception):
    """SAP HDB Authentication exception"""


class SAPHDBAuthMethod(object):
    """SAP HDB Authentication Method

    This is the base class to define the authentication methods to use on
    a connection.
    """

    METHOD = None

    def __init__(self, username):
        """Initialize the authentication method.

        All `AUTHENTICATION` Parts require a field with the username, even if it's empty and not used such as in
        `SAML`, so it needs to be provided.

        :param username: username
        :type username: string
        """
        self.username = username
        self.session_cookie = None

    def craft_authentication_request(self, value=None, connection=None):
        """Craft the initial authentication request and returns the packet to send. If a connection is
        provided, it will include the Client Context part from it (e.g. application name).

        :param value: value to include in the authentication request
        :type value: string

        :param connection: `HDB` connection to get client context values if required
        :type connection: :class:`SAPHDBConnection`

        :return: the initial authentication request
        :rtype: :class:`SAPHDB`
        """
        auth_fields = SAPHDBPartAuthentication(auth_fields=[SAPHDBPartAuthenticationClientField(value=self.username),
                                                            SAPHDBPartAuthenticationClientField(value=self.METHOD),
                                                            SAPHDBPartAuthenticationClientField(value=value or "")])
        auth_part = SAPHDBPart(partkind=33, argumentcount=1, buffer=auth_fields)
        auth_segm = SAPHDBSegment(messagetype=65, parts=[auth_part])

        if connection:
            auth_segm.parts.insert(0, connection.craft_client_context_part())

        return SAPHDB(segments=[auth_segm])

    def craft_authentication_response_part(self, auth_response_part, value=None):
        """Craft the `AUTHENTICATION` Part to use as response during the authentication process.

        :param auth_response_part: Part obtained from the initial authentication response
        :type auth_response_part: :class:`SAPHDBPartAuthentication`

        :param value: value to include in the authentication response
        :type value: string

        :return: the authentication response part
        :rtype: :class:`SAPHDBPart`
        """
        auth_fields = SAPHDBPartAuthentication(auth_fields=[SAPHDBPartAuthenticationClientField(value=self.username),
                                                            SAPHDBPartAuthenticationClientField(value=self.METHOD),
                                                            SAPHDBPartAuthenticationClientField(value=value or "")])
        return SAPHDBPart(partkind=33, argumentcount=1, buffer=auth_fields)

    def authenticate(self, connection):
        """Method to authenticate the client connection. It performs the round trip with the server as required
        by the method implemented, and returns the `AUTHENTICATION` Part.

        :param connection: connection to the server
        :type connection: :class:`SAPHDBConnection`

        :return: authentication part to use in Connect packet
        :rtype: SAPHDBPart

        :raise: SAPHDBAuthenticationError
        """

        auth_request = self.craft_authentication_request(connection=connection)

        auth_response = connection.sr(auth_request)

        # Check if the response is an error
        if auth_response.segments[0].segmentkind == 5:  # If is Error segment kind
            raise SAPHDBAuthenticationError("Authentication failed")

        auth_response_part = auth_response.segments[0].parts[0].buffer[0]

        # Check the method replied by the server
        server_method = auth_response_part.auth_fields[0].value
        if isinstance(server_method, bytes):
            server_method = server_method.decode('utf-8', errors='replace')
        if self.METHOD != server_method:
            raise SAPHDBAuthenticationError("Authentication method not supported on server")

        # Craft authentication part and return it
        return self.craft_authentication_response_part(auth_response_part)

    def process_connect_response(self, connect_reponse, connection=None):
        """Process the final response from the authentication process when needed, according to the authentication
        method.
        """
        if len(connect_reponse.segments) and len(connect_reponse.segments[0].parts) and \
           connect_reponse.segments[0].parts[0].partkind == 33 and \
           len(connect_reponse.segments[0].parts[0].buffer) and \
           len(connect_reponse.segments[0].parts[0].buffer[0].auth_fields) and \
           (connect_reponse.segments[0].parts[0].buffer[0].auth_fields[0].value == self.METHOD or
            connect_reponse.segments[0].parts[0].buffer[0].auth_fields[0].value == self.METHOD.encode()):
            self.session_cookie = connect_reponse.segments[0].parts[0].buffer[0].auth_fields[1].value


class SAPHDBAuthScramMethod(SAPHDBAuthMethod):
    """SAP HDB Authentication using a SCRAM-based algorithm

    This base class is used to abstract the common implementation across different
    algorithms.
    """

    SCRAM_CLASS = None

    def __init__(self, username, password):
        super(SAPHDBAuthScramMethod, self).__init__(username)
        self.password = password
        self.client_key = self.scram = None
        self.salt = self.server_challenge = self.rounds = None

    def obtain_client_proof(self, scram, client_key, auth_response_part):
        """Calculates the client proof with the salt and server key obtained from the authentication
        response part.
        """
        # Obtain the salt and the server key from the response
        method_parts = SAPHDBPartAuthentication(auth_response_part.auth_fields[1].value)
        salt = method_parts.auth_fields[0].value
        server_key = method_parts.auth_fields[1].value
        self.salt = salt
        self.server_challenge = server_key

        # Calculate the client proof from the password, salt and the server and client key
        # TODO: It might be good to see if this can be moved into a new Packet
        # TODO: We're only considering one server key
        client_proof = b"\x00\x01" + struct.pack('b', scram.CLIENT_PROOF_SIZE)
        client_proof += scram.scramble_salt(self.password, salt, server_key, client_key)

        return client_proof

    def craft_authentication_request(self, value=None, connection=None):
        """Instantiates the SCRAM class and craft the authentication request.
        """
        if value is None:
            self.scram = self.SCRAM_CLASS(default_backend())
            # Craft and send the authentication packet
            self.client_key = self.scram.get_client_key()
            value = self.client_key

        return super(SAPHDBAuthScramMethod, self).craft_authentication_request(value, connection)

    def craft_authentication_response_part(self, auth_response_part, value=None):
        """Calculates the client proof and craft the authentication response part.
        """
        value = self.obtain_client_proof(self.scram, self.client_key, auth_response_part)
        return super(SAPHDBAuthScramMethod, self).craft_authentication_response_part(auth_response_part, value)

    def process_connect_response(self, connect_reponse, connection=None):
        """Verify the SCRAM server proof when present; it is not a session cookie."""
        self.session_cookie = None
        parts = connect_reponse.segments[0].parts
        if not parts or parts[0].partkind != 33:
            raise SAPHDBAuthenticationError("Missing SCRAM server reply")
        fields = parts[0].buffer[0].auth_fields
        if len(fields) != 2 or fields[0].value not in (self.METHOD, self.METHOD.encode()):
            raise SAPHDBAuthenticationError("Invalid SCRAM server reply")
        detail = fields[1].value
        if not detail and self.METHOD == "SCRAMSHA256":
            return
        if len(detail) != 35 or detail[:3] != b"\x01\x00\x20":
            raise SAPHDBAuthenticationError("Invalid SCRAM server proof")
        if self.scram is None or self.salt is None or self.server_challenge is None or self.client_key is None:
            raise SAPHDBAuthenticationError("SCRAM challenge state is missing")
        salted_password = self.scram.salt_key(self.password, self.salt, self.rounds)
        verifier = hmac.new(salted_password, self.salt, hashlib.sha256).digest()
        expected = hmac.new(verifier, self.client_key + self.salt + self.server_challenge,
                            hashlib.sha256).digest()
        if not hmac.compare_digest(expected, detail[3:]):
            raise SAPHDBAuthenticationError("SCRAM server proof verification failed")


class SAPHDBAuthScramSHA256Method(SAPHDBAuthScramMethod):
    """SAP HDB Authentication using SCRAM-SHA256 algorithm.
    """
    METHOD = "SCRAMSHA256"
    SCRAM_CLASS = SCRAM_SHA256


class SAPHDBAuthScramPBKDF2SHA256Method(SAPHDBAuthScramMethod):
    """SAP HDB Authentication using SCRAM-PBKDF2-SHA256 algorithm.
    """
    METHOD = "SCRAMPBKDF2SHA256"
    SCRAM_CLASS = SCRAM_PBKDF2SHA256

    def obtain_client_proof(self, scram, client_key, auth_response_part):
        # Obtain the salt, the server key and the number of rounds from the response
        method_parts = SAPHDBPartAuthentication(auth_response_part.auth_fields[1].value)
        salt = method_parts.auth_fields[0].value
        server_key = method_parts.auth_fields[1].value
        rounds, = struct.unpack('>I', method_parts.auth_fields[2].value)
        self.salt = salt
        self.server_challenge = server_key
        self.rounds = rounds

        # Calculate the client proof from the password, salt, rounds and the server and client key
        # TODO: It might be good to see if this can be moved into a new Packet
        # TODO: We're only considering one server key
        client_proof = b"\x00\x01" + struct.pack('b', scram.CLIENT_PROOF_SIZE)
        client_proof += scram.scramble_salt(self.password, salt, server_key, client_key, rounds)
        return client_proof


class SAPHDBAuthSessionCookieMethod(SAPHDBAuthMethod):
    """SAP HDB Authentication using a Session Cookie.
    """

    METHOD = "SessionCookie"

    def __init__(self, username, session_cookie):
        super(SAPHDBAuthSessionCookieMethod, self).__init__(username)
        self.session_cookie = session_cookie

    def craft_authentication_request(self, value=None, connection=None):
        client_id = connection.client_id
        if isinstance(self.session_cookie, bytes) and isinstance(client_id, str):
            client_id = client_id.encode()
        return super(SAPHDBAuthSessionCookieMethod, self).craft_authentication_request(self.session_cookie + client_id,
                                                                                       connection)


class SAPHDBAuthJWTMethod(SAPHDBAuthMethod):
    """SAP HDB Authentication using JWT (JSON Web Token).
    """

    METHOD = "JWT"

    def __init__(self, username, jwt):
        super(SAPHDBAuthJWTMethod, self).__init__(username)
        self.jwt = jwt
        self.session_cookie = None

    def craft_authentication_request(self, value=None, connection=None):
        return super(SAPHDBAuthJWTMethod, self).craft_authentication_request(self.jwt, connection)


class SAPHDBAuthSAMLMethod(SAPHDBAuthMethod):
    """SAP HDB Authentication using Security Assertion Markup Language (SAML) 2.0 Bearer Assertions.
    """

    METHOD = "SAML"

    def __init__(self, username, saml_assertion):
        super(SAPHDBAuthSAMLMethod, self).__init__(username)
        self.saml_assertion = saml_assertion
        self.session_cookie = None

    def craft_authentication_request(self, value=None, connection=None):
        """The initial authentication request should be performed as usual in other methods,
        with an empty username and the entire SAML Assertion or SAML Response as the value.
        """
        return super(SAPHDBAuthSAMLMethod, self).craft_authentication_request(self.saml_assertion, connection)

    def craft_authentication_response_part(self, auth_response_part, value=None):
        """In SAML, the first round trip with the server returns the SAML username to use when
        authentication, so we must set it at this point.
        """
        self.username = auth_response_part.auth_fields[1].value
        return super(SAPHDBAuthSAMLMethod, self).craft_authentication_response_part(auth_response_part, value)


def _hdb_auth_fields(value, expected):
    """Decode a complete nested authentication field list."""
    if not isinstance(value, bytes) or len(value) < 2 or struct.unpack_from("<H", value)[0] != expected:
        raise SAPHDBAuthenticationError("Invalid authentication challenge")
    offset = 2
    fields = []
    for _ in range(expected):
        if offset >= len(value):
            raise SAPHDBAuthenticationError("Truncated authentication challenge")
        indicator = value[offset]
        offset += 1
        if indicator in (246, 255):
            if len(value) - offset < 2:
                raise SAPHDBAuthenticationError("Truncated authentication challenge")
            length = struct.unpack_from("<H" if indicator == 246 else ">H", value, offset)[0]
            offset += 2
        elif indicator == 247:
            if len(value) - offset < 4:
                raise SAPHDBAuthenticationError("Truncated authentication challenge")
            length = struct.unpack_from("<I", value, offset)[0]
            offset += 4
        else:
            length = indicator
        if length > len(value) - offset:
            raise SAPHDBAuthenticationError("Authentication field exceeds challenge")
        fields.append(value[offset:offset + length])
        offset += length
    if offset != len(value):
        raise SAPHDBAuthenticationError("Unexpected authentication challenge data")
    return fields


def _hdb_auth_nested(*values):
    return bytes(SAPHDBPartAuthentication(auth_fields=[SAPHDBPartAuthenticationClientField(value=value)
                                                        for value in values]))


class SAPHDBAuthLDAPMethod(SAPHDBAuthMethod):
    """LDAP password exchange with the server's RSA and AES challenge."""

    METHOD = "LDAP"

    def __init__(self, username, password, allow_unverified_tls=False):
        super().__init__(username)
        self.password = password
        self.allow_unverified_tls = allow_unverified_tls
        self.client_challenge = None
        self.server_challenge = None
        self.server_public_key = None

    def craft_authentication_request(self, value=None, connection=None):
        if connection is not None and not self.allow_unverified_tls and not (
                isinstance(connection, SAPHDBTLSConnection) and
                not connection.tls_cert_trust and connection.tls_check_hostname):
            raise SAPHDBAuthenticationError("LDAP requires verified TLS")
        self.client_challenge = os.urandom(64)
        value = _hdb_auth_nested(self.client_challenge, b"\x01" + b"\x00" * 7)
        return super().craft_authentication_request(value, connection)

    def craft_authentication_response_part(self, auth_response_part, value=None):
        if len(auth_response_part.auth_fields) != 2:
            raise SAPHDBAuthenticationError("Invalid LDAP server challenge")
        echoed, challenge, pem_key, capabilities = _hdb_auth_fields(
            auth_response_part.auth_fields[1].value, 4)
        if (self.client_challenge is None or len(echoed) != 64 or
                not hmac.compare_digest(echoed, self.client_challenge) or
                len(challenge) != 64 or not 0 < len(pem_key) <= 580 or
                not capabilities or capabilities[0] != 1):
            raise SAPHDBAuthenticationError("Invalid LDAP server challenge")
        try:
            public_key = load_pem_public_key(pem_key)
        except ValueError as exc:
            raise SAPHDBAuthenticationError("Invalid LDAP server public key") from exc
        if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size != 2048:
            raise SAPHDBAuthenticationError("Invalid LDAP server public key")
        self.server_challenge = challenge
        self.server_public_key = public_key
        session_key = os.urandom(32)
        encrypted_key = public_key.encrypt(session_key + challenge,
                                           asymmetric_padding.OAEP(mgf=asymmetric_padding.MGF1(hashes.SHA1()),
                                                                   algorithm=hashes.SHA1(), label=None))
        padder = symmetric_padding.PKCS7(128).padder()
        plaintext = self.password.encode("utf-8") + b"\x00" + challenge
        padded = padder.update(plaintext) + padder.finalize()
        encryptor = Cipher(algorithms.AES(session_key), modes.CBC(challenge[:16])).encryptor()
        encrypted_password = encryptor.update(padded) + encryptor.finalize()
        return super().craft_authentication_response_part(auth_response_part,
                                                          _hdb_auth_nested(encrypted_key, encrypted_password))

    def process_connect_response(self, connect_reponse, connection=None):
        parts = connect_reponse.segments[0].parts
        if not parts or parts[0].partkind != 33:
            raise SAPHDBAuthenticationError("Missing LDAP server proof")
        fields = parts[0].buffer[0].auth_fields
        if len(fields) != 2 or fields[0].value not in (self.METHOD, self.METHOD.encode()) or fields[1].value:
            raise SAPHDBAuthenticationError("LDAP server proof failed")


class SAPHDBAuthX509Method(SAPHDBAuthMethod):
    """X.509 certificate challenge response using the private key."""

    METHOD = "X509"

    def __init__(self, certificate_pem, private_key_pem):
        super().__init__("")
        blocks = re.findall(br"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                            certificate_pem, re.DOTALL)
        if not blocks:
            raise ValueError("X509 requires a PEM certificate")
        self.certificates = [x509.load_pem_x509_certificate(block) for block in blocks]
        self.private_key = load_pem_private_key(private_key_pem, password=None)
        self.logon_name = None

    def craft_authentication_response_part(self, auth_response_part, value=None):
        if len(auth_response_part.auth_fields) != 2:
            raise SAPHDBAuthenticationError("Invalid X509 server challenge")
        nonce = auth_response_part.auth_fields[1].value
        if len(nonce) != 64:
            raise SAPHDBAuthenticationError("Invalid X509 server nonce")
        now = datetime.now(timezone.utc)
        for certificate in self.certificates:
            if not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc:
                raise SAPHDBAuthenticationError("X509 certificate is outside its validity period")
        encoded = [cert.public_bytes(Encoding.DER) for cert in self.certificates]
        chain = _hdb_auth_nested(*encoded[1:]) if len(encoded) > 1 else b""
        message = b"".join(encoded) + nonce
        if isinstance(self.private_key, rsa.RSAPrivateKey):
            signature = self.private_key.sign(message, asymmetric_padding.PKCS1v15(), hashes.SHA256())
        elif isinstance(self.private_key, ec.EllipticCurvePrivateKey):
            bits = self.private_key.curve.key_size
            digest = hashes.SHA256() if bits <= 256 else hashes.SHA384() if bits <= 384 else hashes.SHA512()
            signature = self.private_key.sign(message, ec.ECDSA(digest))
        elif isinstance(self.private_key, ed25519.Ed25519PrivateKey):
            signature = self.private_key.sign(message)
        else:
            raise SAPHDBAuthenticationError("Unsupported X509 private key")
        return super().craft_authentication_response_part(auth_response_part,
                                                          _hdb_auth_nested(encoded[0], chain, signature))

    def process_connect_response(self, connect_reponse, connection=None):
        parts = connect_reponse.segments[0].parts
        if not parts or parts[0].partkind != 33:
            raise SAPHDBAuthenticationError("Missing X509 logon name")
        fields = parts[0].buffer[0].auth_fields
        if len(fields) != 2 or fields[0].value not in (self.METHOD, self.METHOD.encode()):
            raise SAPHDBAuthenticationError("Invalid X509 server reply")
        self.logon_name = _hdb_auth_fields(fields[1].value, 1)[0]


class SAPHDBAuthTokenMethod(SAPHDBAuthMethod):
    """Carry an externally issued authentication token as an opaque field."""

    def __init__(self, username, token):
        super().__init__(username)
        self.token = token

    def craft_authentication_request(self, value=None, connection=None):
        return super().craft_authentication_request(self.token, connection)


class SAPHDBAuthSAPLogonMethod(SAPHDBAuthTokenMethod):
    METHOD = "SAPLogon"


class SAPHDBAuthSPNEGOMethod(SAPHDBAuthTokenMethod):
    METHOD = "SPNEGO"


class SAPHDBAuthX509InternalMethod(SAPHDBAuthTokenMethod):
    METHOD = "X509Internal"


class SAPHDBAuthGSSMethod(SAPHDBAuthMethod):
    """SAP HDB Authentication using GSS.
    """

    METHOD = "GSS"

    KRB5OID_KERBEROS5 = "1.2.840.113554.1.2.2"
    TYPEOID_GSS_KRB5_NT_PRINCIPAL_NAME = "1.2.840.113554.1.2.2.1"
    TYPEOID_GSS_KRB5_NT_PRINCIPAL_NAME_pre_RFC_1964 = "1.2.840.113554.1.2.2.2"

    def __init__(self, username, krb5ticket=None, krb5ticket_callback=None, krb5oid=None, typeoid=None):
        super(SAPHDBAuthGSSMethod, self).__init__(username)
        self.krb5ticket = krb5ticket
        self.krb5ticket_callback = krb5ticket_callback
        self.krb5oid = krb5oid or self.KRB5OID_KERBEROS5
        self.typeoid = typeoid or self.TYPEOID_GSS_KRB5_NT_PRINCIPAL_NAME
        self.session_cookie = None

    def craft_authentication_request(self, value=None, connection=None):
        """The authentication request contains an empty username, the method, and GSS detail.

        HANA frames the GSS phases in nested Authentication Fields. The tested SQL
        endpoint accepts a raw Kerberos token in the token phase, not ASN.1 SPNEGO.
        """
        auth_fields = SAPHDBPartAuthentication(auth_fields=[SAPHDBPartAuthenticationClientField(value=""),
                                                            SAPHDBPartAuthenticationClientField(value=self.METHOD),
                                                            SAPHDBPartAuthenticationClientField(value=value)])
        auth_part = SAPHDBPart(partkind=33, argumentcount=1, buffer=auth_fields)
        auth_segm = SAPHDBSegment(messagetype=65, parts=[auth_part])

        if connection:
            auth_segm.parts.insert(0, connection.craft_client_context_part())

        return SAPHDB(segments=[auth_segm])

    def craft_authentication_response_part(self, auth_response_part, value=None):
        """In GSS, the final round trip with the server returns a GSS token that is mech specific.

        In the case of Kerberos, the reply to the final roundtrip before the CONNECT contains an
        GSSAPI KRB5 AP-REP structure. At this stage we're not parsing nor validating it.

        The part to include in the CONNECT message is just a confirmation of the authentication handled.
        Note that this CONNECT packet has the username specified as in all other auth mechanisms.
        """
        # gss_token_response = SAPHDBPartAuthentication(auth_response_part.auth_fields[1].value)

        last_gss_token = SAPHDBPartAuthentication(auth_fields=[SAPHDBPartAuthenticationClientField(value=self.krb5oid),
                                                               SAPHDBPartAuthenticationClientField(value="\x05")])
        return super(SAPHDBAuthGSSMethod, self).craft_authentication_response_part(auth_response_part, last_gss_token)

    def _checked_authentication_reply(self, response):
        if response.segments[0].segmentkind == 5:
            raise SAPHDBAuthenticationError("Authentication failed")
        auth_part = response.segments[0].parts[0].buffer[0]
        server_method = auth_part.auth_fields[0].value
        if isinstance(server_method, bytes):
            server_method = server_method.decode('utf-8', errors='replace')
        if self.METHOD != server_method:
            raise SAPHDBAuthenticationError("Authentication method not supported on server")
        return auth_part

    def authenticate(self, connection):
        """Method to authenticate the client connection. It performs the round trip with the server as required
        by the method implemented, and returns the `AUTHENTICATION` Part.

        :param connection: connection to the server
        :type connection: :class:`SAPHDBConnection`

        :return: authentication part to use in Connect packet
        :rtype: SAPHDBPart

        :raise: SAPHDBAuthenticationError
        """

        # The initial GSS detail uses HANA's negotiation fields:
        #  * krb5oid: GSS mechs to use
        #  * commtype: communication type ("\x01")
        #  * typeoid: type of the client GSS name
        #  * gssname: the client GSS name (e.g. UPN)
        first_gss_token = SAPHDBPartAuthentication(auth_fields=[SAPHDBPartAuthenticationClientField(value=self.krb5oid),
                                                                SAPHDBPartAuthenticationClientField(value="\x01"),
                                                                SAPHDBPartAuthenticationClientField(value=self.typeoid),
                                                                SAPHDBPartAuthenticationClientField(value=self.username)])
        first_auth_request = self.craft_authentication_request(first_gss_token, connection=connection)
        first_auth_response = connection.sr(first_auth_request)

        first_auth_response_part = self._checked_authentication_reply(first_auth_response)

        # The initial response from the server uses HANA's negotiation fields:
        #  * krb5oid: GSS mechs to use
        #  * commtype: communication type ("\x02")
        #  * typeoid: type of the client GSS name
        #  * spn: SPN to ask the KDC the ticket for
        #  * username: database username mapped from the UPN
        initial_gss_token = SAPHDBPartAuthentication(first_auth_response_part.auth_fields[1].value)

        # We either assume the GSSAPI KRB5 AP-REQ structure was already provided, or use a callback
        # to obtain it based on the SPN, the UPN and the database username mapped by the server.
        if self.krb5ticket:
            krb5ticket = self.krb5ticket
        else:
            try:
                krb5ticket = self.krb5ticket_callback(initial_gss_token.auth_fields[3].value,
                                                      self.username,
                                                      initial_gss_token.auth_fields[4].value)
            except Exception:
                raise SAPHDBAuthenticationError("Unable to obtain a Kerberos ticket to authenticate")

        # The second GSS token includes the GSSAPI KRB5 AP-REQ structure:
        #  * krb5oid: GSS mechs to use
        #  * commtype: communication type ("\x03")
        #  * krb5ticket: the GSSAPI KRB5 AP-REQ structure to use
        second_gss_value = SAPHDBPartAuthentication(auth_fields=[SAPHDBPartAuthenticationClientField(value=self.krb5oid),
                                                                 SAPHDBPartAuthenticationClientField(value="\x03"),
                                                                 SAPHDBPartAuthenticationClientField(value=krb5ticket)])
        second_auth_request = self.craft_authentication_request(second_gss_value, connection=connection)
        second_auth_response = connection.sr(second_auth_request)

        second_auth_response_part = self._checked_authentication_reply(second_auth_response)

        # Craft authentication part and return it
        return self.craft_authentication_response_part(second_auth_response_part)

    def process_connect_response(self, connect_reponse, connection=None):
        """Process the final response from the authentication process when needed, according to the authentication
        method.
        """
        super(SAPHDBAuthGSSMethod, self).process_connect_response(connect_reponse, connection)
        if self.session_cookie is not None:
            # The final response from the server includes the SessionCookie established:
            #  * krb5oid: GSS mechs to use
            #  * commtype: communication type ("\x07")
            #  * session cookie: the SessionCookie established for the connection
            gss_token = SAPHDBPartAuthentication(self.session_cookie)
            if gss_token.auth_fields[1].value in ("\x07", b"\x07"):
                self.session_cookie = gss_token.auth_fields[2].value
            else:
                self.session_cookie = None


saphdb_auth_methods = {
    "GSS": SAPHDBAuthGSSMethod,
    "JWT": SAPHDBAuthJWTMethod,
    "LDAP": SAPHDBAuthLDAPMethod,
    "SAML": SAPHDBAuthSAMLMethod,
    "SAPLogon": SAPHDBAuthSAPLogonMethod,
    "SCRAMSHA256": SAPHDBAuthScramSHA256Method,
    "SCRAMPBKDF2SHA256": SAPHDBAuthScramPBKDF2SHA256Method,
    "SessionCookie": SAPHDBAuthSessionCookieMethod,
    "SPNEGO": SAPHDBAuthSPNEGOMethod,
    "X509": SAPHDBAuthX509Method,
    "X509Internal": SAPHDBAuthX509InternalMethod,
}
"""SAP HDB Authentication Methods Implemented"""


class SAPHDBConnectionError(Exception):
    """SAP HDB Connection exception
    """


class SAPHDBConnection(object):
    """SAP HDB Connection

    This class represents a basic client connection to a HANA server using
    the SQL Command Network Protocol.
    """

    def __init__(self, host, port, auth_method=None, route=None, pid=None, hostname=None,
                 client_version=None, client_type=None, app_name=None, compression=False,
                 connect_options=None):
        """Creates the connection to the HANA server.

        :param host: remote host to connect to
        :type host: C{string}

        :param port: remote port to connect to
        :type port: ``int``

        :param auth_method: authentication method to use when connecting
        :type auth_method: :class:`SAPHDBAuthMethod`

        :param compression: negotiate LZ4 packet compression with the server
        :type compression: ``bool``

        :param route: route to use for connecting through a SAP Router
        :type route: C{string}
        """
        self.host = host
        self.port = port
        self.auth_method = auth_method
        self.route = route
        self.pid = pid or "0"
        self.hostname = hostname or socket.gethostname()
        self.client_version = client_version or pysap.__version__
        self.client_type = client_type or "SQLODBC"
        self.app_name = app_name or "pysap"
        self.compression = compression
        self.connect_options = list(connect_options or [])
        self._compression_enabled = False
        self._stream_socket = None
        self.product_version = None
        self.protocol_version = None
        self.session_id = None

    @property
    def client_id(self):
        """Returns the Client Id to use when authenticating and connecting to the
        server. If the PID and the hostname are not specified, by default uses '0@<hostname>'.

        :return: Client ID string
        :rtype: string
        """
        pid = self.pid
        hostname = self.hostname
        return "{}@{}".format(pid, hostname)

    def craft_client_context_part(self):
        """Crafts the client context part that is sent to the server. It contains the
        information about the client version, type and application name.
        If those values are not specified, by default uses pysap's version.

        :return: Client Context Part
        :rtype: :class:`SAPHDBPart`
        """
        client_context = [SAPHDBPartClientContext(key=1, type=29, value=self.client_version),
                          SAPHDBPartClientContext(key=2, type=29, value=self.client_type),
                          SAPHDBPartClientContext(key=3, type=29, value=self.app_name)]
        return SAPHDBPart(partkind=29, buffer=client_context)

    def connect(self):
        """Creates a :class:`SAPNIStreamSocket` connection to the host/port. If a route
        was specified, connect to the target HANA server through the SAP Router.

        :raises: SAPHDBConnectionError
        """
        try:
            self._stream_socket = SAPRoutedStreamSocket.get_nisocket(self.host,
                                                                     self.port,
                                                                     self.route,
                                                                     base_cls=SAPHDB,
                                                                     talk_mode=1)
        except socket.error as e:
            raise SAPHDBConnectionError("Error connecting to the server (%s)" % e)

    def is_connected(self):
        """Returns if the underlying socket is connected.

        :return: If the underlying socket is connected.
        :rtype: bool
        """
        return self._stream_socket is not None

    def send(self, message):
        """Sends a packet to the server
        """
        if not self.is_connected():
            raise SAPHDBConnectionError("Socket not ready")
        if self._compression_enabled and isinstance(message, SAPHDB) and not message.packetoptions & 2:
            plain = bytes(message)
            body = plain[56:]
            if len(body) >= 10 * 1024 and len(compress_block(body)) * 100 <= len(body) * 95:
                message.packetoptions |= 2
        self._stream_socket.send(message)

    def sr(self, message):
        """Sends a packet to the server and receives a response."""
        if not self.is_connected():
            raise SAPHDBConnectionError("Socket not ready")
        self.send(message)
        return self.recv()

    def _read_exact(self, length):
        """Read a complete HDB record fragment from the stream socket."""
        result = bytearray()
        while len(result) < length:
            chunk = self._stream_socket.ins.recv(length - len(result))
            if not chunk:
                raise SAPHDBConnectionError("HDB packet ended before its declared length")
            result.extend(chunk)
        return bytes(result)

    def recv(self):
        """Receives a packet from the server.

        As the length of the entire packet is not known, it first tries to get the 32-bytes header and obtain
        the variable length from it.

        :return: the received packet
        :rtype: :class:`SAPHDB`
        """
        if not self.is_connected():
            raise SAPHDBConnectionError("Socket not ready")
        header_raw = self._read_exact(32)
        varpartlength = struct.unpack_from("<I", header_raw, 12)[0]
        if varpartlength > SAPHDB.MAX_DECOMPRESSED_VARPART:
            raise SAPHDBConnectionError("HDB packet variable part is too large")
        try:
            return SAPHDB(header_raw + self._read_exact(varpartlength))
        except LZ4BlockError as exc:
            raise SAPHDBConnectionError("Invalid compressed HDB packet: %s" % exc) from exc

    def initialize(self):
        """Initializes the connection with the server.
        """
        if not self.is_connected():
            raise SAPHDBConnectionError("Socket not ready")

        if self.product_version is not None and self.protocol_version is not None:
            return

        # Send initialization request packet
        init_request = SAPHDBInitializationRequest()
        self.send(init_request)

        # Receive initialization response packet
        init_reply = SAPHDBInitializationReply(self._read_exact(8))
        self.product_version = init_reply.product_major
        self.protocol_version = init_reply.protocol_major

    def authenticate(self):
        """Authenticates the connection against the server using the selected method.

        :raises: SAPHDBAuthenticationError
        """
        if not self.is_connected():
            raise SAPHDBConnectionError("Socket not ready")

        # Perform the authentication handshake and obtain the final authentication part.
        # Note that this might involve a series of round trips depending on the authentication
        # method.
        auth_part = self.auth_method.authenticate(self)

        # Craft the CONNECT packet
        clientcontext_part = SAPHDBPart(partkind=29)
        clientid_part = SAPHDBPart(partkind=35, buffer=SAPHDBPartClientId(clientid=self.client_id))
        parts = [clientcontext_part, auth_part, clientid_part]
        connect_options = list(self.connect_options)
        if self.compression:
            connect_options.append(SAPHDBPartConnectOptions(key=49, type=3, value=0x300))
        if connect_options:
            parts.append(SAPHDBPart(partkind=42, buffer=connect_options))
        connect_segm = SAPHDBSegment(messagetype=66, parts=parts)
        connect_request = SAPHDB(segments=[connect_segm])

        # Send connect packet
        connect_response = self.sr(connect_request)

        if connect_response.segments[0].segmentkind == 5:  # If is Error segment kind
            self.close_socket()
            raise SAPHDBAuthenticationError("Authentication failed")
        self.session_id = connect_response.sessionid

        if self.compression:
            for part in connect_response.segments[0].parts:
                if part.partkind == 42:
                    for option in part.buffer:
                        if option.key == 49 and option.value & 0x100:
                            self._compression_enabled = True

        # Process the connect response
        try:
            self.auth_method.process_connect_response(connect_response, connection=self)
        except SAPHDBAuthenticationError:
            self.close_socket()
            raise

    def connect_authenticate(self):
        """Connects to the server, performs initialization and authenticates the client.
        """
        if not self.is_connected():
            self.connect()
        self.initialize()
        self.authenticate()

    def close(self):
        """Closes the connection with the server

        :raise: SAPHDBConnectionError
        """
        if not self.is_connected():
            raise SAPHDBConnectionError("Connection already closed")

        try:
            disconnect_segm = SAPHDBSegment(messagetype=77)
            disconnect_request = SAPHDB(segments=[disconnect_segm])

            # Send disconnect packet and check the response
            disconnect_response = self.sr(disconnect_request)
            if not hdb_segment_is_reply(disconnect_response.segments[0]) or \
               disconnect_response.segments[0].functioncode != 18:
                raise SAPHDBConnectionError("Connection incorrectly closed")

        except socket.error as e:
            raise SAPHDBConnectionError("Error closing the connection to the server (%s)" % e)

        finally:
            self.close_socket()

    def close_socket(self):
        """Closes the underlaying socket of the connection
        """
        self._stream_socket.close()
        self._stream_socket = None

    def _encode_parameter_row(self, fields, values):
        """Build one ordinary parameter row from PREPARE metadata."""
        return SAPHDBPart.from_parameter_rows(fields, [values])

    def _decrypt_result_rows(self, fields, rows):
        """Ordinary result rows need no client-side conversion."""
        return


class SAPHDBQueryResult:
    """One reply from a prepared query, with decoded rows where supported."""

    def __init__(self, response, metadata_fields=None):
        self.response = response
        self.metadata_fields = metadata_fields
        self.rows = []
        self.resultset_id = None
        self.last_packet = False
        self.reply_options = []
        segment = response.segments[0]
        if segment.segmentkind == 5:
            errors = [row for part in segment.parts if part.partkind == 6
                      for row in part.buffer]
            detail = errors[0].error_text if errors else b"unknown HDB error"
            raise SAPHDBConnectionError("HDB query failed: %s" % detail)
        for part in segment.parts:
            if part.partkind == 48:
                self.metadata_fields, _ = part.decode_metadata()
            elif part.partkind == 13 and part.buffer:
                self.resultset_id = part.buffer[0].resultset_id
            elif part.partkind in (5, 41):
                if self.metadata_fields is None:
                    raise SAPHDBConnectionError("result metadata is unavailable")
                self.rows.extend(part.decode_resultset(self.metadata_fields))
                self.last_packet = bool(part.partattributes & 1)
            elif part.partkind == 73:
                self.reply_options.extend(row for line in part.buffer
                                          for row in line.rows)


class SAPHDBPreparedQuery:
    """Small PREPARE/EXECUTE/FETCH interface over an authenticated connection."""

    def __init__(self, connection, sql):
        self.connection = connection
        self.sql = sql.encode("utf-8") if isinstance(sql, str) else sql
        self.statement_id = None
        self.parameter_fields = []
        self.result_fields = None
        self.resultset_id = None

    def _request(self, message_type, parts):
        packet = SAPHDB(sessionid=self.connection.session_id, segments=[
            SAPHDBSegment(messagetype=message_type, parts=parts)])
        return self.connection.sr(packet)

    def prepare(self):
        response = self._request(3, [SAPHDBPart(
            partkind=3, buffer=SAPHDBPartCommand(command=self.sql))])
        result = SAPHDBQueryResult(response)
        for part in response.segments[0].parts:
            if part.partkind == 10:
                self.statement_id = part.buffer[0].statement_id
            elif part.partkind == 47:
                self.parameter_fields, _ = part.decode_metadata()
            elif part.partkind == 48:
                self.result_fields, _ = part.decode_metadata()
        if self.statement_id is None:
            raise SAPHDBConnectionError("PREPARE did not return a statement ID")
        return result

    def execute(self, parameters=None):
        if self.statement_id is None:
            self.prepare()
        parts = [SAPHDBPart(partkind=10, buffer=SAPHDBPartStatementID(
            statement_id=self.statement_id))]
        if parameters is not None:
            parts.append(self.connection._encode_parameter_row(
                self.parameter_fields, parameters))
        result = SAPHDBQueryResult(self._request(13, parts), self.result_fields)
        self.result_fields = result.metadata_fields
        self.resultset_id = result.resultset_id
        self.connection._decrypt_result_rows(self.result_fields, result.rows)
        return result

    def fetch_next(self, size=128):
        if self.resultset_id is None:
            raise SAPHDBConnectionError("query has no result set")
        parts = [SAPHDBPart(partkind=13, buffer=SAPHDBPartResultsetID(
            resultset_id=self.resultset_id)),
                 SAPHDBPart(partkind=45, buffer=SAPHDBPartFetchSize(
                     fetch_size=size))]
        result = SAPHDBQueryResult(self._request(71, parts), self.result_fields)
        self.connection._decrypt_result_rows(self.result_fields, result.rows)
        return result

    def fetch_all(self, parameters=None, size=128):
        """Execute and collect every result packet for this prepared query."""
        result = self.execute(parameters)
        while result.resultset_id is not None and not result.last_packet:
            next_result = self.fetch_next(size)
            result.rows.extend(next_result.rows)
            result.last_packet = next_result.last_packet
        return result

    def close(self):
        if self.statement_id is not None:
            self._request(70, [SAPHDBPart(partkind=10, buffer=SAPHDBPartStatementID(
                statement_id=self.statement_id))])
            self.statement_id = None


class SAPHDBTLSConnection(SAPHDBConnection):
    """SAP HDB Connection using TLS

    This class wraps the connection socket with a TLS-enabled one for use as a secure channel.
    We're using TLS 1.2 by default but setting RSA-based cipher suites without (EC)DHE so traffic
    can be easily decrypted in Wireshark.
    """

    TLS_CERT_TRUST = False
    TLS_CERT_FILE = None
    TLS_CHECK_HOSTNAME = False
    TLS_DEFAULT_PROTOCOL = ssl.PROTOCOL_TLS
    TLS_DEFAULT_OPTIONS = ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    TLS_DEFAULT_CIPHERS = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:AES256-GCM-SHA384:AES256-CCM8"

    def __init__(self, host, port, auth_method=None, route=None, pid=None, hostname=None,
                 client_version=None, client_type=None, app_name=None, tls_cert_trust=None,
                 tls_cert_file=None, tls_check_hostname=None, tls_protocol=None,
                 tls_options=None, tls_ciphers=None, compression=False):
        super(SAPHDBTLSConnection, self).__init__(host, port, auth_method, route, pid, hostname,
                                                  client_version, client_type, app_name, compression)
        # Get TLS related parameters or set default values.
        self.tls_cert_trust = tls_cert_trust or self.TLS_CERT_TRUST
        self.tls_cert_file = tls_cert_file or self.TLS_CERT_FILE
        self.tls_check_hostname = tls_check_hostname or self.TLS_CHECK_HOSTNAME
        self.tls_protocol = tls_protocol or self.TLS_DEFAULT_PROTOCOL
        self.tls_options = tls_options or self.TLS_DEFAULT_OPTIONS
        self.tls_ciphers = tls_ciphers or self.TLS_DEFAULT_CIPHERS

    def connect(self):
        # Create a plain socket first
        plain_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        plain_socket.settimeout(10)

        # Create the TLS/SSL Context. We first set the options as specified.
        context = ssl.SSLContext(self.tls_protocol)
        context.options |= self.tls_options
        if self.tls_ciphers:
            context.set_ciphers(self.tls_ciphers)

        # Then set the certificate validation and the path to the certificate(s) if required.
        if self.tls_cert_trust:
            context.verify_mode = ssl.CERT_NONE
        else:
            context.verify_mode = ssl.CERT_REQUIRED
            context.check_hostname = self.tls_check_hostname

        if self.tls_cert_file:
            context.load_verify_locations(cafile=self.tls_cert_file)
        else:
            context.set_default_verify_paths()

        # Wrap the plain socket in a TLS/SSL one
        tls_socket = context.wrap_socket(plain_socket, server_hostname=self.host)
        tls_socket.connect((self.host, self.port))

        # Create the stream socket from the TLS/SSL one. From here treatment should be similar to a plain one.
        self._stream_socket = SSLStreamSocket(tls_socket, basecls=SAPHDB)


# Bind SAP NI with the HDB ports
bind_layers(TCP, SAPHDB, dport=30013)
bind_layers(TCP, SAPHDB, dport=30015)
