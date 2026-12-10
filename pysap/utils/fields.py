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
import struct
from datetime import datetime, timezone
# External imports
from scapy.config import conf
from scapy.packet import Packet
from scapy.asn1fields import (ASN1F_CHOICE, ASN1F_field, ASN1_Error, ASN1F_badsequence, BER_Decoding_Error)
from scapy.volatile import (RandNum, RandTermString, RandBin)
from scapy.fields import (MultiEnumField, StrLenField, Field, StrFixedLenField, StrField, PacketListField, LongField,
                          StrNullField)


def saptimestamp_to_datetime(timestamp):
    """Converts a timestamp in "SAP format" to a datetime object. Time zone
    looks to be fixed at GMT+1."""
    # Keep the historical naive-UTC return value while avoiding the deprecated
    # utcfromtimestamp() API.
    return datetime.fromtimestamp(
        (int(timestamp) & 0xFFFFFFFF) + 1000000000, timezone.utc
    ).replace(tzinfo=None)


class PacketNoPadded(Packet):
    """Regular scapy packet with no padding.
    """
    def extract_padding(self, s):
        return '', s


class RandByteReduced(RandNum):
    """RandByte that only returns random values between 0 and x2a. Used while
    performing some fuzz to reduce the test cases space.

    """
    def __init__(self):
        RandNum.__init__(self, 0, 0x2a)


class ByteMultiEnumKeysField(MultiEnumField):
    """MultiEnumField that picks a reduced number of values. Used for fuzzing
    Byte fields with reduced number of values.

    """
    def randval(self):
        return RandByteReduced()


class MutablePacketField(StrLenField):
    """Packet field that mutates the class according to a list of evaluators.
    The evaluators are run against the packet and given to a class getter.

    If the class can't be found, the field is treated as a StrLenField.
    """
    __slots__ = ["length_from", "evaluators", "_get_class"]

    def __init__(self, name, default, length_from, get_class, evaluators=None):
        """
        :param length_from: function to obtain the field length
        :type length_from: C{callable}

        :param get_class: function to obtain the class
        :type get_class: C{callable}

        :param evaluators: evaluators
        :type evaluators: ``list`` of C{callable}
        """
        StrLenField.__init__(self, name, default, length_from=length_from)
        self.evaluators = evaluators or []
        self._get_class = get_class

    def get_class(self, pkt):
        # Run the evaluators on the actual packet
        values = [evaluator(pkt) for evaluator in self.evaluators]
        # Return the class using the function provided
        return self._get_class(pkt, *values)

    def i2m(self, pkt, i):
        cls = self.get_class(pkt)
        if cls is not None:
            return bytes(i)
        else:
            return StrLenField.i2m(self, pkt, i)

    def m2i(self, pkt, m):
        cls = self.get_class(pkt)
        if cls is not None:
            return cls(m)
        else:
            return StrLenField.m2i(self, pkt, m)


class StrNullFixedLenField(StrFixedLenField):
    """Packet field that has a fixed length and is conditionally null-terminated.
    """
    __slots__ = ["length_from", "max_length", "null_terminated"]

    def __init__(self, name, default, length=None, length_from=None, max_length=None, null_terminated=None):
        if null_terminated:
            self.null_terminated = null_terminated
        else:
            self.null_terminated = lambda pkt: True
        self.max_length = max_length or 200
        StrFixedLenField.__init__(self, name, default, length=length, length_from=length_from)

    def i2repr(self, pkt, v):
        if self.null_terminated(pkt):
            if isinstance(v, bytes):
                return v.rstrip(b"\0").decode("utf-8", errors="replace")
            elif isinstance(v, str):
                return v.rstrip("\0")
            return str(v)
        return StrFixedLenField.i2repr(self, pkt, v)

    def getfield(self, pkt, s):
        if self.null_terminated(pkt):
            l = self.length_from(pkt) - 1
            return s[l + 1:], self.m2i(pkt, s[:l])
        return StrFixedLenField.getfield(self, pkt, s)

    def addfield(self, pkt, s, val):
        if self.null_terminated(pkt):
            l = self.length_from(pkt) - 1
            if l < 0:
                return s
            if val is None:
                val = b""
            return s + struct.pack("%is" % l, self.i2m(pkt, val)) + b"\x00"
        return StrFixedLenField.addfield(self, pkt, s, val)

    def randval(self):
        if self.null_terminated:
            try:
                l = self.length_from(None) - 1
            except:
                l = RandTermString(RandNum(0, self.max_length), "\x00")
            return RandBin(l)
        return StrFixedLenField.randval(self)


class StrFixedLenPaddedField(StrFixedLenField):
    """Packet field that has a fixed length and is padded with a
    given character.

    The optional *encoding* parameter enables transparent decoding of fields
    that carry multi-byte character encodings in a fixed-width byte buffer.
    This is required for SAP NetWeaver RFC SDK (NWRFC) connections, where
    fixed-length string fields are encoded in **UTF-16LE** rather than ASCII.

    When *encoding* is set:

    * :meth:`getfield` attempts to decode the raw bytes with *encoding* and
      strips trailing null and space padding from the decoded string. If
      decoding fails the raw bytes are returned unchanged (graceful fallback).
    * :meth:`addfield` encodes a ``str`` value with *encoding*, padding with
      NUL bytes, before writing.
    """
    __slots__ = ["length_from", "padd", "encoding"]

    def __init__(self, name, default, length=None, length_from=None, padd=" ", encoding=None):
        StrFixedLenField.__init__(self, name, default, length, length_from)
        self.padd = padd.encode() if isinstance(padd, str) else padd
        self.encoding = encoding

    def getfield(self, pkt, s):
        l = self.length_from(pkt)
        raw = s[:l]
        if self.encoding:
            try:
                decoded = raw.decode(self.encoding).rstrip("\x00 ")
                return s[l:], decoded
            except (UnicodeDecodeError, AttributeError):
                pass
        return s[l:], self.m2i(pkt, raw)

    def addfield(self, pkt, s, val):
        l = self.length_from(pkt)
        if self.encoding and isinstance(val, str):
            # Pad with NUL bytes regardless of self.padd so that trailing
            # padding can be safely stripped after decoding. (Padding with
            # the default ASCII space b" " would produce 0x2020 dagger chars
            # in UTF-16LE, which rstrip("\x00 ") would not remove.)
            encoded = val.encode(self.encoding)
            padded = (encoded + b'\x00' * l)[:l]
            return s + padded
        if val is None:
            val = b""
        if isinstance(val, str):
            val = val.encode()
        val += self.padd * l
        return StrFixedLenField.addfield(self, pkt, s, val)


class StrNullFixedLenPaddedField(StrFixedLenField):
    """Packet field that has a fixed length and is padded with a
    given character and null terminated.
    """
    __slots__ = ["length_from", "padd"]

    def __init__(self, name, default, length=None, length_from=None, padd=" "):
        StrFixedLenField.__init__(self, name, default, length, length_from)
        self.padd = padd.encode() if isinstance(padd, str) else padd

    def i2repr(self, pkt, v):
        if isinstance(v, bytes):
            return v.rstrip(b"\x00").strip().decode("utf-8", errors="replace")
        return str(v).strip() if v is not None else ""

    def getfield(self, pkt, s):
        l = self.length_from(pkt)
        lz = s.find(b"\x00")
        if lz < l:
            return s[l + 1:], self.m2i(pkt, s[:lz])
        return s[l + 1:], self.m2i(pkt, s[:l])

    def addfield(self, pkt, s, val):
        l = self.length_from(pkt)
        if val is None:
            val = b""
        if isinstance(val, str):
            val = val.encode()
        val += self.padd * l
        return StrFixedLenField.addfield(self, pkt, s, val)


class StrFixedLenDecodedField(StrFixedLenField):
    """StrFixedLenField that decodes bytes to str in show() output."""

    def i2repr(self, pkt, x):
        if isinstance(x, bytes):
            return x.rstrip(b"\x00").strip().decode("utf-8", errors="replace")
        return str(x).strip() if x is not None else ""


class StrNullDecodedField(StrNullField):
    """StrNullField that decodes bytes to str in show() output."""

    def i2repr(self, pkt, x):
        if isinstance(x, bytes):
            return x.decode("utf-8", errors="replace")
        return str(x) if x is not None else ""


class IntToStrField(Field):
    """Custom field from int to str values, with a variable length
    """
    __slots__ = ["length", "format"]

    def __init__(self, name, default, length=11):
        """Initialize the field with a variable length. The 'machine'
        representation is a string field and the 'internal' repr.
        is a numeric value.
        """
        Field.__init__(self, name, default, "%ds" % length)
        # Stores the length of the field
        self.length = length
        # Stores the conversion format between representations
        self.format = "%" + "%d" % length + "d"

    def getfield(self, pkt, s):
        if len(s) < self.length:
            return b'', self.default
        return s[self.length:], self.m2i(pkt, self.struct.unpack(s[:self.length])[0])

    def m2i(self, pkt, x):
        if isinstance(x, bytes):
            return x.decode("utf-8", errors="replace").strip()
        return str(x)

    def i2m(self, pkt, x):
        return (self.format % int(x)).encode()

    def i2count(self, pkt, x):
        return x


class StrEncodedPaddedField(StrField):
    __slots__ = ["remain", "encoding", "padd"]

    def __init__(self, name, default, encoding="utf-16", padd=b"\x0c",
                 fmt="H", remain=0):
        StrField.__init__(self, name, default, fmt, remain)
        self.encoding = encoding
        self.padd = padd.encode() if isinstance(padd, str) else padd

    def h2i(self, pkt, x):
        if x:
            x = x.encode(self.encoding)
        return x

    def i2h(self, pkt, x):
        if x:
            x = x.decode(self.encoding)
        return x

    def addfield(self, pkt, s, val):
        return s + self.i2m(pkt, val) + self.padd

    def getfield(self, pkt, s):
        l = s.find(self.padd)
        if l < 0:
            return b"", s
        return s[l + 1:], self.m2i(pkt, s[:l])


class PacketListStopField(PacketListField):
    """Custom field that contains a list of packets until a 'stop' condition is met.
    """
    __slots__ = ["count_from", "length_from", "stop"]

    def __init__(self, name, default, cls, count_from=None, length_from=None, stop=None):
        PacketListField.__init__(self, name, default, cls, count_from=count_from, length_from=length_from)
        self.stop = stop

    def getfield(self, pkt, s):
        c = l = None
        if self.length_from is not None:
            l = self.length_from(pkt)
        elif self.count_from is not None:
            c = self.count_from(pkt)

        lst = []
        ret = b""
        remain = s
        if l is not None:
            remain, ret = s[:l], s[l:]
        while remain:
            if c is not None:
                if c <= 0:
                    break
                c -= 1
            try:
                p = self.m2i(pkt, remain)
            except Exception:
                if conf.debug_dissector:
                    raise
                p = conf.raw_layer(load=remain)
                remain = b""
            else:
                if conf.padding_layer in p:
                    pad = p[conf.padding_layer]
                    remain = pad.load
                    del (pad.underlayer.payload)
                else:
                    remain = b""
            lst.append(p)
            # Evaluate the stop condition
            if self.stop and self.stop(p):
                break
        return remain + ret, lst


class AdjustableFieldLenField(Field):
    __slots__ = ["length_of", "count_of", "adjust", "allow_little_endian", "short_limit",
                 "write_little_endian"]

    def __init__(self, name, default, length_of=None, allow_little_endian=False,
                 short_limit=240, write_little_endian=False):
        Field.__init__(self, name, default, ">H")
        self.length_of = length_of
        self.allow_little_endian = allow_little_endian
        self.short_limit = short_limit
        self.write_little_endian = write_little_endian

    def i2m(self, pkt, x):
        if x is None:
            fld, fval = pkt.getfield_and_val(self.length_of)
            x = fld.i2len(pkt, fval)
        return x

    def addfield(self, pkt, s, val):
        i2m = self.i2m(pkt, val)
        if self.write_little_endian:
            if i2m <= self.short_limit:
                return s + struct.pack("B", i2m)
            if i2m <= 32767:
                return s + b"\xf6" + struct.pack("<h", i2m)
            if i2m <= 2147483647:
                return s + b"\xf7" + struct.pack("<i", i2m)
            raise ValueError("adjustable field length is too large")
        fmt = "B"
        padd = b""
        if i2m > self.short_limit:
            fmt = ">H"
            padd = struct.pack("B", 0xff)
        return s + padd + struct.pack(fmt, i2m)

    def getfield(self, pkt, s):
        if not s:
            raise ValueError("truncated adjustable field length")
        indicator = s[0]
        if indicator == 0xff:
            if len(s) < 3:
                raise ValueError("truncated adjustable field length")
            return s[3:], self.m2i(pkt, struct.unpack(">H", s[1:3])[0])
        if self.allow_little_endian and indicator == 246:
            if len(s) < 3:
                raise ValueError("truncated adjustable field length")
            return s[3:], self.m2i(pkt, struct.unpack("<H", s[1:3])[0])
        if self.allow_little_endian and indicator == 247:
            if len(s) < 5:
                raise ValueError("truncated adjustable field length")
            return s[5:], self.m2i(pkt, struct.unpack("<I", s[1:5])[0])
        return s[1:], self.m2i(pkt, indicator)


class ASN1F_CHOICE_SAFE(ASN1F_CHOICE):
    def __init__(self, name, default, *args, **kwargs):
        if "implicit_tag" in kwargs:
            err_msg = "ASN1F_CHOICE has been called with an implicit_tag"
            raise ASN1_Error(err_msg)
        self.implicit_tag = None
        for kwarg in ["context", "explicit_tag"]:
            if kwarg in kwargs:
                setattr(self, kwarg, kwargs[kwarg])
            else:
                setattr(self, kwarg, None)
        ASN1F_field.__init__(self, name, None, context=self.context,
                             explicit_tag=self.explicit_tag)
        self.default = default
        self.current_choice = None
        self.choices = args
        self.pktchoices = {}

    def m2i(self, pkt, s):
        """Try to safely extract an ASN1_Packet from the choices list.

        :raise ASN1_Error: if unable to parse the packet using any of the given choices
        """
        if len(s) == 0:
            raise ASN1_Error("ASN1F_CHOICE: got empty string")

        for choice in self.choices:
            try:
                return self.extract_packet(choice, s)
            except (ASN1_Error, ASN1F_badsequence, BER_Decoding_Error):
                pass
        raise ASN1_Error


def asn1_read_tlv(data, offset=0):
    """Read an ASN.1 TLV from a byte string.

    :param bytes data: ASN.1-encoded data
    :param int offset: Offset of the TLV to read

    :return: tag, TLV start, value start, value end and next TLV offset
    :rtype: tuple
    """

    if len(data) < offset + 2:
        raise ASN1_Error("Short ASN.1 field")

    tag = data[offset]
    length_start = offset + 1
    length = data[length_start]
    header_length = 2

    if length & 0x80:
        length_length = length & 0x7f
        if length_length == 0:
            raise ASN1_Error("Indefinite ASN.1 length is not supported")
        length_end = length_start + 1 + length_length
        if len(data) < length_end:
            raise ASN1_Error("Truncated ASN.1 length")
        length = int.from_bytes(data[length_start + 1:length_end], "big")
        header_length = 1 + 1 + length_length

    value_start = offset + header_length
    value_end = value_start + length
    if len(data) < value_end:
        raise ASN1_Error("Truncated ASN.1 value")

    return tag, offset, value_start, value_end, value_end


def asn1_first_tlv(data):
    """Return the first ASN.1 TLV from a byte string.

    :param bytes data: ASN.1-encoded data

    :return: encoded first ASN.1 TLV
    :rtype: bytes
    """

    _, start, _, _, end = asn1_read_tlv(data)
    return data[start:end]


def asn1_child_tlvs(data):
    """Return child TLVs contained in a constructed ASN.1 value.

    :param bytes data: ASN.1-encoded constructed value

    :return: encoded child ASN.1 TLVs
    :rtype: list(bytes)
    """

    _, _, value_start, value_end, _ = asn1_read_tlv(data)
    children = []
    offset = value_start
    while offset < value_end:
        _, start, _, _, end = asn1_read_tlv(data, offset)
        children.append(data[start:end])
        offset = end
    if offset != value_end:
        raise ASN1_Error("Invalid ASN.1 child length")
    return children


def asn1_decode_oid(data):
    """Decode an ASN.1 OBJECT IDENTIFIER TLV.

    :param bytes data: ASN.1-encoded OBJECT IDENTIFIER

    :return: dotted OID string
    :rtype: string
    """

    tag, _, value_start, value_end, _ = asn1_read_tlv(data)
    if tag != 0x06:
        raise ASN1_Error("Invalid ASN.1 OID tag")

    value = data[value_start:value_end]
    if not value:
        raise ASN1_Error("Empty ASN.1 OID")

    components = []
    current = 0
    continued = False
    for byte in value:
        current = (current << 7) | (byte & 0x7f)
        continued = bool(byte & 0x80)
        if not continued:
            components.append(current)
            current = 0
    if continued:
        raise ASN1_Error("Truncated ASN.1 OID component")

    first = components.pop(0)
    first_arc = min(first // 40, 2)
    oid = [first_arc, first - first_arc * 40] + components

    return ".".join(str(component) for component in oid)


class ASN1F_RAW_TLV(ASN1F_field):
    """ASN.1 field that preserves the next TLV as raw bytes."""

    def __init__(self, name, default):
        ASN1F_field.__init__(self, name, None)
        self.default = default

    def m2i(self, pkt, s):
        if not s:
            return b"", b""
        _, start, _, _, end = asn1_read_tlv(s)
        return s[start:end], s[end:]

    def i2m(self, pkt, x):
        if hasattr(x, "val"):
            x = x.val
        return x or b""


class TimestampField(LongField):
    """Timestamp field"""

    def i2h(self, pkt, x):
        dt = datetime.fromtimestamp(x, timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


class LESignedByteField(Field):
    def __init__(self, name, default):
        Field.__init__(self, name, default, "<b")


class LESignedShortField(Field):
    def __init__(self, name, default):
        Field.__init__(self, name, default, "<h")


class LESignedLongField(Field):
    def __init__(self, name, default):
        Field.__init__(self, name, default, "<q")
