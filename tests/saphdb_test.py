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
import sys
import struct
import unittest
from types import SimpleNamespace
from random import Random
from threading import Thread
from socketserver import BaseRequestHandler, ThreadingTCPServer
# External imports
import pytest
from scapy.packet import Raw
# Custom imports
from pysap.SAPHDB import (SAPHDB, SAPHDBAuthenticationError, SAPHDBAuthGSSMethod,
                          SAPHDBAuthScramPBKDF2SHA256Method,
                          SAPHDBAuthScramSHA256Method,
                          SAPHDBAuthSessionCookieMethod, SAPHDBConnection,
                          SAPHDBConnectionError, SAPHDBInitializationReply,
                          SAPHDBPart, SAPHDBPartAuthentication,
                          SAPHDBPartAuthenticationField, SAPHDBPartCommand, SAPHDBSegment,
                          SAPHDBPartClientInfo,
                          SAPHDBPartConnectOptions,
                          SAPHDBPartSessionCookie, SAPHDBPartSessionReattach,
                          SAPHDBPartSQLReplyOptions,
                          SAPHDBPreparedQuery,
                          SAPHDBPartSQLPrintOptions, SAPHDBPartClientRoutingInfo,
                          SAPHDBPartCleanPooledConnOptions,
                          SAPHDBPartDropStatementID,
                          SAPHDBPartFindLobRequest, SAPHDBPartFindLobReply,
                          SAPHDBPartWriteLobRequest, SAPHDBLobInDescriptor,
                          SAPHDBLobOutDescriptor,
                          SAPHDBResultMetadataField, SAPHDBParameterMetadataField,
                          hdb_message_type_values, hdb_multi_option_part_key_vals)
from pysap.utils.lz4 import LZ4BlockError, compress_block, decompress_block


def test_prepared_query_fetch_all_collects_multiple_packets():
    query = SAPHDBPreparedQuery(None, "SELECT 1")
    first = SimpleNamespace(rows=[[1]], resultset_id=7, last_packet=False)
    second = SimpleNamespace(rows=[[2]], last_packet=True)
    query.execute = lambda parameters=None: first
    query.fetch_next = lambda size=128: second
    result = query.fetch_all()
    assert result.rows == [[1], [2]]
    assert result.last_packet


def _wire_part(kind, count, body):
    """Build a literal part header independent of pysap's serializer."""
    header = struct.pack("<bbhiii", kind, 0, count, 0, len(body), len(body))
    return SAPHDBPart(header + body + b"\x00" * (-len(body) % 8))


class PySAPHDBPartTest(unittest.TestCase):

    def test_scram_server_proof_is_not_session_cookie(self):
        method = SAPHDBAuthScramPBKDF2SHA256Method("USER", "password")
        method.craft_authentication_request()
        method.salt = b"S" * 16
        method.server_challenge = b"T" * 48
        method.client_key = b"U" * 64
        method.rounds = 15000
        proof = bytes.fromhex(
            "e7d87c98ab01fa24810b93083ca59d80599724aa96ac0f3f6c8c3164e0102e07")

        def reply(detail):
            auth = SAPHDBPartAuthentication(auth_fields=[
                SAPHDBPartAuthenticationField(value=method.METHOD),
                SAPHDBPartAuthenticationField(value=detail),
            ])
            return SAPHDB(segments=[SAPHDBSegment(parts=[
                SAPHDBPart(partkind=33, buffer=auth),
            ])])

        response = reply(b"\x01\x00\x20" + proof)
        method.process_connect_response(response)
        self.assertIsNone(method.session_cookie)
        with self.assertRaisesRegex(SAPHDBAuthenticationError, "server proof verification failed"):
            method.process_connect_response(reply(b"\x01\x00\x20" + proof[:-1] + b"\x00"))
        with self.assertRaisesRegex(SAPHDBAuthenticationError, "Invalid SCRAM server proof"):
            method.process_connect_response(reply(b""))

        sha = SAPHDBAuthScramSHA256Method("USER", "password")
        sha_reply = SAPHDB(segments=[SAPHDBSegment(parts=[SAPHDBPart(
            partkind=33, buffer=SAPHDBPartAuthentication(auth_fields=[
                SAPHDBPartAuthenticationField(value=sha.METHOD),
                SAPHDBPartAuthenticationField(value=b""),
            ]))])])
        sha.process_connect_response(sha_reply)
        self.assertIsNone(sha.session_cookie)

    def test_new_option_part_wire_layouts(self):
        cookie = b"\x01\x1d\x20\x00" + b"A" * 32
        parsed = _wire_part(80, 1, cookie)
        self.assertIsInstance(parsed.buffer[0], SAPHDBPartSessionCookie)
        self.assertEqual((parsed.buffer[0].key, parsed.buffer[0].type,
                          parsed.buffer[0].value), (1, 29, b"A" * 32))
        self.assertEqual(bytes(parsed.buffer[0]), cookie)

        reattach = b"\x01\x03" + struct.pack("<i", 2)
        reattach += b"\x02\x21" + struct.pack("<h", 3) + b"abc"
        reattach += b"\x03\x04" + struct.pack("<q", 123)
        reattach += b"\x05\x1c\x01"
        parsed = _wire_part(81, 4, reattach)
        self.assertTrue(all(isinstance(row, SAPHDBPartSessionReattach)
                            for row in parsed.buffer))
        self.assertEqual([(row.key, row.type, row.value) for row in parsed.buffer],
                         [(1, 3, 2), (2, 33, b"abc"), (3, 4, 123), (5, 28, 1)])
        self.assertEqual(b"".join(bytes(row) for row in parsed.buffer), reattach)

        print_line = struct.pack("<h", 1) + b"\x01\x1d\x05\x00hello"
        parsed = _wire_part(74, 1, print_line)
        self.assertIsInstance(parsed.buffer[0], SAPHDBPartSQLPrintOptions)
        self.assertEqual(parsed.buffer[0].rows[0].value, b"hello")
        routing_line = struct.pack("<h", 3) + b"\x01\x03" + struct.pack("<i", 2)
        routing_line += b"\x02\x1d\x04\x00test\x03\x1c\x01"
        parsed = _wire_part(78, 1, routing_line)
        self.assertIsInstance(parsed.buffer[0], SAPHDBPartClientRoutingInfo)
        self.assertEqual([(row.key, row.value) for row in parsed.buffer[0].rows],
                         [(1, 2), (2, b"test"), (3, 1)])
        pooled_option = SAPHDBPartCleanPooledConnOptions(key=1, type=3, value=7)
        body = bytes(pooled_option)
        self.assertEqual(SAPHDBPartCleanPooledConnOptions(body).value, 7)
        parsed = _wire_part(79, 1, body)
        self.assertIsInstance(parsed.buffer[0], Raw)
        self.assertEqual(bytes(parsed.buffer[0]), body)
        self.assertNotIsInstance(parsed.buffer[0], SAPHDBPartCleanPooledConnOptions)

        lob_body = b"\x00" * 4 + struct.pack("<QQ", 7, 0x123456789ABCDEF0)
        lob_reply = _wire_part(79, 2, lob_body)
        self.assertEqual(lob_reply.decode_table_parameter_lob_reply(),
                         [7, 0x123456789ABCDEF0])
        self.assertEqual(bytes(SAPHDBPart.from_table_parameter_lob_reply(
            [7, 0x123456789ABCDEF0]).buffer[0]), lob_body)
        with self.assertRaises(ValueError):
            parsed.decode_table_parameter_lob_reply()

    def test_sql_reply_options_wire_layout(self):
        body = struct.pack("<h", 5) + b"\x01\x03" + struct.pack("<i", 4)
        body += b"\x02\x1d\x03\x00key"
        body += b"\x03\x21\x02\x00\x00\xff"
        body += b"\x0e\x03" + struct.pack("<i", 2)
        body += b"\x11\x21\x02\x00\x01\x02"
        parsed = _wire_part(73, 1, body)
        self.assertIsInstance(parsed.buffer[0], SAPHDBPartSQLReplyOptions)
        self.assertEqual([(row.key, row.type, row.value)
                          for row in parsed.buffer[0].rows],
                         [(1, 3, 4), (2, 29, b"key"), (3, 33, b"\x00\xff"),
                          (14, 3, 2), (17, 33, b"\x01\x02")])
        self.assertEqual(bytes(parsed.buffer[0]), body)
        self.assertEqual(SAPHDBPartSQLReplyOptions.option_types, {
            1: 3, 2: 29, 3: 33, 4: 29, 5: 29, 6: 33,
            7: 33, 8: 33, 9: 33, 10: 29, 11: 29, 12: 29,
            13: 29, 14: 3, 15: 29, 16: 29, 17: 33,
        })
        self.assertEqual(hdb_multi_option_part_key_vals[73][16], "Schema Name")

    def test_lob_message_numbers_follow_driver_usage(self):
        self.assertEqual(hdb_message_type_values[16], "READLOB")
        self.assertEqual(hdb_message_type_values[17], "WRITELOB")

    def test_drop_statement_id_list(self):
        body = struct.pack("<QQ", 7, 0x123456789ABCDEF0)
        parsed = _wire_part(75, 2, body)
        self.assertEqual([entry.statement_id for entry in parsed.buffer],
                         [7, 0x123456789ABCDEF0])
        built = SAPHDBPart(partkind=75, buffer=[
            SAPHDBPartDropStatementID(statement_id=7),
            SAPHDBPartDropStatementID(statement_id=0x123456789ABCDEF0)])
        self.assertEqual(b"".join(bytes(entry) for entry in built.buffer), body)

    def test_table_parameter_rows(self):
        fields = [SAPHDBParameterMetadataField(type_code=3, parameter_mode=1)]
        body = struct.pack("<iBi", 2, 3, 42)
        parsed = _wire_part(76, 1, body)
        self.assertEqual(parsed.decode_table_parameter_rows(fields), (2, [[42]]))
        built = SAPHDBPart.from_table_parameter_rows(2, fields, [[42]])
        self.assertEqual(bytes(built.buffer[0]), body)
        two_rows = struct.pack("<iBiBi", 2, 3, 42, 3, 43)
        self.assertEqual(_wire_part(76, 2, two_rows).decode_table_parameter_rows(fields),
                         (2, [[42], [43]]))
        empty = SAPHDBPart.from_table_parameter_rows(2, fields, [])
        self.assertEqual(SAPHDBPart(bytes(empty)).decode_table_parameter_rows(fields),
                         (2, []))
        with self.assertRaises(ValueError):
            _wire_part(76, 1, body[:3]).decode_table_parameter_rows(fields)

    def test_recent_options_follow_wire_type(self):
        for key, type_code, value in ((26, 33, b"\xff" * 32),
                                      (57, 3, 0), (58, 29, b"host.example"),
                                      (59, 3, 30015), (60, 29, b"original.example"),
                                      (61, 3, 30015), (62, 29, b"host.example:30015")):
            self.assertEqual(SAPHDBPartConnectOptions.option_types[key], type_code)
            row = SAPHDBPartConnectOptions(key=key, type=type_code, value=value)
            parsed = SAPHDBPartConnectOptions(bytes(row))
            self.assertEqual((parsed.key, parsed.type, parsed.value),
                             (key, type_code, value))

        alternate = SAPHDBPartConnectOptions(key=57, type=29, value=b"alternate")
        self.assertEqual(SAPHDBPartConnectOptions(bytes(alternate)).value, b"alternate")

    def test_simple_part_payloads(self):
        cases = [
            (10, 1, struct.pack("<Q", 0x0102030405060708), "statement_id", 0x0102030405060708),
            (13, 1, struct.pack("<Q", 0x1020304050607080), "resultset_id", 0x1020304050607080),
            (45, 1, struct.pack("<i", 128), "fetch_size", 128),
        ]
        for kind, count, body, field, value in cases:
            with self.subTest(kind=kind):
                part = _wire_part(kind, count, body)
                self.assertEqual(getattr(part.buffer[0], field), value)
                self.assertEqual(bytes(part.buffer[0]), body)

    def test_rows_affected_batch_statuses(self):
        body = struct.pack("<iii", 3, -2, -3)
        part = _wire_part(12, 3, body)
        self.assertEqual([item.rows_affected for item in part.buffer], [3, -2, -3])

    def test_table_location_site_and_volume(self):
        part = _wire_part(16, 1, b"\x01\x02\x03\x04")
        self.assertEqual((part.buffer[0].site_id, part.buffer[0].volume_id),
                         (4, 0x030201))
        self.assertEqual(bytes(part.buffer[0]), b"\x01\x02\x03\x04")

    def test_find_lob_fixed_pattern_and_reply(self):
        request = SAPHDBPartFindLobRequest.from_pattern(7, 3, b"abc")
        literal = struct.pack("<QqI", 7, 3, 3) + b"abc" + b"\x00" * 257
        self.assertEqual(bytes(request), literal)
        parsed = _wire_part(49, 1, literal).buffer[0]
        self.assertEqual((parsed.locator_id, parsed.find_offset,
                          parsed.pattern_length, parsed.pattern[:3]), (7, 3, 3, b"abc"))
        self.assertEqual(_wire_part(50, 1, struct.pack("<q", -1)).buffer[0].offset, -1)
        with self.assertRaises(ValueError):
            SAPHDBPartFindLobRequest.from_pattern(7, 3, b"x" * 257)

    def test_lob_payloads(self):
        descriptor_body = struct.pack("<BBhqqQi", 0, 6, 0, 3, 3, 7, 3) + b"abc"
        descriptor = SAPHDBLobOutDescriptor(descriptor_body)
        self.assertEqual((descriptor.lob_options, descriptor.locator_id,
                          descriptor.data), (6, 7, b"abc"))
        self.assertEqual(bytes(descriptor), descriptor_body)

        read_request = _wire_part(17, 1, struct.pack("<Qqi4x", 7, 9, 256))
        self.assertEqual((read_request.buffer[0].locator_id,
                          read_request.buffer[0].offset,
                          read_request.buffer[0].chunk_size), (7, 9, 256))

        read_reply = _wire_part(18, 1, struct.pack("<QBi3x", 7, 4, 3) + b"abc")
        self.assertEqual((read_reply.buffer[0].locator_id,
                          read_reply.buffer[0].lob_options,
                          read_reply.buffer[0].data), (7, 4, b"abc"))

        write_request = _wire_part(28, 1, struct.pack("<QBqi", 7, 6, -1, 3) + b"xyz")
        self.assertEqual((write_request.buffer[0].offset,
                          write_request.buffer[0].data), (-1, b"xyz"))
        self.assertEqual(bytes(SAPHDBPartWriteLobRequest(locator_id=7, lob_options=6, data=b"xyz")),
                         struct.pack("<QBqi", 7, 6, -1, 3) + b"xyz")

        write_reply = _wire_part(30, 2, struct.pack("<QQ", 7, 8))
        self.assertEqual([item.locator_id for item in write_reply.buffer], [7, 8])

    def test_client_info_length_indicators(self):
        body = b"\x03app\x05pysap" + b"\x04blob\xf6\xf6\x00" + b"x" * 246
        part = _wire_part(57, 2, body)
        self.assertEqual([(item.key, item.value) for item in part.buffer],
                         [(b"app", b"pysap"), (b"blob", b"x" * 246)])
        self.assertEqual(bytes(SAPHDBPartClientInfo(key="emoji", value="😀")),
                         b"\x05emoji\x06\xed\xa0\xbd\xed\xb8\x80")
        self.assertEqual(bytes(SAPHDBPartClientInfo(key=None, value=None)), b"\xff\xff")

    def test_client_info_rejects_truncated_value(self):
        with self.assertRaises(ValueError):
            SAPHDBPartClientInfo(b"\x03app\x05xy")

    def test_parameter_and_result_metadata(self):
        parameter_record = struct.pack("<BBBBIhhI", 2, 3, 1, 0, 0, 10, 0, 0)
        parameter_part = _wire_part(47, 1, parameter_record + b"\x03ARG")
        fields, names = parameter_part.decode_metadata()
        self.assertEqual((fields[0].parameter_options, fields[0].type_code,
                          fields[0].parameter_mode, fields[0].precision), (2, 3, 1, 10))
        self.assertEqual(names, {0: b"ARG"})

        result_record = struct.pack("<BBhhHIIII", 2, 3, 0, 10, 0,
                                    0xffffffff, 0xffffffff, 0, 0)
        result_part = _wire_part(48, 1, result_record + b"\x05VALUE")
        fields, names = result_part.decode_metadata()
        self.assertEqual((fields[0].column_options, fields[0].type_code,
                          fields[0].precision), (2, 3, 10))
        self.assertEqual(names, {0: b"VALUE"})

    def test_metadata_rejects_bad_name_offset(self):
        record = struct.pack("<BBBBIhhI", 2, 3, 1, 0, 99, 10, 0, 0)
        with self.assertRaises(ValueError):
            _wire_part(47, 1, record).decode_metadata()

    def test_cse_capable_result_metadata_name_prefix(self):
        body = bytes.fromhex(
            "0209000088130000ffffffffffffffff0000000006000000"
            "000556414c55450556414c5545")
        fields, names = _wire_part(48, 1, body).decode_metadata()
        self.assertEqual((fields[0].type_code, fields[0].column_options), (9, 2))
        self.assertEqual(names, {0: b"VALUE", 6: b"VALUE"})

    def test_encrypted_metadata_key_id_and_multiple_field_prefix(self):
        key_id = bytes(range(16))
        result_record = struct.pack("<BBhhHIIII", 2, 11, 0, 32, 8,
                                    0, 0xffffffff, 0, 0)
        fields, names = _wire_part(
            48, 1, result_record + b"\x03" + key_id + b"\x05VALUE"
        ).decode_metadata()
        self.assertEqual(fields[0].cse_key_id, key_id)
        self.assertEqual(names[0], b"VALUE")

        record = struct.pack("<BBhhHIIII", 2, 11, 0, 8, 0,
                             0xffffffff, 0xffffffff, 0, 0)
        fields, names = _wire_part(
            48, 3, record * 3 + b"\x00\x00\x00\x01A"
        ).decode_metadata()
        self.assertEqual(len(fields), 3)
        self.assertEqual(names[0], b"A")

    def test_result_rows_use_prior_metadata(self):
        fields = [SAPHDBResultMetadataField(type_code=3),
                  SAPHDBResultMetadataField(type_code=11)]
        body = b"\x01" + struct.pack("<i", 17) + b"\x03abc"
        body += b"\x00\xff"
        part = _wire_part(5, 2, body)
        self.assertEqual(part.decode_resultset(fields), [[17, b"abc"], [None, None]])
        self.assertEqual(_wire_part(41, 1, struct.pack("<B", 2)).decode_resultset(
            [SAPHDBParameterMetadataField(type_code=28)]), [[True]])

    def test_input_parameter_rows_use_prepare_metadata(self):
        fields = [SAPHDBParameterMetadataField(type_code=3),
                  SAPHDBParameterMetadataField(type_code=11),
                  SAPHDBParameterMetadataField(type_code=28)]
        rows = [[17, b"abc", True], [None, None, False]]
        body = b"\x03" + struct.pack("<i", 17) + b"\x0b\x03abc\x1c\x02"
        body += b"\x83\x8b\x1c\x00"
        part = _wire_part(32, 2, body)
        self.assertEqual(part.decode_parameters(fields), rows)
        built = SAPHDBPart.from_parameter_rows(fields, rows)
        self.assertEqual((built.partkind, built.argumentcount), (32, 2))
        self.assertEqual(bytes(built.buffer[0]), body)

    def test_ciphertext_parameter_uses_type_90_and_unsigned_length(self):
        fields = [SAPHDBParameterMetadataField(type_code=90)]
        for size, indicator in ((3, b"\x03"), (40000, b"\xf6\x40\x9c"),
                                (65536, b"\xf7\x00\x00\x01\x00")):
            value = b"C" * size
            wire = b"\x5a" + indicator + value
            part = SAPHDBPart.from_parameter_rows(fields, [[value]])
            self.assertEqual(bytes(part.buffer[0]), wire)
            self.assertEqual(_wire_part(32, 1, wire).decode_parameters(fields),
                             [[value]])
        self.assertEqual(bytes(SAPHDBPart.from_parameter_rows(fields, [[None]]).buffer[0]),
                         b"\xda")
        with self.assertRaises(TypeError):
            SAPHDBPart.from_parameter_rows(fields, [["not ciphertext"]])

    def test_input_parameter_rows_reject_bad_shape_and_type(self):
        fields = [SAPHDBParameterMetadataField(type_code=3)]
        with self.assertRaises(ValueError):
            SAPHDBPart.from_parameter_rows(fields, [[1, 2]])
        with self.assertRaises(ValueError):
            _wire_part(32, 1, b"\x04" + struct.pack("<i", 1)).decode_parameters(fields)
        with self.assertRaises(ValueError):
            _wire_part(32, 1, b"\x03\x01").decode_parameters(fields)
        unsupported = [SAPHDBParameterMetadataField(type_code=74)]
        with self.assertRaises(NotImplementedError):
            SAPHDBPart.from_parameter_rows(unsupported, [[None]])
        with self.assertRaises(NotImplementedError):
            _wire_part(32, 1, b"\xca").decode_parameters(unsupported)

    def test_input_lob_chunk_follows_row_descriptors(self):
        fields = [SAPHDBParameterMetadataField(type_code=26),
                  SAPHDBParameterMetadataField(type_code=3)]
        body = b"\x1a" + struct.pack("<Bii", 6, 3, 0)
        body += b"\x03" + struct.pack("<i", 9) + b"abc"
        parsed = _wire_part(32, 1, body).decode_parameters(fields)
        self.assertEqual((parsed[0][0].lob_options, parsed[0][0].data,
                          parsed[0][1]), (6, b"abc", 9))
        built = SAPHDBPart.from_parameter_rows(fields,
                                               [[SAPHDBLobInDescriptor(b"abc"), 9]])
        self.assertEqual(bytes(built.buffer[0]), body)

    def test_daydate_longdate_and_seconddate(self):
        from datetime import date, datetime

        fields = [SAPHDBResultMetadataField(type_code=63),
                  SAPHDBResultMetadataField(type_code=61),
                  SAPHDBResultMetadataField(type_code=62)]
        expected = [date(2020, 2, 29), datetime(2020, 2, 29, 12, 34, 56),
                    datetime(2020, 2, 29, 12, 34, 56)]
        body = bytes.fromhex("ce400b0001d8331da6bed70871f4eed50e000000")
        self.assertEqual(_wire_part(5, 1, body).decode_resultset(fields), [expected])
        nulls = bytes.fromhex("deb9370001c00a49082aca2b81db887749000000")
        self.assertEqual(_wire_part(5, 1, nulls).decode_resultset(fields),
                         [[None, None, None]])

        input_fields = [SAPHDBParameterMetadataField(type_code=63),
                        SAPHDBParameterMetadataField(type_code=61),
                        SAPHDBParameterMetadataField(type_code=62)]
        part = SAPHDBPart.from_parameter_rows(input_fields, [expected])
        self.assertEqual(bytes(part.buffer[0]), b"\x3f" + body[:4] + b"\x3d" +
                         body[4:12] + b"\x3e" + body[12:])
        self.assertEqual(part.decode_parameters(input_fields), [expected])
        with self.assertRaises(ValueError):
            SAPHDBPart.from_parameter_rows(
                [input_fields[2]], [[datetime(2020, 2, 29, 12, 34, 56, 1)]])

    def test_fixed_decimals_and_secondtime(self):
        from datetime import time
        from decimal import Decimal

        fields = [SAPHDBParameterMetadataField(type_code=81, scale=2),
                  SAPHDBParameterMetadataField(type_code=82, scale=2),
                  SAPHDBParameterMetadataField(type_code=64)]
        rows = [[Decimal("123.45"), Decimal("-123.45"), time(12, 34, 56)],
                [None, None, None]]
        body = b"\x51" + (12345).to_bytes(8, "little", signed=True)
        body += b"\x52" + (-12345).to_bytes(12, "little", signed=True)
        body += b"\x40" + struct.pack("<i", 45297) + b"\xd1\xd2\xb0"
        part = SAPHDBPart.from_parameter_rows(fields, rows)
        self.assertEqual(bytes(part.buffer[0]), body)
        self.assertEqual(_wire_part(32, 2, body).decode_parameters(fields), rows)

        result_fields = [SAPHDBResultMetadataField(type_code=81, scale=2),
                         SAPHDBResultMetadataField(type_code=82, scale=2),
                         SAPHDBResultMetadataField(type_code=64)]
        result_body = b"\x01" + (12345).to_bytes(8, "little", signed=True)
        result_body += b"\x01" + (-12345).to_bytes(12, "little", signed=True)
        result_body += struct.pack("<i", 45297) + b"\x00\x00" + struct.pack("<i", 86402)
        self.assertEqual(_wire_part(5, 2, result_body).decode_resultset(result_fields), rows)

    def test_fixed16_width_and_decimal_scale(self):
        from decimal import Decimal

        fields = [SAPHDBParameterMetadataField(type_code=76, scale=4)]
        value = Decimal("123456789012345678901234.5678")
        part = SAPHDBPart.from_parameter_rows(fields, [[value]])
        self.assertEqual(_wire_part(32, 1, bytes(part.buffer[0])).decode_parameters(fields),
                         [[value]])
        with self.assertRaises(ValueError):
            SAPHDBPart.from_parameter_rows(fields, [[Decimal("1.00001")]])
        with self.assertRaises(ValueError):
            SAPHDBPart.from_parameter_rows(fields, [[10**40]])

    def test_result_rows_decode_lob_descriptor(self):
        descriptor_body = struct.pack("<BBhqqQi", 0, 6, 0, 3, 3, 7, 3) + b"abc"
        row = _wire_part(5, 1, descriptor_body).decode_resultset(
            [SAPHDBResultMetadataField(type_code=26)])[0]
        self.assertEqual((row[0].locator_id, row[0].data), (7, b"abc"))

    def test_result_rows_reject_unknown_type_and_trailing_data(self):
        with self.assertRaises(NotImplementedError):
            _wire_part(5, 1, b"\x00").decode_resultset(
                [SAPHDBResultMetadataField(type_code=74)])
        with self.assertRaises(ValueError):
            _wire_part(5, 1, b"\x01" + struct.pack("<i", 17) + b"x").decode_resultset(
                [SAPHDBResultMetadataField(type_code=3)])


class SAPHDBServerTestHandler(BaseRequestHandler):
    """Basic SAP HDB server that performs initialization."""

    def handle(self):
        self.request.recv(14)
        self.request.send(b"\x00" * 8)


@pytest.mark.integration
class PySAPHDBConnectionTest(unittest.TestCase):

    test_port = 30017
    test_address = "127.0.0.1"

    def start_server(self, address, port, handler_cls):
        self.server = ThreadingTCPServer((address, port),
                                         handler_cls,
                                         bind_and_activate=False)
        self.server.allow_reuse_address = True
        self.server.server_bind()
        self.server.server_activate()
        self.server_thread = Thread(target=self.server.serve_forever)
        self.server_thread.daemon = True
        self.server_thread.start()

    def stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.server_thread.join(1)

    def test_saphdbconnection_initialize(self):
        """Test HDB Connection initialize"""
        self.start_server(self.test_address, self.test_port, SAPHDBServerTestHandler)

        client = SAPHDBConnection(self.test_address, self.test_port)
        client.connect()
        client.initialize()

        self.stop_server()


class _FakeInputSocket(object):
    def __init__(self, responses):
        self.responses = list(responses)

    def recv(self, size):
        return self.responses.pop(0)


class _FakeStreamSocket(object):
    def __init__(self, responses):
        self.ins = _FakeInputSocket(responses)


class PySAPHDBPython3Test(unittest.TestCase):

    def test_initialize_handles_fragmented_and_short_replies(self):
        reply = bytes(SAPHDBInitializationReply(product_major=2, protocol_major=4))

        class Stream(_FakeStreamSocket):
            def send(self, packet):
                self.sent = packet

        connection = SAPHDBConnection("127.0.0.1", 30015)
        connection._stream_socket = Stream([reply[:3], reply[3:]])
        connection.initialize()
        self.assertEqual((connection.product_version, connection.protocol_version), (2, 4))

        connection = SAPHDBConnection("127.0.0.1", 30015)
        connection._stream_socket = Stream([reply[:3], b""])
        with self.assertRaises(SAPHDBConnectionError):
            connection.initialize()

    def test_lz4_block_literals_matches_and_invalid_lengths(self):
        self.assertEqual(decompress_block(bytes.fromhex("5068656c6c6f"), 5), b"hello")
        self.assertEqual(decompress_block(bytes.fromhex("394142430300504243414243"), 21),
                         b"ABCABCABCABCABCABCABC")
        for value in (b"", b"x" * 10000, bytes(range(256)) * 400,
                      Random(0).randbytes(70000)):
            self.assertEqual(decompress_block(compress_block(value), len(value)), value)
        for value, size in ((b"", 0), (b"\x40a", 4), (b"\x00\x00\x00", 4),
                            (b"\x10a\x01\x00", 4), (b"\x00", 1)):
            with self.assertRaises(LZ4BlockError):
                decompress_block(value, size)

    def test_compressed_packet_round_trip_and_size_guards(self):
        command = b"SELECT 1 FROM DUMMY /*" + b"x" * 12000 + b"*/"
        packet = SAPHDB(packetoptions=2, segments=[SAPHDBSegment(
            messagetype=2, parts=[SAPHDBPart(partkind=3,
                buffer=SAPHDBPartCommand(command=command))])])
        wire = bytes(packet)
        self.assertEqual(struct.unpack_from("<I", wire, 12)[0], len(wire) - 32)
        self.assertEqual(struct.unpack_from("<I", wire, 24)[0], len(bytes(SAPHDB(
            packetoptions=0, segments=packet.segments))) - 32)
        self.assertLess(len(wire), len(command))
        parsed = SAPHDB(wire)
        self.assertEqual(parsed.packetoptions, 2)
        self.assertEqual(parsed.segments[0].parts[0].buffer[0].fields["command"], command)
        self.assertEqual(bytes(parsed), wire)
        parsed.segments[0].parts[0].buffer[0].setfieldval("command", b"y" * len(command))
        self.assertEqual(SAPHDB(bytes(parsed)).segments[0].parts[0].buffer[0].fields["command"],
                         b"y" * len(command))
        multi = SAPHDB(packetoptions=2, segments=[
            SAPHDBSegment(segmentkind=2, segmentno=1, parts=[SAPHDBPart(
                partkind=12, argumentcount=1, buffer=Raw(struct.pack("<i", 1)))]),
            SAPHDBSegment(segmentkind=2, segmentno=2, parts=[SAPHDBPart(
                partkind=12, argumentcount=1, buffer=Raw(struct.pack("<i", 2)))])])
        self.assertEqual([segment.segmentno for segment in SAPHDB(bytes(multi)).segments], [1, 2])
        for position, value in ((24, SAPHDB.MAX_DECOMPRESSED_VARPART + 1),
                                (24, 23)):
            malformed = bytearray(wire)
            struct.pack_into("<I", malformed, position, value)
            with self.assertRaises(LZ4BlockError):
                SAPHDB(bytes(malformed))
        with self.assertRaises(LZ4BlockError):
            SAPHDB(wire[:-1])

    def test_compressed_packet_recv_handles_fragmented_reads(self):
        packet = SAPHDB(packetoptions=2, segments=[SAPHDBSegment(
            messagetype=2, parts=[SAPHDBPart(partkind=3,
                buffer=SAPHDBPartCommand(command=b"x" * 12000))])])
        wire = bytes(packet)
        connection = SAPHDBConnection("127.0.0.1", 30015)
        connection._stream_socket = _FakeStreamSocket(
            [wire[:7], wire[7:32], wire[32:50], wire[50:]])
        self.assertEqual(connection.recv().segments[0].parts[0].buffer[0].fields["command"],
                         b"x" * 12000)

    def test_connect_compression_option_and_large_send(self):
        class Auth:
            def authenticate(self, connection):
                return SAPHDBPart(partkind=33)

            def process_connect_response(self, response, connection):
                pass

        class Stream:
            def send(self, packet):
                self.sent = packet

        connection = SAPHDBConnection("127.0.0.1", 30015,
                                      auth_method=Auth(), compression=True)
        connection._stream_socket = Stream()
        reply = SAPHDB(segments=[SAPHDBSegment(segmentkind=2, parts=[SAPHDBPart(
            partkind=42, argumentcount=1,
            buffer=SAPHDBPartConnectOptions(key=49, type=3, value=0x300))])])
        requests = []

        def exchange(request):
            requests.append(request)
            return reply

        connection.sr = exchange
        connection.authenticate()
        self.assertEqual(requests[0].segments[0].parts[-1].buffer[0].value, 0x300)
        self.assertTrue(connection._compression_enabled)
        large = SAPHDB(segments=[SAPHDBSegment(messagetype=2, parts=[SAPHDBPart(
            partkind=3, buffer=SAPHDBPartCommand(command=b"x" * 12000))])])
        connection.send(large)
        self.assertEqual(connection._stream_socket.sent.packetoptions, 2)

    def test_saphdb_recv_accepts_zero_length_varpart(self):
        header = bytes(SAPHDB(varpartlength=0, noofsegm=0, segments=[]))
        connection = SAPHDBConnection("127.0.0.1", 30015)
        connection._stream_socket = _FakeStreamSocket([header])

        packet = connection.recv()

        self.assertEqual(packet.varpartlength, 0)
        self.assertEqual(packet.noofsegm, 0)

    def test_session_cookie_auth_request_accepts_byte_cookie(self):
        connection = SAPHDBConnection("127.0.0.1", 30015,
                                      pid="123", hostname="hana-client")
        auth_method = SAPHDBAuthSessionCookieMethod("SYSTEM", b"cookie-")

        request = auth_method.craft_authentication_request(connection=connection)
        auth_part = request.segments[0].parts[1].buffer[0]

        self.assertEqual(auth_part.auth_fields[2].value, b"cookie-123@hana-client")

    def test_gss_connect_response_accepts_byte_session_cookie_marker(self):
        gss_cookie = SAPHDBPartAuthentication(auth_fields=[
            SAPHDBPartAuthenticationField(value=b"1.2.840.113554.1.2.2"),
            SAPHDBPartAuthenticationField(value=b"\x07"),
            SAPHDBPartAuthenticationField(value=b"session-cookie"),
        ])
        auth_payload = SAPHDBPartAuthentication(auth_fields=[
            SAPHDBPartAuthenticationField(value=b"GSS"),
            SAPHDBPartAuthenticationField(value=bytes(gss_cookie)),
        ])
        connect_response = SAPHDB(segments=[SAPHDBSegment(segmentkind=2, parts=[
            SAPHDBPart(partkind=33, argumentcount=1, buffer=auth_payload),
        ])])

        auth_method = SAPHDBAuthGSSMethod("SYSTEM")
        auth_method.process_connect_response(connect_response)

        self.assertEqual(auth_method.session_cookie, b"session-cookie")


def suite():
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    suite.addTest(loader.loadTestsFromTestCase(PySAPHDBConnectionTest))
    suite.addTest(loader.loadTestsFromTestCase(PySAPHDBPython3Test))
    suite.addTest(loader.loadTestsFromTestCase(PySAPHDBPartTest))
    return suite


if __name__ == "__main__":
    test_runner = unittest.TextTestRunner(verbosity=2, resultclass=unittest.TextTestResult)
    result = test_runner.run(suite())
    sys.exit(not result.wasSuccessful())
