"""Tests for flux_transaction.py: MessageScript and Script.from_bytes OP_RETURN handling."""

import struct

import pytest

from fluxwallet.flux_transaction import (
    MAX_OP_RETURN_DATA,
    OP_RETURN,
    MessageScript,
    Script,
    write_compact_size,
)


class TestMessageScriptString:
    def test_string_message_produces_valid_script(self):
        ms = MessageScript("hello")
        raw = ms.raw()
        assert raw[0] == OP_RETURN
        assert raw[2:] == b"hello"

    def test_empty_string(self):
        ms = MessageScript("")
        raw = ms.raw()
        assert raw[0] == OP_RETURN
        assert len(raw) == 2  # OP_RETURN + 0-length push

    def test_utf8_multibyte(self):
        ms = MessageScript("é")  # é = 2 bytes in UTF-8
        raw = ms.raw()
        assert raw[0] == OP_RETURN
        assert raw[2:] == "é".encode("utf-8")


class TestMessageScriptBytes:
    def test_bytes_message_produces_valid_script(self):
        ms = MessageScript(b"\x03\x00\x00\x00\x01\x00\x00\x02\x41")
        raw = ms.raw()
        assert raw[0] == OP_RETURN
        assert raw[2:] == b"\x03\x00\x00\x00\x01\x00\x00\x02\x41"

    def test_binary_payload_not_valid_utf8(self):
        payload = b"\x03\xff\xfe\x80\x90"
        ms = MessageScript(payload)
        raw = ms.raw()
        assert raw[0] == OP_RETURN
        assert raw[2:] == payload

    def test_empty_bytes(self):
        ms = MessageScript(b"")
        raw = ms.raw()
        assert raw[0] == OP_RETURN

    def test_max_op_return_data(self):
        payload = bytes(range(256))[:MAX_OP_RETURN_DATA]
        ms = MessageScript(payload)
        raw = ms.raw()
        assert raw[0] == OP_RETURN
        assert raw[2:] == payload

    def test_rate_message_format(self):
        timestamp = 1714200000
        price_e4 = 577  # $0.0577
        payload = b"\x03" + struct.pack(">I", timestamp) + struct.pack(">I", price_e4)
        assert len(payload) == 9

        ms = MessageScript(payload)
        raw = ms.raw()
        assert raw[0] == OP_RETURN
        assert raw[2:] == payload

        parsed_type = payload[0]
        parsed_ts = struct.unpack(">I", payload[1:5])[0]
        parsed_price = struct.unpack(">I", payload[5:9])[0]
        assert parsed_type == 0x03
        assert parsed_ts == timestamp
        assert parsed_price == price_e4


class TestScriptFromBytesOpReturn:
    def _encode_op_return(self, data: bytes) -> bytes:
        return bytes([OP_RETURN]) + write_compact_size(len(data)) + data

    def test_parses_text_op_return(self):
        encoded = self._encode_op_return(b"hello world")
        script = Script.from_bytes(encoded)
        assert isinstance(script, MessageScript)
        assert script.raw()[0] == OP_RETURN

    def test_parses_binary_op_return(self):
        payload = b"\x03\xff\xfe\x00\x01\x80\x90\xab\xcd"
        encoded = self._encode_op_return(payload)
        script = Script.from_bytes(encoded)
        assert isinstance(script, MessageScript)
        assert script.raw()[0] == OP_RETURN

    def test_binary_round_trip(self):
        payload = b"\x03" + struct.pack(">I", 1714200000) + struct.pack(">I", 577)
        encoded = self._encode_op_return(payload)
        script = Script.from_bytes(encoded)
        assert isinstance(script, MessageScript)
        re_encoded = bytes(script)
        compact_size = write_compact_size(len(script.raw()))
        assert re_encoded == compact_size + script.raw()
        assert script.raw()[2:] == payload

    def test_bytes_and_string_produce_same_script_for_ascii(self):
        ms_str = MessageScript("hello")
        ms_bytes = MessageScript(b"hello")
        assert ms_str.raw() == ms_bytes.raw()
