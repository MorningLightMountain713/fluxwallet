#
#    fluxwallet - Python Cryptocurrency Library
#    Unit Tests for Key, Encoding and Mnemonic Class
#    © 2016 - 2021 January - 1200 Web Development <http://1200wd.com/>
#
#    This program is free software: you can redistribute it and/or modify
#    it under the terms of the GNU Affero General Public License as
#    published by the Free Software Foundation, either version 3 of the
#    License, or (at your option) any later version.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU Affero General Public License for more details.
#
#    You should have received a copy of the GNU Affero General Public License
#    along with this program.  If not, see <http://www.gnu.org/licenses/>.
#

import unittest

from fluxwallet.config.opcodes import op
from fluxwallet.encoding import (
    EncodingError,
    Quantity,
    addr_base58_to_pubkeyhash,
    addr_to_pubkeyhash,
    change_base,
    convert_der_sig,
    der_encode_sig,
    int_to_varbyteint,
    normalize_string,
    pubkeyhash_to_addr,
    pubkeyhash_to_addr_base58,
    to_bytes,
    to_hexstring,
    varbyteint_to_int,
    varstr,
)


class TestEncodingMethodsChangeBase(unittest.TestCase):
    def test_change_base_hex_bit(self):
        self.assertEqual("11110001", change_base("F1", 16, 2))

    def test_change_base_hex_bit_lowercase(self):
        self.assertEqual("10100011", change_base("a3", 16, 2))

    def test_change_base_bit_hex(self):
        self.assertEqual("f1", change_base("11110001", 2, 16))

    def test_change_base_hex_dec(self):
        self.assertEqual(61441, change_base("f001", 16, 10))

    def test_change_base_dec_hex(self):
        self.assertEqual("f001", change_base("61441", 10, 16, 4))

    def test_change_base_b58_dec(self):
        self.assertEqual(
            5283658277747592673868818217239156372404875337009783985623,
            change_base("1LeNnaRtV52nNtZXvtw6PaGKpk46hU1Xmx", 58, 10),
        )

    def test_change_base_b58_bin(self):
        self.assertEqual(
            b"\x00\xd7{\xf7b\x8c\x19\xe6\x99\x01\r)xz)\xaf\xcf\x8e\x92\xadZ\x05=U\xd7",
            change_base("1LeNnaRtV52nNtZXvtw6PaGKpk46hU1Xmx", 58, 256),
        )

    def test_change_base_b58_hex(self):
        self.assertEqual(
            "00D77BF7628C19E699010D29787A29AFCF8E92AD5A053D55D7",
            change_base("1LeNnaRtV52nNtZXvtw6PaGKpk46hU1Xmx", 58, 16).upper(),
        )

    def test_change_base_dec_b58(self):
        self.assertEqual(
            "LeNnaRtV52nNtZXvtw6PaGKpk46hU1Xmx",
            change_base("5283658277747592673868818217239156372404875337009783985623", 10, 58, 33),
        )

    def test_change_base_padding(self):
        self.assertEqual("0011", change_base(3, 10, 2, 4))

    def test_change_base_bin_b58(self):
        self.assertEqual(
            "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM",
            change_base("\x00\x01\tfw`\x06\x95=UgC\x9e^9\xf8j\r';\xee\xd6\x19g\xf6", 256, 58),
        )

    def test_change_base_hex_bin(self):
        self.assertEqual(
            b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f",
            change_base("000102030405060708090a0b0c0d0e0f", 16, 256),
        )

    def test_change_base32_base3(self):
        self.assertEqual(
            ",   . .. ., .   ,. .,  ,. .., . ,..  .,. ,..,, . . .,.,..  ,...,, ,, .,.,,,.,,,...  . , .,,,"
            ". ...,, .,.,.  ,,..,,,,.",
            change_base("Oh what a fun we have !", 256, 3),
        )

    # Tests for bug with leading zero's
    def test_change_base_leading_zeros(self):
        self.assertEqual(b"\x00\x00\x03", change_base("000003", 16, 256))

    def test_change_base_leading_zeros2(self):
        self.assertEqual("1L", change_base("0013", 16, 58))

    # def test_change_base_leading_zeros3(self):  # Incorrect  hex...
    #     self.assertEqual('1L', change_base('013', 16, 58))

    def test_change_base_leading_zeros4(self):
        self.assertEqual(b"\x04G\x81", change_base("044781", 16, 256))

    def test_change_base_leading_zeros_binascii(self):
        y = 251863285056225027460663457133976813779860093019161001622713253221998044380
        self.assertEqual(64, len(change_base(y, 10, 16, 64)))

    def test_change_base_zero_int(self):
        self.assertEqual(0, change_base(b"\0", 256, 10))

    def test_change_base_encodings_bytes(self):
        self.assertEqual(
            "4c52127a72fb42b82439ab18697dcfcfb96ac63ba8209833b2e29f2302b8993f45e743412d65c7a571da70259d4"
            "f6795e98af20e6e57603314a662a49c198199",
            change_base(
                b"LR\x12zr\xfbB\xb8$9\xab\x18i}\xcf\xcf\xb9j\xc6;\xa8 \x983\xb2\xe2\x9f#\x02\xb8"
                b"\x99?E\xe7CA-e\xc7\xa5q\xdap%\x9dOg\x95\xe9\x8a\xf2\x0enW`3\x14\xa6b\xa4\x9c"
                b"\x19\x81\x99",
                256,
                16,
            ),
        )

    def test_change_base_encodings_utf8(self):
        self.assertEqual(
            "e782ba20e5ae8b20e69ab420e6b2bb20e4bcaf20e58f8a20e7819820e586b620e5bf9920e9808320e6b99820e8"
            "898720e4be8b20e8ae9320e5bfa0",
            change_base("為 宋 暴 治 伯 及 灘 冶 忙 逃 湘 艇 例 讓 忠", 256, 16),
        )

    def test_change_base_list(self):
        self.assertEqual("00124c", change_base([b"\0", b"\x12", b"L"], 256, 16, 6))

    def test_change_base_bytes_as_string(self):
        s = "\xc8\xe9\t\x96\xc7\xc6\x08\x0e\xe0b\x84`\x0chN\xd9\x04\xd1L\\"
        self.assertEqual("c8e90996c7c6080ee06284600c684ed904d14c5c", change_base(s, 256, 16))

    def test_change_base_decimal_input_lenght_exception(self):
        self.assertRaisesRegex(
            EncodingError,
            "For a decimal input a minimum output length is required",
            change_base,
            100,
            10,
            2,
        )

    def test_encoding_exceptions(self):
        self.assertRaisesRegex(EncodingError, "Unknown input format {}", change_base, {}, 4, 2)
        self.assertRaisesRegex(
            EncodingError,
            "Byteint must be a list or defined as bytes",
            varbyteint_to_int,
            "fd1027",
        )
        self.assertRaisesRegex(EncodingError, "Input must be a number type", int_to_varbyteint, "1000")
        self.assertRaisesRegex(TypeError, "normalize.*argument.*must be str", normalize_string, 100)
        self.assertRaisesRegex(
            EncodingError,
            "Encoding base32 not supported",
            pubkeyhash_to_addr,
            "123",
            encoding="base32",
        )


class TestEncodingMethodsAddressConversion(unittest.TestCase):
    def test_address_to_pkh_conversion_1(self):
        self.assertEqual(
            "cc194d0157dc8c2effb4aaff25a1bbd88a4a29a8",
            addr_to_pubkeyhash("1KcBA4i4Qqu1oRjobyWU3R5UXUorLQ3jUg", True),
        )

    def test_address_to_pkh_conversion_2(self):
        self.assertEqual("00" * 20, addr_to_pubkeyhash("1111111111111111111114oLvT2", True))

    def test_address_to_pkh_conversion_3(self):
        self.assertEqual(
            b"\xff" * 20,
            addr_to_pubkeyhash("1QLbz7JHiBTspS962RLKV8GndWFwi5j6Qr", False),
        )

    def test_pkh_to_addr_conversion_1(self):
        self.assertEqual(
            "1LkthjzqGyhAWAmA9Dgbyp9pNMBXQj9ZZ3",
            pubkeyhash_to_addr("d8b76f6dd0e8d17cd34c3703ad5a120ba83ff857"),
        )

    def test_pkh_to_addr_conversion_2(self):
        self.assertEqual("1111111111111111111114oLvT2", pubkeyhash_to_addr("00" * 20))

    def test_address_base58_zero_prefixes(self):
        self.assertEqual(
            pubkeyhash_to_addr_base58("00003acd8f60b766e48e9db32093b419c21de7e9"),
            "111GxfgFVyDW3zcFpUF1upSZoL7GCRiLk",
        )
        self.assertEqual(
            change_base("000000003acd8f60b766e48e9db32093b419c21de7e9b35f7e0d", 16, 58),
            "1111GxfgFVyDW3zcFpUF1upSZoL7GCRiLk",
        )
        self.assertEqual(
            change_base("0000003acd8f60b766e48e9db32093b419c21de7e9b35f7e0d", 16, 58),
            "111GxfgFVyDW3zcFpUF1upSZoL7GCRiLk",
        )
        self.assertEqual(
            change_base("1111GxfgFVyDW3zcFpUF1upSZoL7GCRiLk", 58, 256).hex(),
            "000000003acd8f60b766e48e9db32093b419c21de7e9b35f7e0d",
        )
        self.assertRaisesRegex(
            EncodingError,
            "checksum incorrect",
            addr_base58_to_pubkeyhash,
            "1111GxfgFVyDW3zcFpUF1upSZoL7GCRiLk",
        )


class TestEncodingMethodsStructures(unittest.TestCase):
    def test_varbyteint_to_int_1(self):
        self.assertEqual(100, varbyteint_to_int(b"d")[0])

    def test_varbyteint_to_int_2(self):
        self.assertEqual(254, varbyteint_to_int(b"\xfe\xfe\x00")[0])

    def test_varbyteint_to_int_3(self):
        self.assertEqual(
            18440744073009551600,
            varbyteint_to_int(b"\xff\xf0\xd8\x9f\xf9\x07\xaf\xea\xff")[0],
        )

    def test_int_to_varbyteint_1(self):
        self.assertEqual(b"d", int_to_varbyteint(100))

    def test_int_to_varbyteint_2(self):
        self.assertEqual(b"\xfd\xfd\x00", int_to_varbyteint(253))

    def test_int_to_varbyteint_3(self):
        self.assertEqual(
            b"\xff\xff\xff\xff\xff\xff\xff\xff\xff",
            int_to_varbyteint(18446744073709551615),
        )

    def test_varstr(self):
        self.assertEqual(
            b"\x1eThis string has a length of 30",
            varstr("This string has a length of 30"),
        )

    def test_convert_der_sig(self):
        sig = (
            b"0E\x02!\x00\xe7\x1a\x8d\xd8>y\xfb\xd6/r\xa3\xd0\xd8\xa8\x1f\xdd\xbaS[\xd0\xf0\x88\xfa\x8b\xe1L"
            b"\xd3F\x7f\xe5\x17\xae\x02 _l\xa4\x89LS\xcd\x8em&\xf7\x99uN\xb6\xfc\x0e\x86\xf6\x12\xd6\xdejL|"
            b"\x07\xdcX \xa0\xe5\x18"
        )
        self.assertEqual(
            "e71a8dd83e79fbd62f72a3d0d8a81fddba535bd0f088fa8be14cd3467fe517ae5f6ca4894c53cd8e6d26f"
            "799754eb6fc0e86f612d6de6a4c7c07dc5820a0e518",
            convert_der_sig(sig),
        )

    def test_to_bytes_hex(self):
        self.assertEqual(b"\xde\xad\xbe\xef", to_bytes("deadbeef"))

    def test_to_bytes_nohex(self):
        self.assertEqual(b"deadbeefnohex", to_bytes("deadbeefnohex"))

    def test_to_bytes_nounhexlify(self):
        self.assertEqual(b"deadbeef", to_bytes("deadbeef", unhexlify=False))

    def test_to_bytes_unicode(self):
        self.assertEqual(
            b"\x07\xdcX \xa0\xe5\x18!]!,\xd5\x18\x8a\xe0,V5\xfa\xab",
            to_bytes("07dc5820a0e518215d212cd5188ae02c5635faab"),
        )

    def test_to_bytes_byteshex(self):
        self.assertEqual(
            b"\x07\xdcX \xa0\xe5\x18!]!,\xd5\x18\x8a\xe0,V5\xfa\xab",
            to_bytes(b"07dc5820a0e518215d212cd5188ae02c5635faab"),
        )

    def test_to_hexstring_string(self):
        self.assertEqual("deadbeef", to_hexstring("deadbeef"))

    def test_to_hexstring_bytes(self):
        self.assertEqual("707974686f6e6973636f6f6c", to_hexstring(b"pythoniscool"))

    def test_to_hexstring_bytes2(self):
        self.assertEqual(
            "07dc5820a0e518215d212cd5188ae02c5635faab",
            to_hexstring(b"\x07\xdcX \xa0\xe5\x18!]!,\xd5\x18\x8a\xe0,V5\xfa\xab"),
        )

    def test_to_hexstring_unicode(self):
        self.assertEqual(
            "07dc5820a0e518215d212cd5188ae02c5635faab",
            to_hexstring("07dc5820a0e518215d212cd5188ae02c5635faab"),
        )

    def test_der_encode_sig(self):
        r = 80828100789555555332401870818771238079532314371107341426356071258591122886343
        s = 15674820848044112551623338734376985640551839688984719714434052277382938010325
        der_sig = (
            "3045022100b2b31575f8536b284410d01217f688be3a9faf4ba0ba3a9093f983e40d630"
            "ec7022022a7a25b01403cff0d00b3b853d230f8e96ff832b15d4ccc75203cb65896a2d5"
        )
        self.assertEqual(to_hexstring(der_encode_sig(r, s)), der_sig)


class TestEncodingQuantity(unittest.TestCase):
    def test_quantity_class(self):
        self.assertEqual(
            str(Quantity(121608561109507200000, "H/s", precision=10)),
            "121.6085611095 EH/s",
        )
        self.assertEqual(
            str(Quantity(1 / 121608561109507200000, "ots", precision=10)),
            "8.2231052722 zots",
        )
        self.assertEqual(str(Quantity(0.0000000001, "m", precision=2)), "100.00 pm")
        self.assertEqual(str(Quantity(121608561109507200000000000000000)), "121608561.110 Y")
        self.assertEqual(str(Quantity(1 / 1216085611095072000000000000000)), "0.000 y")
        self.assertEqual(
            str(Quantity(1 / 1216085611095072000000000000000, precision=10)),
            "0.0000008223 y",
        )
        self.assertEqual(str(Quantity(10, "pound", precision=0)), "10 pound")
        self.assertEqual(str(Quantity(0)), "0.000")


class TestEncodingConfig(unittest.TestCase):
    def test_config_opcodes(self):
        self.assertEqual(op.op_checklocktimeverify, 177)


if __name__ == "__main__":
    unittest.main()
