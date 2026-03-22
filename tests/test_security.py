# -*- coding: utf-8 -*-
#
#    fluxwallet - Security hardening tests
#

import unittest

import pytest
import pytest_asyncio

from fluxwallet.config.secp256k1 import secp256k1_n, secp256k1_p
from fluxwallet.db import Db, _encryption
from fluxwallet.flux_transaction import (
    MAX_MONEY,
    SAPLING_TX_VERSION,
    TX_EXPIRY_HEIGHT_THRESHOLD,
    SaplingTx,
)
from fluxwallet.keys import BKeyError, Key
from fluxwallet.scripts import Stack, decode_num, encode_num
from fluxwallet.services.runonflux import FluxClient, _validate_address, _validate_utxo
from fluxwallet.transactions import Output, TransactionError
from fluxwallet.values import Value

DB_URI = "sqlite+aiosqlite://"


class TestKeyBoundaries(unittest.TestCase):
    def test_private_key_zero_rejected(self):
        with self.assertRaises(BKeyError):
            Key(0)

    def test_private_key_curve_order_rejected(self):
        with self.assertRaises(BKeyError):
            Key(secp256k1_n)

    def test_private_key_above_curve_order_rejected(self):
        with self.assertRaises(BKeyError):
            Key(secp256k1_n + 1)

    def test_private_key_one_accepted(self):
        k = Key(1)
        self.assertIsNotNone(k.public_hex)
        self.assertTrue(k.is_private)

    def test_private_key_max_valid(self):
        k = Key(secp256k1_n - 1)
        self.assertIsNotNone(k.public_hex)
        self.assertTrue(k.is_private)

    def test_ec_point_decompression(self):
        k = Key(compressed=True)
        compressed_hex = k.public_compressed_hex
        self.assertTrue(compressed_hex.startswith("02") or compressed_hex.startswith("03"))
        uncompressed_hex = k.public_uncompressed_hex
        self.assertTrue(uncompressed_hex.startswith("04"))
        self.assertEqual(len(uncompressed_hex), 130)
        # x coordinate must match between compressed and uncompressed forms
        self.assertEqual(compressed_hex[2:66], uncompressed_hex[2:66])
        # Verify y^2 = x^3 + 7 (mod p) for the decompressed point
        x = int(uncompressed_hex[2:66], 16)
        y = int(uncompressed_hex[66:130], 16)
        lhs = pow(y, 2, secp256k1_p)
        rhs = (pow(x, 3, secp256k1_p) + 7) % secp256k1_p
        self.assertEqual(lhs, rhs)


class TestScriptOpcodeOrder(unittest.TestCase):
    def test_op_sub_correct_order(self):
        s = Stack.from_ints([10, 3])
        s.op_sub()
        result = decode_num(s[-1])
        self.assertEqual(result, 7)

    def test_op_numlessthan_correct_order(self):
        s = Stack.from_ints([1, 5])
        s.op_numlessthan()
        self.assertEqual(s[-1], b"\1")

    def test_op_numgreaterthan_correct_order(self):
        s = Stack.from_ints([5, 1])
        s.op_numgreaterthan()
        self.assertEqual(s[-1], b"\1")

    def test_op_checksequenceverify_raises(self):
        s = Stack([b"\1"])
        with self.assertRaises(NotImplementedError):
            s.op_checksequenceverify(sequence=1, version=2)


class TestTransactionValueValidation(unittest.TestCase):
    def test_output_rejects_negative_value(self):
        with self.assertRaises(TransactionError):
            Output(value=-1, address="t1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU", network="flux")

    def test_sapling_tx_rejects_overflow_valuebalance(self):
        with self.assertRaises(ValueError):
            SaplingTx(
                version=SAPLING_TX_VERSION,
                valuebalance=MAX_MONEY + 1,
            )

    def test_sapling_tx_rejects_overflow_expiry(self):
        with self.assertRaises(ValueError):
            SaplingTx(
                version=SAPLING_TX_VERSION,
                nExpiryHeight=TX_EXPIRY_HEIGHT_THRESHOLD,
            )

    def test_sapling_tx_valid_params(self):
        tx = SaplingTx(
            version=SAPLING_TX_VERSION,
            nExpiryHeight=TX_EXPIRY_HEIGHT_THRESHOLD - 1,
            valuebalance=0,
        )
        self.assertEqual(tx.nVersion, SAPLING_TX_VERSION)
        self.assertEqual(tx.nExpiryHeight, TX_EXPIRY_HEIGHT_THRESHOLD - 1)
        self.assertEqual(tx.valueBalance, 0)


class TestFluxClientSecurity:
    @pytest.mark.asyncio
    async def test_client_rejects_http_url(self):
        with pytest.raises(ValueError):
            FluxClient("flux", "http://explorer.runonflux.io", denominator=100000000)

    @pytest.mark.asyncio
    async def test_client_rejects_malicious_address(self):
        with pytest.raises(ValueError):
            _validate_address("../../../etc/passwd")

    @pytest.mark.asyncio
    async def test_validate_utxo_rejects_negative_value(self):
        result = _validate_utxo({"txid": "aa" * 32, "vout": 0, "satoshis": -1})
        assert result is False

    @pytest.mark.asyncio
    async def test_validate_utxo_rejects_oversized_value(self):
        result = _validate_utxo({"txid": "aa" * 32, "vout": 0, "satoshis": MAX_MONEY + 1})
        assert result is False

    @pytest.mark.asyncio
    async def test_validate_utxo_rejects_invalid_txid(self):
        assert _validate_utxo({"txid": "short", "vout": 0, "satoshis": 1000}) is False
        assert _validate_utxo({"txid": "zz" * 32, "vout": 0, "satoshis": 1000}) is False


class TestEncryptionContextVars:
    @pytest_asyncio.fixture(autouse=True)
    async def setup_db(self):
        await Db.close_all()
        await Db.start(db_uri=DB_URI)
        yield
        await Db.close_all()

    @pytest.mark.asyncio
    async def test_encryption_state_isolated(self):
        test_key = b"0123456789abcdef0123456789abcdef"
        _encryption.activate(test_key, "test://isolation")
        assert _encryption.key == test_key
        _encryption.reset()

    @pytest.mark.asyncio
    async def test_password_too_short_rejected(self):
        db = Db(db_uri=DB_URI)
        with pytest.raises(ValueError):
            await db.encrypt_with_password("short")


class TestValuePrecision(unittest.TestCase):
    def test_value_no_float_error(self):
        result = Value("0.1", network="flux") + Value("0.2", network="flux")
        expected = Value("0.3", network="flux")
        self.assertEqual(result, expected)

    def test_value_from_satoshi_round_trip(self):
        v = Value.from_satoshi(12345, network="flux")
        self.assertEqual(v.value_sat, 12345)
