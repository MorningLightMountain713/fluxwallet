"""Tests for Block parsing using real serialized block data."""

from __future__ import annotations

import pickle
from pathlib import Path

import pytest

from fluxwallet.blocks import Block

TESTS_DIR = Path(__file__).resolve().parent.parent


def _load_raw_block(name: str) -> bytes:
    return pickle.loads((TESTS_DIR / name).read_bytes())


# ---------------------------------------------------------------------------
# Block 250000
# ---------------------------------------------------------------------------


class TestBlock250000:
    @pytest.fixture()
    def raw(self) -> bytes:
        return _load_raw_block("block250000.pickle")

    @pytest.fixture()
    def block(self, raw: bytes) -> Block:
        return Block.parse(raw, height=250000, parse_transactions=False)

    def test_block_hash(self, block: Block):
        expected = "000000000000003887df1f29024b06fc2200b55f8af8f35453d7be294df2d214"
        assert block.block_hash.hex() == expected

    def test_block_hash_is_valid_hex(self, block: Block):
        hex_str = block.block_hash.hex()
        assert len(hex_str) == 64
        int(hex_str, 16)  # should not raise

    def test_height(self, block: Block):
        assert block.height == 250000

    def test_version(self, block: Block):
        assert block.version_int == 2

    def test_prev_block(self, block: Block):
        expected = "0000000000000009c2e82d884ec07b4aafb64ca3ef83baca2b6b0b5eb72c8f02"
        assert block.prev_block.hex() == expected

    def test_merkle_root(self, block: Block):
        expected = "16ec1eafaca8ca59d182cbf94f29b50b06ac4207b883f380b9bf547fe8fed723"
        assert block.merkle_root.hex() == expected

    def test_timestamp(self, block: Block):
        assert block.time == 1375533383

    def test_bits(self, block: Block):
        assert block.bits_int == 426957810

    def test_nonce(self, block: Block):
        assert block.nonce_int == 9533025

    def test_tx_count(self, block: Block):
        assert block.tx_count == 156

    def test_no_transactions_when_not_parsed(self, block: Block):
        assert len(block.transactions) == 0

    def test_size(self, block: Block):
        assert block.size == 95451

    def test_target_is_positive(self, block: Block):
        assert block.target > 0

    def test_difficulty_is_positive(self, block: Block):
        assert block.difficulty > 0

    def test_as_dict_keys(self, block: Block):
        d = block.as_dict()
        for key in (
            "block_hash",
            "height",
            "version",
            "prev_block",
            "merkle_root",
            "timestamp",
            "bits",
            "nonce",
            "tx_count",
            "transactions",
        ):
            assert key in d


# ---------------------------------------------------------------------------
# Block 330000
# ---------------------------------------------------------------------------


class TestBlock330000:
    @pytest.fixture()
    def raw(self) -> bytes:
        return _load_raw_block("block330000.pickle")

    @pytest.fixture()
    def block(self, raw: bytes) -> Block:
        return Block.parse(raw, height=330000, parse_transactions=False)

    def test_block_hash(self, block: Block):
        expected = "00000000000000000faabab19f17c0178c754dbed023e6c871dcaf74159c5f02"
        assert block.block_hash.hex() == expected

    def test_height(self, block: Block):
        assert block.height == 330000

    def test_tx_count(self, block: Block):
        assert block.tx_count == 81

    def test_size(self, block: Block):
        assert block.size == 100346

    def test_proof_of_work(self, block: Block):
        assert block.check_proof_of_work()


# ---------------------------------------------------------------------------
# parse_transactions flag
# ---------------------------------------------------------------------------


class TestParseTransactions:
    @pytest.fixture()
    def raw(self) -> bytes:
        return _load_raw_block("block250000.pickle")

    def test_parse_transactions_false_has_no_txs(self, raw: bytes):
        block = Block.parse(raw, height=250000, parse_transactions=False)
        assert len(block.transactions) == 0
        assert block.tx_count == 156

    def test_parse_transactions_dict(self, raw: bytes):
        """parse_transactions_dict returns dicts without going through FluxTransaction (which rejects pre-Overwinter
        version-1 txs)."""
        block = Block.parse(raw, height=250000, parse_transactions=False)
        tx_dicts = block.parse_transactions_dict()
        assert len(tx_dicts) > 0
        first = tx_dicts[0]
        assert "inputs" in first
        assert "outputs" in first
        assert "txid" in first

    def test_parse_transactions_dict_coinbase(self, raw: bytes):
        block = Block.parse(raw, height=250000, parse_transactions=False)
        tx_dicts = block.parse_transactions_dict()
        assert tx_dicts[0]["coinbase"] is True

    def test_txs_data_available_after_header_parse(self, raw: bytes):
        block = Block.parse(raw, height=250000, parse_transactions=False)
        assert block.txs_data is not None


# ---------------------------------------------------------------------------
# Serialization round-trip
# ---------------------------------------------------------------------------


class TestSerialize:
    def test_serialize_without_transactions_raises(self):
        raw = _load_raw_block("block250000.pickle")
        block = Block.parse(raw, height=250000, parse_transactions=False)
        with pytest.raises(ValueError, match="incorrect number of transactions"):
            block.serialize()

    def test_header_bytes_deterministic(self):
        """Parsing the same raw bytes twice yields identical header fields."""
        raw = _load_raw_block("block250000.pickle")
        b1 = Block.parse(raw, height=250000, parse_transactions=False)
        b2 = Block.parse(raw, height=250000, parse_transactions=False)
        assert b1.block_hash == b2.block_hash
        assert b1.version == b2.version
        assert b1.prev_block == b2.prev_block
        assert b1.merkle_root == b2.merkle_root
        assert b1.time == b2.time
        assert b1.bits == b2.bits
        assert b1.nonce == b2.nonce


# ---------------------------------------------------------------------------
# Block hash verification
# ---------------------------------------------------------------------------


class TestBlockHashVerification:
    def test_wrong_hash_raises(self):
        raw = _load_raw_block("block250000.pickle")
        wrong_hash = b"\x00" * 32
        with pytest.raises(ValueError, match="does not correspond"):
            Block.parse(raw, block_hash=wrong_hash, parse_transactions=False)
