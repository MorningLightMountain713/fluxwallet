"""Shielded wallet integration tests.

Covers Sapling key derivation, the commitment Merkle tree, and wallet-level z-address / ShieldedWallet operations.
"""

import pytest

fluxwallet_sapling = pytest.importorskip("fluxwallet_sapling")

from fluxwallet.keys import Mnemonic  # noqa: E402
from fluxwallet.sapling.keys import SaplingSpendingKey  # noqa: E402
from fluxwallet.sapling.tree import SaplingTree  # noqa: E402
from fluxwallet.wallet import Wallet  # noqa: E402

KNOWN_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

SEED = Mnemonic().to_seed(KNOWN_MNEMONIC, "")


# -- Key derivation ----------------------------------------------------------


class TestSaplingKeyDerivation:
    def test_spending_key_from_seed_non_empty(self):
        sk = SaplingSpendingKey.from_seed(SEED)
        assert len(sk.raw_bytes()) > 0

    def test_deterministic_derivation(self):
        sk1 = SaplingSpendingKey.from_seed(SEED)
        sk2 = SaplingSpendingKey.from_seed(SEED)
        assert sk1.raw_bytes() == sk2.raw_bytes()

    def test_full_viewing_key_chain(self):
        sk = SaplingSpendingKey.from_seed(SEED)
        fvk = sk.full_viewing_key()
        assert len(fvk.raw_bytes()) > 0
        ivk = fvk.incoming_viewing_key()
        assert len(ivk.raw_bytes()) > 0

    def test_derive_address_prefix(self):
        sk = SaplingSpendingKey.from_seed(SEED)
        addr = sk.full_viewing_key().derive_address(0)
        assert str(addr).startswith("za1")

    def test_different_diversifiers_different_addresses(self):
        fvk = SaplingSpendingKey.from_seed(SEED).full_viewing_key()
        addr0 = str(fvk.derive_address(0))
        addr1 = str(fvk.derive_address(1))
        assert addr0 != addr1


# -- Sapling tree -------------------------------------------------------------


class TestSaplingTree:
    def test_empty_tree_size_zero(self):
        tree = SaplingTree()
        assert tree.size == 0

    def test_add_commitment_increases_size(self):
        tree = SaplingTree()
        tree.add_commitment(b"\x01" * 32)
        assert tree.size == 1
        tree.add_commitment(b"\x02" * 32)
        assert tree.size == 2

    def test_root_changes_after_add(self):
        tree = SaplingTree()
        root_before = tree.root()
        tree.add_commitment(b"\x01" * 32)
        root_after = tree.root()
        assert root_before != root_after

    def test_serialize_restore_roundtrip(self):
        tree = SaplingTree()
        tree.add_commitment(b"\x01" * 32)
        tree.add_commitment(b"\x02" * 32)
        original_root = tree.root()

        serialized = tree.serialize()
        restored = SaplingTree(serialized)
        assert restored.root() == original_root

    def test_witness_at_valid_position(self):
        tree = SaplingTree()
        tree.add_commitment(b"\x01" * 32)
        tree.add_commitment(b"\x02" * 32)
        witness = tree.witness(0)
        assert isinstance(witness, bytes)
        assert len(witness) > 0


# -- Wallet shielded integration ---------------------------------------------


class TestWalletSapling:
    @pytest.mark.asyncio
    async def test_z_address_prefix(self, fresh_store):
        w = await Wallet.from_mnemonic("sap_zaddr", KNOWN_MNEMONIC, network="flux")
        z = await w.z_address()
        assert isinstance(z, str)
        assert z.startswith("za1")

    @pytest.mark.asyncio
    async def test_open_shielded_balance_zero(self, fresh_store):
        w = await Wallet.from_mnemonic("sap_open", KNOWN_MNEMONIC, network="flux")
        sw = await w.open_shielded(explorer_url="http://localhost:1234")
        assert sw.balance() == 0

    @pytest.mark.asyncio
    async def test_new_sapling_key_generates_address(self, fresh_store):
        w = await Wallet.from_mnemonic("sap_newkey", KNOWN_MNEMONIC, network="flux")
        key = await w.new_sapling_key(change=0)
        assert key.address.startswith("za1")
        assert key.key_type == "sapling_address"
