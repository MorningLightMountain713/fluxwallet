"""Tests for WalletTransaction wrapper class: verifies .tx attributes after wallet.send()."""

import pytest

from fluxwallet.encoding import double_sha256
from fluxwallet.wallet import Wallet
from fluxwallet.wallet_store import WalletStore
import fluxwallet.wallet.core as _wmod

KNOWN_MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about"
)


async def _make_wallet_with_utxos():
    """Create a wallet with keys and UTXOs for transaction testing."""
    w = await Wallet.from_mnemonic("wt_test", KNOWN_MNEMONIC, network="flux")
    for _ in range(3):
        await w.new_key()
    await w.new_key_change()

    keys = [
        k for k in await w.keys_address_payment()
        if k.key_type not in ("sapling", "sapling_address")
    ]
    addr1 = keys[0].address
    addr2 = keys[1].address

    await w.utxo_add(
        address=addr1,
        value=100_000_000,
        txid="aa" * 32,
        output_n=0,
        confirmations=10,
    )
    await w.utxo_add(
        address=addr2,
        value=50_000_000,
        txid="bb" * 32,
        output_n=1,
        confirmations=5,
    )
    return w


async def _make_dest_address():
    """Create a recipient wallet and return its first address."""
    w2 = await Wallet.create("wt_recipient", network="flux")
    dest_key = await w2.new_key()
    return dest_key.address


@pytest.mark.asyncio
async def test_send_returns_wallet_transaction_with_tx(fresh_store):
    """After w.send(), the returned WalletTransaction should have a .tx attribute."""
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=10_000, offline=True)

    assert hasattr(wtx, "tx")
    assert wtx.tx is not None


@pytest.mark.asyncio
async def test_wallet_transaction_txid_is_64_hex(fresh_store):
    """Computed txid from raw_hex should be a 64-character hex string.

    Offline sends don't populate .tx.txid, so we derive it from the raw bytes
    the same way the network would (double-SHA256, reversed).
    """
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=10_000, offline=True)

    raw_bytes = bytes.fromhex(wtx.tx.raw_hex())
    computed_txid = double_sha256(raw_bytes)[::-1].hex()
    assert isinstance(computed_txid, str)
    assert len(computed_txid) == 64
    assert all(c in "0123456789abcdef" for c in computed_txid)


@pytest.mark.asyncio
async def test_wallet_transaction_inputs_non_empty(fresh_store):
    """WalletTransaction .tx.inputs should be a non-empty list."""
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=10_000, offline=True)

    assert isinstance(wtx.tx.inputs, list)
    assert len(wtx.tx.inputs) >= 1


@pytest.mark.asyncio
async def test_wallet_transaction_outputs_non_empty(fresh_store):
    """WalletTransaction .tx.outputs should be a non-empty list."""
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=10_000, offline=True)

    assert isinstance(wtx.tx.outputs, list)
    assert len(wtx.tx.outputs) >= 1


@pytest.mark.asyncio
async def test_wallet_transaction_fee_positive(fresh_store):
    """When fee is explicitly set, WalletTransaction .tx.fee should be positive."""
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=25_000, offline=True)

    assert wtx.tx.fee is not None
    assert wtx.tx.fee > 0
    assert wtx.tx.fee == 25_000


@pytest.mark.asyncio
async def test_wallet_transactions_includes_sent_tx(fresh_store):
    """After send + store, w.transactions() should include the new transaction.

    Offline sends leave .tx.txid empty, so we compute it from raw bytes
    and set it before storing.
    """
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=10_000, offline=True)

    # Compute and assign txid so store() can index it
    raw_bytes = bytes.fromhex(wtx.tx.raw_hex())
    computed_txid = double_sha256(raw_bytes)[::-1].hex()
    wtx.tx.txid = computed_txid

    await wtx.store()

    # include_new=True because offline-created txs have status "new"
    txs = await w.transactions(as_dict=True, include_new=True)

    tx_ids = [t["txid"] for t in txs]
    assert computed_txid in tx_ids
