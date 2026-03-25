"""Global test configuration and shared fixtures."""

import sys

import pytest

from fluxwallet.wallet import Wallet
from fluxwallet.wallet_store import WalletStore
import fluxwallet.wallet.core as _wmod

KNOWN_MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about"
)

KNOWN_MNEMONIC_24 = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon art"
)


@pytest.fixture(autouse=True)
def _restore_stdin(monkeypatch: pytest.MonkeyPatch):
    """Ensure sys.stdin.isatty() returns True during tests."""
    monkeypatch.setattr("sys.stdin", sys.__stdin__)


@pytest.fixture(autouse=True)
def _reset_store():
    """Reset wallet store state between tests."""
    yield
    _wmod._mgr.reset()


@pytest.fixture()
def fresh_store():
    """Provide a clean in-memory WalletStore for each test."""
    _wmod._mgr.reset()
    _wmod._mgr.store = WalletStore()
    _wmod._mgr.password = "test"
    yield _wmod._mgr.store
    _wmod._mgr.reset()


@pytest.fixture()
async def test_wallet(fresh_store):
    """A wallet created from a known mnemonic."""
    w = await Wallet.from_mnemonic("test_wallet", KNOWN_MNEMONIC, network="flux")
    return w


@pytest.fixture()
async def test_wallet_with_keys(test_wallet):
    """A wallet with 3 receive keys and 1 change key."""
    w = test_wallet
    for _ in range(3):
        await w.new_key()
    await w.new_key_change()
    return w


@pytest.fixture()
async def test_wallet_with_utxos(test_wallet_with_keys):
    """A wallet with mock UTXOs for transaction testing."""
    w = test_wallet_with_keys
    keys = await w.keys_addresses()

    # Add UTXOs to the first two receive addresses
    addr1 = keys[0].address
    addr2 = keys[1].address

    await w.utxo_add(
        address=addr1,
        value=100_000_000,  # 1 FLUX
        txid="aa" * 32,
        output_n=0,
        confirmations=10,
    )
    await w.utxo_add(
        address=addr2,
        value=50_000_000,  # 0.5 FLUX
        txid="bb" * 32,
        output_n=1,
        confirmations=5,
    )
    return w
