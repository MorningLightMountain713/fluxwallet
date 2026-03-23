"""End-to-end wallet lifecycle tests using in-memory store."""

import pytest

from fluxwallet.wallet import Wallet
from fluxwallet.wallet_store import WalletStore
import fluxwallet.wallet.core as _wmod

KNOWN_MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about"
)


@pytest.fixture(autouse=True)
def fresh_store():
    _wmod._mgr.reset()
    _wmod._mgr.store = WalletStore()
    _wmod._mgr.password = "test"
    yield
    _wmod._mgr.reset()


@pytest.mark.asyncio
async def test_wallet_create_and_generate_keys():
    w = await Wallet.create("e2e_test_1", network="flux")

    keys = []
    for _ in range(3):
        k = await w.new_key()
        keys.append(k)

    assert len(keys) == 3
    for k in keys:
        assert k.address.startswith("t1"), (
            f"Expected flux p2pkh address starting with t1, got {k.address}"
        )

    addresses = [k.address for k in keys]
    assert len(set(addresses)) == 3


@pytest.mark.asyncio
async def test_wallet_from_mnemonic_deterministic():
    w1 = await Wallet.from_mnemonic("e2e_test_1", KNOWN_MNEMONIC, network="flux")
    k1 = await w1.new_key()

    _wmod._mgr.store = WalletStore()

    w2 = await Wallet.from_mnemonic("e2e_test_2", KNOWN_MNEMONIC, network="flux")
    k2 = await w2.new_key()

    assert k1.address == k2.address
    assert k1.address.startswith("t1")


@pytest.mark.asyncio
async def test_wallet_balance_tracking():
    w = await Wallet.create("e2e_test_balance", network="flux")
    await w.new_key()

    balance = await w.balance()
    assert balance == 0
