# -*- coding: utf-8 -*-
#
#    fluxwallet - End-to-end wallet lifecycle tests
#

from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio

from fluxwallet.db import Db
from fluxwallet.wallet import Wallet
from fluxwallet.wallets import wallet_delete_if_exists

KNOWN_MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about"
)

WALLET_NAMES = [
    "e2e_test_1",
    "e2e_test_2",
    "e2e_test_delete",
    "e2e_test_balance",
    "e2e_test_tx",
]


@pytest_asyncio.fixture(autouse=True)
async def setup_db():
    db = await Db.start()
    yield
    for name in WALLET_NAMES:
        try:
            await wallet_delete_if_exists(name, force=True)
        except Exception:
            pass
    await Db.close_all()


@pytest.mark.asyncio
async def test_wallet_create_and_generate_keys():
    """Create a wallet and generate 3 keys, verifying t1 addresses."""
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

    # Addresses should all be unique
    addresses = [k.address for k in keys]
    assert len(set(addresses)) == 3, "Generated keys should have unique addresses"


@pytest.mark.asyncio
async def test_wallet_from_mnemonic_deterministic():
    """Create wallet from known mnemonic twice, verify same addresses are derived."""
    w1 = await Wallet.create("e2e_test_1", keys=KNOWN_MNEMONIC, network="flux")
    k1 = await w1.new_key()

    await wallet_delete_if_exists("e2e_test_1", force=True)

    w2 = await Wallet.create("e2e_test_2", keys=KNOWN_MNEMONIC, network="flux")
    k2 = await w2.new_key()

    assert k1.address == k2.address, (
        f"Deterministic mnemonic should produce same address: {k1.address} != {k2.address}"
    )
    assert k1.address.startswith("t1")


@pytest.mark.asyncio
async def test_wallet_create_delete_recreate():
    """Create a wallet, delete it, then recreate with same name."""
    w = await Wallet.create("e2e_test_delete", network="flux")
    await w.new_key()
    assert w.name == "e2e_test_delete"

    deleted = await wallet_delete_if_exists("e2e_test_delete", force=True)
    assert deleted is not False

    w2 = await Wallet.create("e2e_test_delete", network="flux")
    k = await w2.new_key()
    assert w2.name == "e2e_test_delete"
    assert k.address.startswith("t1")


@pytest.mark.asyncio
async def test_wallet_transaction_create_sign():
    """Create a transaction with manual inputs, sign it, verify raw hex format."""
    w = await Wallet.create("e2e_test_tx", keys=KNOWN_MNEMONIC, network="flux")
    key = await w.new_key()

    # Fake UTXO: (txid, output_n, key_id, value)
    fake_txid = "a" * 64
    utxo_value = 100000
    input_arr = [(fake_txid, 0, key.key_id, utxo_value)]

    # Generate a second key to use as destination
    dest_key = await w.new_key()
    send_amount = 50000

    output_arr = [(dest_key.address, send_amount)]

    with patch("fluxwallet.services.services.Service.blockcount", new_callable=AsyncMock, return_value=1500000):
        wt = await w.transaction_create(
            output_arr,
            input_arr=input_arr,
            fee=10000,
        )

    assert wt is not None
    assert wt.tx is not None

    # Sign the transaction
    wt.sign()

    raw_hex = wt.tx.raw_hex()
    assert isinstance(raw_hex, str)
    assert len(raw_hex) > 0

    # Flux/Zcash Sapling transactions start with version group bytes "04000080"
    assert raw_hex.startswith("04000080"), (
        f"Expected Sapling tx version prefix 04000080, got {raw_hex[:8]}"
    )


@pytest.mark.asyncio
async def test_wallet_balance_tracking():
    """Verify a new wallet has zero balance."""
    w = await Wallet.create("e2e_test_balance", network="flux")
    await w.new_key()

    balance = await w.balance()
    assert balance == 0, f"New wallet should have 0 balance, got {balance}"
