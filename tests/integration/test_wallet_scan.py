"""Wallet scan and network update path tests.

Exercises utxos_update() with mocked Service, balance computation, key allocation, and payment-key filtering.
"""

from unittest.mock import AsyncMock, patch

import pytest

from fluxwallet.services import Service
from fluxwallet.services.models import ProviderUtxo
from fluxwallet.wallet import Wallet

KNOWN_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


@pytest.mark.asyncio
async def test_utxos_update_stores_utxos(fresh_store):
    """utxos_update() with mocked Service stores UTXOs in the wallet."""
    w = await Wallet.from_mnemonic("scan_store", KNOWN_MNEMONIC, network="flux")
    k = await w.get_key()

    fake_utxo = ProviderUtxo(
        address=k.address,
        txid="aa" * 32,
        output_n=0,
        value=100_000_000,
        confirmations=10,
        script="",
    )

    async def mock_getutxos_multi(addresses, limit=0):
        return [u for u in [fake_utxo] if u.address in addresses]

    with patch.object(
        Service,
        "getutxos_multi",
        new_callable=AsyncMock,
        side_effect=mock_getutxos_multi,
    ):
        await w.utxos_update()

    utxos = await w.utxos()
    assert len(utxos) >= 1
    assert any(u.value == 100_000_000 and u.address == k.address for u in utxos)


@pytest.mark.asyncio
async def test_utxos_update_empty_response(fresh_store):
    """utxos_update() with empty service response does not crash."""
    w = await Wallet.from_mnemonic("scan_empty", KNOWN_MNEMONIC, network="flux")
    await w.get_key()

    async def mock_getutxos_multi(addresses, limit=0):
        return []

    with patch.object(
        Service,
        "getutxos_multi",
        new_callable=AsyncMock,
        side_effect=mock_getutxos_multi,
    ):
        await w.utxos_update()

    balance = await w.balance()
    assert balance == 0


@pytest.mark.asyncio
async def test_balance_reflects_utxos_update(fresh_store):
    """After utxos_update(), balance() returns the sum of fetched UTXOs."""
    w = await Wallet.from_mnemonic("scan_bal", KNOWN_MNEMONIC, network="flux")
    k1 = await w.new_key()
    k2 = await w.new_key()

    utxo1 = ProviderUtxo(
        address=k1.address,
        txid="bb" * 32,
        output_n=0,
        value=75_000_000,
        confirmations=6,
        script="",
    )
    utxo2 = ProviderUtxo(
        address=k2.address,
        txid="cc" * 32,
        output_n=1,
        value=25_000_000,
        confirmations=3,
        script="",
    )

    async def mock_getutxos_multi(addresses, limit=0):
        return [u for u in [utxo1, utxo2] if u.address in addresses]

    with patch.object(
        Service,
        "getutxos_multi",
        new_callable=AsyncMock,
        side_effect=mock_getutxos_multi,
    ):
        await w.utxos_update()

    balance = await w.balance()
    assert balance == 100_000_000


@pytest.mark.asyncio
async def test_get_key_returns_unused(fresh_store):
    """get_key() returns an unused key with a valid address."""
    w = await Wallet.from_mnemonic("scan_getkey", KNOWN_MNEMONIC, network="flux")
    k = await w.get_key()
    assert k is not None
    assert k.address.startswith("t1")


@pytest.mark.asyncio
async def test_get_key_changes_after_utxo(fresh_store):
    """After a key receives a UTXO (becomes used), get_key() returns a different key."""
    w = await Wallet.from_mnemonic("scan_used", KNOWN_MNEMONIC, network="flux")

    first_key = await w.get_key()
    first_addr = first_key.address

    # Mark the first key as used by adding a UTXO to its address
    await w.utxo_add(
        address=first_addr,
        value=50_000_000,
        txid="dd" * 32,
        output_n=0,
        confirmations=5,
    )

    second_key = await w.get_key()
    assert second_key.address != first_addr


@pytest.mark.asyncio
async def test_keys_address_payment_excludes_change_and_sapling(fresh_store):
    """keys_address_payment() returns only receive keys, not change or sapling."""
    w = await Wallet.from_mnemonic("scan_pay", KNOWN_MNEMONIC, network="flux")

    # Create several receive keys and a change key
    for _ in range(3):
        await w.new_key()
    change_key = await w.new_key_change()

    payment_keys = await w.keys_address_payment()
    payment_addrs = [k.address for k in payment_keys]

    # Change address must not appear in payment keys
    assert change_key.address not in payment_addrs

    # All payment keys should be receive addresses (change=0)
    for k in payment_keys:
        assert k.change == 0

    # Sapling master keys (key_type="sapling") must not appear
    for k in payment_keys:
        assert k.key_type != "sapling"

    # Should have at least the 3 explicitly created receive keys
    assert len(payment_keys) >= 3
