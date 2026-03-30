"""Wallet-to-service-provider integration tests.

Verify that Wallet methods correctly interact with the service layer. Uses utxo_add() to inject UTXOs directly and mocks
Service for scan/update paths.
"""

from unittest.mock import AsyncMock, patch

import pytest

from fluxwallet.services import Service
from fluxwallet.services.models import ProviderUtxo
from fluxwallet.wallet import Wallet

KNOWN_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


@pytest.mark.asyncio
async def test_get_key_returns_unused(fresh_store):
    w = await Wallet.from_mnemonic("net_unused", KNOWN_MNEMONIC, network="flux")
    k = await w.get_key()
    assert k is not None
    assert k.address.startswith("t1")


@pytest.mark.asyncio
async def test_get_key_twice_returns_same_unused(fresh_store):
    w = await Wallet.from_mnemonic("net_same_key", KNOWN_MNEMONIC, network="flux")
    k1 = await w.get_key()
    k2 = await w.get_key()
    assert k1.address == k2.address


@pytest.mark.asyncio
async def test_get_key_change_differs_from_receive(fresh_store):
    w = await Wallet.from_mnemonic("net_change", KNOWN_MNEMONIC, network="flux")
    receive = await w.get_key()
    change = await w.get_key_change()
    assert receive.address != change.address


@pytest.mark.asyncio
async def test_keys_addresses_returns_payment_only(fresh_store):
    w = await Wallet.from_mnemonic("net_addrs", KNOWN_MNEMONIC, network="flux")

    for _ in range(3):
        await w.new_key()
    await w.new_key_change()

    # keys_address_payment returns only change=0 (receive) keys
    payment_keys = await w.keys_address_payment()
    payment_addrs = [k.address for k in payment_keys]

    change_key = await w.get_key_change()

    # Change address must not appear in payment keys
    assert change_key.address not in payment_addrs
    # Should have at least the 3 explicitly created receive keys
    assert len(payment_keys) >= 3


@pytest.mark.asyncio
async def test_multiple_new_key_unique_addresses(fresh_store):
    w = await Wallet.from_mnemonic("net_unique", KNOWN_MNEMONIC, network="flux")

    addresses = []
    for _ in range(5):
        k = await w.new_key()
        addresses.append(k.address)

    assert len(set(addresses)) == 5


@pytest.mark.asyncio
async def test_utxos_returned_after_add(fresh_store):
    w = await Wallet.from_mnemonic("net_utxos", KNOWN_MNEMONIC, network="flux")
    k = await w.get_key()

    await w.utxo_add(
        address=k.address,
        value=75_000_000,
        txid="cc" * 32,
        output_n=0,
        confirmations=6,
    )

    utxos = await w.utxos()
    assert len(utxos) == 1
    assert utxos[0].value == 75_000_000
    assert utxos[0].address == k.address


@pytest.mark.asyncio
async def test_balance_after_adding_utxos(fresh_store):
    w = await Wallet.from_mnemonic("net_balance", KNOWN_MNEMONIC, network="flux")
    keys = []
    for _ in range(2):
        keys.append(await w.new_key())

    await w.utxo_add(
        address=keys[0].address,
        value=100_000_000,
        txid="dd" * 32,
        output_n=0,
        confirmations=10,
    )
    await w.utxo_add(
        address=keys[1].address,
        value=25_000_000,
        txid="ee" * 32,
        output_n=1,
        confirmations=3,
    )

    balance = await w.balance()
    assert balance == 125_000_000


@pytest.mark.asyncio
async def test_balance_zero_no_utxos(fresh_store):
    w = await Wallet.from_mnemonic("net_zero", KNOWN_MNEMONIC, network="flux")
    await w.new_key()

    balance = await w.balance()
    assert balance == 0


@pytest.mark.asyncio
async def test_utxos_update_with_mocked_service(fresh_store):
    """Verify utxos_update() calls Service.getutxos_multi and stores results."""
    w = await Wallet.from_mnemonic("net_svc", KNOWN_MNEMONIC, network="flux")
    k = await w.get_key()

    fake_utxo = ProviderUtxo(
        address=k.address,
        txid="ff" * 32,
        output_n=0,
        value=200_000_000,
        confirmations=12,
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
    assert any(u.value == 200_000_000 for u in utxos)
