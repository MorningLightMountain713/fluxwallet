"""Tests for change_address override in TransactionBuilder, Wallet.send(), and Wallet.send_to()."""

import pytest

from fluxwallet.wallet import Wallet, WalletError

KNOWN_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


async def _make_wallet_with_utxos():
    w = await Wallet.from_mnemonic("ca_test", KNOWN_MNEMONIC, network="flux")
    for _ in range(3):
        await w.new_key()
    await w.new_key_change()

    keys = [k for k in await w.keys_address_payment() if k.key_type not in ("sapling", "sapling_address")]
    receive_addr = keys[0].address

    await w.utxo_add(
        address=receive_addr,
        value=100_000_000,
        txid="aa" * 32,
        output_n=0,
        confirmations=10,
    )
    return w, receive_addr


async def _make_dest_address():
    w2 = await Wallet.create("ca_recipient", network="flux")
    dest_key = await w2.new_key()
    return dest_key.address


@pytest.mark.asyncio
async def test_change_address_builder_sends_change_to_specified_address(fresh_store):
    w, receive_addr = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await (
        w.build_transaction()
        .to(dest_addr, 10_000_000)
        .change_address(receive_addr)
        .fee(10_000)
        .offline()
        .send()
    )

    change_outputs = [o for o in wtx.tx.outputs if o.address == receive_addr]
    assert len(change_outputs) == 1
    assert change_outputs[0].value == 100_000_000 - 10_000_000 - 10_000


@pytest.mark.asyncio
async def test_change_address_via_wallet_send(fresh_store):
    w, receive_addr = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send(
        [(dest_addr, 10_000_000)],
        fee=10_000,
        offline=True,
        change_address=receive_addr,
    )

    change_outputs = [o for o in wtx.tx.outputs if o.address == receive_addr]
    assert len(change_outputs) == 1
    assert change_outputs[0].value == 100_000_000 - 10_000_000 - 10_000


@pytest.mark.asyncio
async def test_change_address_via_wallet_send_to(fresh_store):
    w, receive_addr = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send_to(
        dest_addr,
        10_000_000,
        fee=10_000,
        offline=True,
        change_address=receive_addr,
    )

    change_outputs = [o for o in wtx.tx.outputs if o.address == receive_addr]
    assert len(change_outputs) == 1
    assert change_outputs[0].value == 100_000_000 - 10_000_000 - 10_000


@pytest.mark.asyncio
async def test_without_change_address_uses_change_key(fresh_store):
    """Default behavior: change goes to a change-derivation key, not the receive address."""
    w, receive_addr = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=10_000, offline=True)

    change_outputs = [o for o in wtx.tx.outputs if o.address == receive_addr]
    assert len(change_outputs) == 0


@pytest.mark.asyncio
async def test_change_address_invalid_raises(fresh_store):
    w, _ = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    with pytest.raises(WalletError):
        await (
            w.build_transaction()
            .to(dest_addr, 10_000_000)
            .change_address("t1NotInThisWallet000000000000000000")
            .fee(10_000)
            .offline()
            .send()
        )


@pytest.mark.asyncio
async def test_change_address_with_message(fresh_store):
    w, receive_addr = await _make_wallet_with_utxos()

    wtx = await (
        w.build_transaction()
        .to(receive_addr, 10_000_000)
        .change_address(receive_addr)
        .message(b"\x03test")
        .fee(10_000)
        .offline()
        .send()
    )

    change_outputs = [o for o in wtx.tx.outputs if o.address == receive_addr and o.value != 10_000_000]
    assert len(change_outputs) == 1


@pytest.mark.asyncio
async def test_zero_fee_allowed(fresh_store):
    w, receive_addr = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=0, offline=True)

    assert wtx.tx.fee == 0
    input_total = sum(i.value for i in wtx.tx.inputs)
    output_total = sum(o.value for o in wtx.tx.outputs)
    assert input_total == output_total
