"""Tests for wallet transaction operations (send, sweep, UTXOs, balance)."""

import hashlib
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from fluxwallet.encoding import double_sha256
from fluxwallet.services.core import Service, ServiceError
from fluxwallet.wallet import Wallet, WalletError
from fluxwallet.wallet import transaction_manager as tm
from fluxwallet.wallet.store_access import _get_store
from tests.conftest import STUB_BLOCK_HEIGHT

KNOWN_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


async def _make_wallet_with_utxos():
    """Create a wallet with 3 receive keys, 1 change key, and 2 UTXOs."""
    w = await Wallet.from_mnemonic("test_wallet", KNOWN_MNEMONIC, network="flux")
    for _ in range(3):
        await w.new_key()
    await w.new_key_change()

    # Use payment keys only (transparent t1... addresses, not sapling/shielded)
    keys = [k for k in await w.keys_address_payment() if k.key_type not in ("sapling", "sapling_address")]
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


async def _make_dest_address():
    """Create a recipient wallet and return its address."""
    w2 = await Wallet.create("recipient", network="flux")
    dest_key = await w2.new_key()
    return dest_key.address


@pytest.mark.asyncio
async def test_send_returns_valid_txid(fresh_store):
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=10_000, offline=True)

    # Compute txid from raw transaction bytes (double-SHA256, reversed)
    raw_bytes = bytes.fromhex(wtx.tx.raw_hex())
    computed_txid = double_sha256(raw_bytes)[::-1].hex()
    assert len(computed_txid) == 64
    assert all(c in "0123456789abcdef" for c in computed_txid)


@pytest.mark.asyncio
async def test_send_raw_hex_is_valid(fresh_store):
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=10_000, offline=True)
    raw = wtx.tx.raw_hex()

    assert len(raw) > 0
    assert all(c in "0123456789abcdef" for c in raw)


@pytest.mark.asyncio
async def test_send_correct_inputs_and_outputs(fresh_store):
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=10_000, offline=True)

    # Should have at least 1 input from our UTXOs
    assert len(wtx.tx.inputs) >= 1
    # Destination output + change output
    assert len(wtx.tx.outputs) == 2


@pytest.mark.asyncio
async def test_send_fee_deducted(fresh_store):
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=10_000, offline=True)

    input_total = sum(inp.value for inp in wtx.tx.inputs)
    output_total = sum(out.value for out in wtx.tx.outputs)
    assert input_total > output_total
    assert input_total - output_total == 10_000


@pytest.mark.asyncio
async def test_send_explicit_fee(fresh_store):
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=25_000, offline=True)

    assert wtx.tx.fee == 25_000


@pytest.mark.asyncio
async def test_send_insufficient_balance_raises(fresh_store):
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    with pytest.raises(WalletError):
        await w.send([(dest_addr, 200_000_000_000)], fee=10_000, offline=True)


@pytest.mark.asyncio
async def test_sweep_sends_all_funds(fresh_store):
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    fee = 10_000
    wtx = await w.sweep(dest_addr, fee=fee, offline=True)

    # Sweep should have exactly 1 output (no change)
    assert len(wtx.tx.outputs) == 1
    assert wtx.tx.outputs[0].value == 150_000_000 - fee


@pytest.mark.asyncio
async def test_sweep_empty_wallet_raises(fresh_store):
    w = await Wallet.create("empty_wallet", network="flux")
    await w.new_key()

    dest_addr = await _make_dest_address()

    with pytest.raises(WalletError):
        await w.sweep(dest_addr, fee=10_000, offline=True)


@pytest.mark.asyncio
async def test_utxos_returns_added_utxos(fresh_store):
    w = await _make_wallet_with_utxos()

    utxos = await w.utxos()

    assert len(utxos) == 2
    values = sorted(u.value for u in utxos)
    assert values == [50_000_000, 100_000_000]

    txids = {u.txid for u in utxos}
    assert "aa" * 32 in txids
    assert "bb" * 32 in txids


@pytest.mark.asyncio
async def test_balance_returns_total(fresh_store):
    w = await _make_wallet_with_utxos()

    balance = await w.balance()

    assert balance == 150_000_000


@pytest.mark.asyncio
async def test_send_updates_utxos(fresh_store):
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=10_000, offline=True)

    # Collect the txids of inputs that were spent
    spent_txids = {inp.prev_txid for inp in wtx.tx.inputs}

    utxos = await w.utxos()
    remaining_txids = {u.txid for u in utxos}

    # Spent inputs should no longer appear in UTXOs
    for txid in spent_txids:
        assert txid not in remaining_txids


@pytest.mark.asyncio
async def test_send_zero_fee(fresh_store):
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=0, offline=True)

    assert wtx.tx.fee == 0
    input_total = sum(inp.value for inp in wtx.tx.inputs)
    output_total = sum(out.value for out in wtx.tx.outputs)
    assert input_total == output_total


@pytest.mark.asyncio
async def test_sweep_zero_fee(fresh_store):
    w = await _make_wallet_with_utxos()
    dest_addr = await _make_dest_address()

    wtx = await w.sweep(dest_addr, fee=0, offline=True)

    assert len(wtx.tx.outputs) == 1
    assert wtx.tx.outputs[0].value == 150_000_000


async def _make_wallet_with_single_utxo(value: int = 100_000_000):
    """Create a wallet holding exactly one UTXO, so coin selection is deterministic."""
    w = await Wallet.from_mnemonic("dust_wallet", KNOWN_MNEMONIC, network="flux")
    await w.new_key()
    await w.new_key_change()
    keys = [k for k in await w.keys_address_payment() if k.key_type not in ("sapling", "sapling_address")]
    await w.utxo_add(
        address=keys[0].address,
        value=value,
        txid="cc" * 32,
        output_n=0,
        confirmations=10,
    )
    return w


@pytest.mark.asyncio
async def test_send_dust_change_absorbed_into_fee_warns(fresh_store):
    w = await _make_wallet_with_single_utxo(100_000_000)
    dest_addr = await _make_dest_address()

    # Leaves 500 sat of change, below the 1000 sat dust limit.
    wtx = await w.send([(dest_addr, 99_999_500)], fee=0, offline=True)

    assert wtx.tx.fee == 500
    assert len(wtx.tx.outputs) == 1
    assert len(wtx.warnings) == 1
    assert "requested 0 to 500 sat" in wtx.warnings[0]
    assert "dust limit" in wtx.warnings[0]


@pytest.mark.asyncio
async def test_send_no_warning_when_requested_fee_honoured(fresh_store):
    w = await _make_wallet_with_single_utxo(100_000_000)
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=10_000, offline=True)

    assert wtx.tx.fee == 10_000
    assert wtx.warnings == []


@pytest.mark.asyncio
async def test_sweep_zero_fee_does_not_warn(fresh_store):
    w = await _make_wallet_with_single_utxo(100_000_000)
    dest_addr = await _make_dest_address()

    wtx = await w.sweep(dest_addr, fee=0, offline=True)

    assert wtx.tx.fee == 0
    assert wtx.warnings == []


@pytest.mark.asyncio
async def test_auto_fee_does_not_warn(fresh_store):
    w = await _make_wallet_with_single_utxo(100_000_000)
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], offline=True)

    assert wtx.warnings == []


@pytest.mark.asyncio
async def test_explicit_inputs_with_default_fee_keeps_change(fresh_store):
    """Coin control must not turn the leftover into the fee."""
    w = await _make_wallet_with_single_utxo(100_000_000)
    dest_addr = await _make_dest_address()
    utxo = (await w.utxos())[0]

    wtx = await w.send(
        [(dest_addr, 10_000_000)],
        inputs=[(utxo.txid, utxo.output_n, utxo.key_id, utxo.value)],
        fee=None,
        offline=True,
    )

    assert wtx.tx.fee < 100_000, "remainder was burned as fee instead of estimated"
    assert len(wtx.tx.outputs) == 2, "change output missing"
    assert wtx.tx.change > 89_000_000


@pytest.mark.asyncio
async def test_explicit_inputs_with_fee_false_takes_remainder(fresh_store):
    """fee=False keeps the old sweep semantics for callers that ask for it."""
    w = await _make_wallet_with_single_utxo(100_000_000)
    dest_addr = await _make_dest_address()
    utxo = (await w.utxos())[0]

    wtx = await w.send(
        [(dest_addr, 99_999_000)],
        inputs=[(utxo.txid, utxo.output_n, utxo.key_id, utxo.value)],
        fee=False,
        offline=True,
    )

    assert wtx.tx.fee == 1000
    assert len(wtx.tx.outputs) == 1


@pytest.fixture()
def fake_broadcast(monkeypatch):
    """Accept broadcasts locally, deriving a unique txid from the raw transaction."""
    sent: list[str] = []

    async def _send(self, rawtx, *a, **k):
        sent.append(rawtx)
        return SimpleNamespace(txid=hashlib.sha256(rawtx.encode()).hexdigest())

    monkeypatch.setattr(Service, "sendrawtransaction", _send)
    return sent


@pytest.mark.asyncio
async def test_split_creates_evenly_sized_utxos(fresh_store, fake_broadcast):
    w = await _make_wallet_with_single_utxo(100_000_000)
    seen: list[str] = []

    result = await w.split(3, 10_000_000, fee=0, delay=0, on_broadcast=lambda n, t: seen.append(t))

    assert result.ok, result.error
    assert len(result.txids) == 3
    assert seen == result.txids
    assert len(fake_broadcast) == 3

    utxos = await w.utxos()
    assert len([u for u in utxos if u.value == 10_000_000]) == 3
    assert sum(u.value for u in utxos) == 100_000_000  # zero fee, nothing lost


@pytest.mark.asyncio
async def test_split_reports_partial_progress_when_funds_run_out(fresh_store, fake_broadcast):
    w = await _make_wallet_with_single_utxo(25_000_000)

    result = await w.split(10, 10_000_000, fee=0, delay=0)

    # Only two chunks fit; the run stops and still reports what landed.
    assert not result.ok
    assert "no UTXO larger than" in result.error
    assert len(result.txids) == 2


@pytest.mark.asyncio
async def test_split_retries_transient_broadcast_failure(fresh_store, fake_broadcast):
    w = await _make_wallet_with_single_utxo(100_000_000)
    original = tm.WalletTransactionManager.send
    calls = {"n": 0}

    async def flaky(self, *a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise ServiceError("No service provider responded successfully")
        return await original(self, *a, **k)

    tm.WalletTransactionManager.send = flaky
    try:
        result = await w.split(1, 10_000_000, fee=0, delay=0, retries=2)
    finally:
        tm.WalletTransactionManager.send = original

    assert result.ok, result.error
    assert len(result.txids) == 1
    assert calls["n"] == 2  # failed once, retried, succeeded


@pytest.mark.asyncio
async def test_split_gives_up_and_reports_after_exhausting_retries(fresh_store, fake_broadcast):
    w = await _make_wallet_with_single_utxo(100_000_000)
    original = tm.WalletTransactionManager.send

    async def always_fails(self, *a, **k):
        raise ServiceError("node unreachable")

    tm.WalletTransactionManager.send = always_fails
    try:
        result = await w.split(3, 10_000_000, fee=0, delay=0, retries=1)
    finally:
        tm.WalletTransactionManager.send = original

    assert not result.ok
    assert "node unreachable" in result.error
    assert result.txids == []


@pytest.mark.asyncio
async def test_split_exact_balance_needs_one_fewer_tx(fresh_store, fake_broadcast):
    """A balance of exactly count * amount ends on the change output."""
    w = await _make_wallet_with_single_utxo(40_000_000)   # 4 x 10_000_000

    result = await w.split(4, 10_000_000, fee=0, delay=0)

    assert result.ok, result.error
    assert len(result.txids) == 3, "final change is already the right size"

    utxos = [u for u in await w.utxos() if not u.spent]
    assert len(utxos) == 4
    assert all(u.value == 10_000_000 for u in utxos)
    assert sum(u.value for u in utxos) == 40_000_000


@pytest.mark.asyncio
async def test_split_counts_utxos_already_held(fresh_store, fake_broadcast):
    """count is a target holding, so existing correctly sized UTXOs count toward it."""
    w = await _make_wallet_with_single_utxo(100_000_000)

    first = await w.split(2, 10_000_000, fee=0, delay=0)
    assert first.ok and len(first.txids) == 2

    second = await w.split(5, 10_000_000, fee=0, delay=0)
    assert second.ok, second.error
    assert len(second.txids) == 3, "should top up from 2 to 5, not create 5 more"

    utxos = [u for u in await w.utxos() if not u.spent]
    assert len([u for u in utxos if u.value == 10_000_000]) == 5


@pytest.mark.asyncio
async def test_send_each_spends_every_matching_utxo(fresh_store, fake_broadcast):
    w = await _make_wallet_with_single_utxo(40_000_000)
    await w.split(4, 10_000_000, fee=0, delay=0)
    dest_addr = await _make_dest_address()

    result = await w.send_each(dest_addr, 10_000_000, fee=0, delay=0)

    assert result.ok, result.error
    assert len(result.txids) == 4
    assert not [u for u in await w.utxos() if not u.spent]


@pytest.mark.asyncio
async def test_send_each_honours_count(fresh_store, fake_broadcast):
    w = await _make_wallet_with_single_utxo(40_000_000)
    await w.split(4, 10_000_000, fee=0, delay=0)
    dest_addr = await _make_dest_address()

    result = await w.send_each(dest_addr, 10_000_000, count=2, fee=0, delay=0)

    assert result.ok, result.error
    assert len(result.txids) == 2
    assert len([u for u in await w.utxos() if not u.spent]) == 2


@pytest.mark.asyncio
async def test_send_each_reports_when_utxos_run_short(fresh_store, fake_broadcast):
    w = await _make_wallet_with_single_utxo(40_000_000)
    await w.split(4, 10_000_000, fee=0, delay=0)
    dest_addr = await _make_dest_address()

    result = await w.send_each(dest_addr, 10_000_000, count=10, fee=0, delay=0)

    assert not result.ok
    assert "ran out of" in result.error
    assert len(result.txids) == 4


@pytest.mark.asyncio
async def test_send_each_produces_one_in_one_out(fresh_store, fake_broadcast):
    """At zero fee a UTXO equal to the send amount leaves no change."""
    w = await _make_wallet_with_single_utxo(20_000_000)
    await w.split(2, 10_000_000, fee=0, delay=0)
    dest_addr = await _make_dest_address()

    captured: list[str] = []
    await w.send_each(dest_addr, 10_000_000, count=1, fee=0, delay=0,
                      on_broadcast=lambda n, t: captured.append(t))

    assert len(captured) == 1
    # the spent UTXO is gone and no change was created
    remaining = [u for u in await w.utxos() if not u.spent]
    assert len(remaining) == 1
    assert remaining[0].value == 10_000_000


@pytest.mark.asyncio
async def test_reconcile_marks_outputs_spent_by_known_transactions(fresh_store, fake_broadcast):
    """A transaction recorded at broadcast time has change that later gets spent.

    Its stored copy keeps that output marked unspent, and the scanner used to skip
    known transactions entirely, so nothing ever corrected it — the output survived
    as a phantom UTXO that inflated the balance on every rescan.
    """
    w = await _make_wallet_with_single_utxo(100_000_000)
    await w.split(3, 10_000_000, fee=0, delay=0)

    store = await _get_store()
    txs = store.get_transactions(wallet_id=w.wallet_id)
    spent_outpoints = {(i.prev_txid, i.output_n) for t in txs for i in t.inputs}

    # Recreate the stale state: chained change outputs looking unspent.
    resurrected = 0
    for t in txs:
        for out in t.outputs:
            if out.spent and (t.txid, out.output_n) in spent_outpoints:
                out.spent = False
                resurrected += 1
    assert resurrected, "expected the split to have produced spent change outputs"

    inflated = sum(u.value for u in await w.utxos() if not u.spent)
    assert inflated > 100_000_000, "phantom UTXOs should inflate the balance"

    corrected = await w._scanner._reconcile_spent_outputs()

    assert corrected == resurrected
    assert sum(u.value for u in await w.utxos() if not u.spent) == 100_000_000


@pytest.mark.asyncio
async def test_default_expiry_is_relative_to_chain_height(fresh_store):
    w = await _make_wallet_with_single_utxo(100_000_000)
    dest_addr = await _make_dest_address()

    wtx = await w.send([(dest_addr, 10_000_000)], fee=0, offline=True)

    assert wtx.tx.expiry_height == STUB_BLOCK_HEIGHT + tm.DEFAULT_EXPIRY_DELTA


@pytest.mark.asyncio
async def test_batch_operations_disable_expiry(fresh_store, fake_broadcast):
    """A batch shares one deadline, so anything unconfirmed by then dies together.

    Flux inherits Zcash's nExpiryHeight: 40 transactions built inside a minute all
    expire at the same block, and whatever has not been mined is purged from every
    mempool permanently.
    """
    w = await _make_wallet_with_single_utxo(100_000_000)

    await w.split(3, 10_000_000, fee=0, delay=0)

    store = await _get_store()
    split_txs = [t for t in store.get_transactions(wallet_id=w.wallet_id) if t.expiry_height is not None]
    batch = [t for t in split_txs if len(t.outputs) == 2]
    assert batch, "expected the split to have produced transactions"
    assert all(t.expiry_height == tm.NO_EXPIRY for t in batch), (
        "batch transactions must not expire: " f"{[t.expiry_height for t in batch]}"
    )


@pytest.mark.asyncio
async def test_split_wait_confirm_reports_transactions_that_never_confirm(fresh_store, fake_broadcast, monkeypatch):
    """Broadcast acceptance is not delivery — the batch must fail if nothing lands."""
    w = await _make_wallet_with_single_utxo(100_000_000)

    async def never_confirms(self, txid, use_cache=True):
        return SimpleNamespace(txid=txid, confirmations=0)

    monkeypatch.setattr(Service, "get_transaction", never_confirms)

    result = await w.split(3, 10_000_000, fee=0, delay=0, wait_confirm=True, confirm_timeout=0)

    assert not result.ok
    assert "never confirmed" in result.error
    assert len(result.unconfirmed) == len(result.txids) == 3


@pytest.mark.asyncio
async def test_split_wait_confirm_succeeds_once_mined(fresh_store, fake_broadcast, monkeypatch):
    w = await _make_wallet_with_single_utxo(100_000_000)

    async def confirmed(self, txid, use_cache=True):
        return SimpleNamespace(txid=txid, confirmations=3)

    monkeypatch.setattr(Service, "get_transaction", confirmed)

    result = await w.split(3, 10_000_000, fee=0, delay=0, wait_confirm=True, confirm_timeout=0)

    assert result.ok, result.error
    assert result.unconfirmed == []


@pytest.mark.asyncio
async def test_send_each_wait_confirm_reports_stragglers(fresh_store, fake_broadcast, monkeypatch):
    w = await _make_wallet_with_single_utxo(40_000_000)
    await w.split(4, 10_000_000, fee=0, delay=0)
    dest_addr = await _make_dest_address()

    seen: list[str] = []

    async def first_one_only(self, txid, use_cache=True):
        seen.append(txid)
        # only the earliest broadcast ever makes it into a block
        return SimpleNamespace(txid=txid, confirmations=1 if txid == seen[0] else 0)

    monkeypatch.setattr(Service, "get_transaction", first_one_only)

    result = await w.send_each(dest_addr, 10_000_000, fee=0, delay=0,
                               wait_confirm=True, confirm_timeout=0)

    assert not result.ok
    assert "never confirmed" in result.error
    assert len(result.unconfirmed) == 3


@pytest.mark.asyncio
async def test_wait_for_confirmations_bypasses_the_cache(fresh_store):
    """A transaction cached while unconfirmed would report zero forever."""
    w = await _make_wallet_with_single_utxo(100_000_000)
    calls: list[bool] = []

    async def record(self, txid, use_cache=True):
        calls.append(use_cache)
        return SimpleNamespace(txid=txid, confirmations=1)

    with patch.object(Service, "get_transaction", record):
        pending = await w._tx_mgr.wait_for_confirmations(["aa" * 32], timeout=0)

    assert pending == []
    assert calls == [False], "confirmation checks must not be served from cache"
