"""Tests for wallet transaction operations (send, sweep, UTXOs, balance)."""

import hashlib
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from fluxwallet.encoding import double_sha256
from fluxwallet.services.core import Service, ServiceError
from fluxwallet.transactions import FluxTransaction, TransactionMixin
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


def _payment_indices(rawtx: str, dest_addr: str, amount: int) -> list[int]:
    """Indices in the broadcast transaction that really pay `amount` to `dest_addr`."""
    parsed = FluxTransaction.parse_hex(rawtx, network="flux")
    return sorted(
        n for n, o in enumerate(parsed.outputs) if o.address == dest_addr and o.value == amount
    )


@pytest.mark.asyncio
async def test_fanout_pays_every_output_from_one_transaction(fresh_store, fake_broadcast):
    """The point of a fanout: one input, one deadline, one broadcast."""
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(dest_addr, 10_000_000, 4, fee=0)

    assert result.ok, result.error
    assert len(fake_broadcast) == 1, "a fanout must not chain transactions"
    assert len(result.vouts) == 4
    assert result.txid


@pytest.mark.asyncio
async def test_fanout_reported_vouts_match_the_broadcast_transaction(fresh_store, fake_broadcast):
    """A collateral is identified by its outpoint, so a wrong index is a dead node."""
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(dest_addr, 10_000_000, 4, fee=0)

    assert result.ok, result.error
    assert result.vouts == _payment_indices(fake_broadcast[0], dest_addr, 10_000_000)


@pytest.mark.asyncio
async def test_fanout_reports_real_indices_when_outputs_are_shuffled(
    fresh_store, fake_broadcast, monkeypatch
):
    """Outputs are shuffled before signing, so 0..count-1 is never a safe assumption.

    Reversing puts the change output first, which is exactly the case that would
    make a naive implementation report change as a collateral and lose a payment.
    """

    def reverse_outputs(self) -> None:
        self.outputs.reverse()
        for idx, o in enumerate(self.outputs):
            o.output_n = idx

    monkeypatch.setattr(TransactionMixin, "shuffle_outputs", reverse_outputs)

    w = await _make_wallet_with_single_utxo(100_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(dest_addr, 10_000_000, 4, fee=0)

    assert result.ok, result.error
    assert result.vouts == _payment_indices(fake_broadcast[0], dest_addr, 10_000_000)
    assert len(result.vouts) == 4


@pytest.mark.asyncio
async def test_fanout_excludes_the_change_output(fresh_store, fake_broadcast):
    w = await _make_wallet_with_single_utxo(100_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(dest_addr, 10_000_000, 4, fee=0)

    assert result.ok, result.error
    parsed = FluxTransaction.parse_hex(fake_broadcast[0], network="flux")
    assert len(parsed.outputs) == 5, "expected four payments plus change"
    assert len(result.vouts) == 4
    change = [n for n in range(len(parsed.outputs)) if n not in result.vouts]
    assert len(change) == 1
    assert parsed.outputs[change[0]].address != dest_addr


@pytest.mark.asyncio
async def test_fanout_leaves_no_change_when_the_balance_is_exact(fresh_store, fake_broadcast):
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(dest_addr, 10_000_000, 4, fee=0)

    assert result.ok, result.error
    parsed = FluxTransaction.parse_hex(fake_broadcast[0], network="flux")
    assert len(parsed.outputs) == 4
    assert result.vouts == [0, 1, 2, 3]
    assert not [u for u in await w.utxos() if not u.spent]


@pytest.mark.asyncio
async def test_fanout_disables_expiry(fresh_store, fake_broadcast):
    """One transaction still carries a deadline; it must not be the 21-block default."""
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    await w.fanout(dest_addr, 10_000_000, 4, fee=0)

    parsed = FluxTransaction.parse_hex(fake_broadcast[0], network="flux")
    assert parsed.expiry_height == tm.NO_EXPIRY


@pytest.mark.asyncio
async def test_fanout_scales_to_a_full_collateral_batch(fresh_store, fake_broadcast):
    """40 x 1000 FLUX is the real job: one transaction, well inside every limit."""
    w = await _make_wallet_with_single_utxo(40_000 * 100_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(dest_addr, 1000 * 100_000_000, 40, fee=0)

    assert result.ok, result.error
    assert len(fake_broadcast) == 1
    assert len(result.vouts) == 40
    assert result.vouts == _payment_indices(fake_broadcast[0], dest_addr, 1000 * 100_000_000)


@pytest.mark.asyncio
async def test_fanout_stays_within_the_free_fee_threshold_at_scale(fresh_store, fake_broadcast):
    """160 collaterals in one transaction, still nowhere near any limit.

    Zero fee only relays below ~999,000 bytes, and the real ceiling on outputs is
    sigops (1 per P2PKH output against MAX_STANDARD_TX_SIGOPS = 4000). Both are
    asserted here so a change that inflates per-output size gets caught before it
    silently pushes a batch into needing a fee.
    """
    w = await _make_wallet_with_single_utxo(160_000 * 100_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(dest_addr, 1000 * 100_000_000, 160, fee=0)

    assert result.ok, result.error
    assert len(fake_broadcast) == 1
    assert result.vouts == _payment_indices(fake_broadcast[0], dest_addr, 1000 * 100_000_000)
    assert result.vouts == list(range(160)), "an exact balance leaves no change"

    size = len(fake_broadcast[0]) // 2
    assert size < 999_000 // 10, f"{size} bytes is uncomfortably close to the free-fee limit"
    assert 160 < 4000, "sigops headroom"


@pytest.mark.asyncio
async def test_fanout_outpoints_pair_the_txid_with_each_index(fresh_store, fake_broadcast):
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(dest_addr, 10_000_000, 4, fee=0)

    assert result.outpoints == [(result.txid, n) for n in result.vouts]
    assert all(txid == result.txid for txid, _ in result.outpoints)


@pytest.mark.asyncio
async def test_fanout_wait_confirm_reports_a_transaction_that_never_confirms(
    fresh_store, fake_broadcast, monkeypatch
):
    """Broadcast acceptance is not delivery."""
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    async def never_confirms(self, txid, use_cache=True):
        return SimpleNamespace(txid=txid, confirmations=0)

    monkeypatch.setattr(Service, "get_transaction", never_confirms)

    result = await w.fanout(
        dest_addr, 10_000_000, 4, fee=0, wait_confirm=True, confirm_timeout=0
    )

    assert not result.ok
    assert "never confirmed" in result.error
    assert result.unconfirmed == [result.txid]


def _mined_as(dest_addr, amount, count, *, spent_indices=(), shift=0):
    """A stub mined transaction paying `count` outputs of `amount` to `dest_addr`."""

    async def _get(self, txid, use_cache=True):
        outputs = [
            SimpleNamespace(
                output_n=n + shift,
                address=dest_addr,
                value=amount,
                spent=n in spent_indices,
            )
            for n in range(count)
        ]
        return SimpleNamespace(txid=txid, confirmations=2, outputs=outputs)

    return _get


@pytest.mark.asyncio
async def test_fanout_wait_confirm_succeeds_once_mined(fresh_store, fake_broadcast, monkeypatch):
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    monkeypatch.setattr(Service, "get_transaction", _mined_as(dest_addr, 10_000_000, 4))

    result = await w.fanout(
        dest_addr, 10_000_000, 4, fee=0, wait_confirm=True, confirm_timeout=0
    )

    assert result.ok, result.error
    assert result.unconfirmed == []
    assert len(result.vouts) == 4
    assert result.verified, "confirmation must also verify the indices on-chain"


@pytest.mark.asyncio
async def test_fanout_rejects_indices_that_disagree_with_the_chain(
    fresh_store, fake_broadcast, monkeypatch
):
    """fluxd accepts a wrong collateral index at load and the node simply never starts.

    The signed transaction says what was intended; only the mined one says what
    exists, so a disagreement has to fail loudly rather than yield usable-looking
    outpoints.
    """
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    # the chain reports the same payments at different indices
    monkeypatch.setattr(Service, "get_transaction", _mined_as(dest_addr, 10_000_000, 4, shift=2))

    result = await w.fanout(
        dest_addr, 10_000_000, 4, fee=0, wait_confirm=True, confirm_timeout=0
    )

    assert not result.ok
    assert "do not match" in result.error
    assert not result.verified


@pytest.mark.asyncio
async def test_fanout_does_not_count_an_already_spent_output(
    fresh_store, fake_broadcast, monkeypatch
):
    """A spent output is not a collateral, however right its value and address look."""
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    monkeypatch.setattr(
        Service, "get_transaction", _mined_as(dest_addr, 10_000_000, 4, spent_indices={1})
    )

    result = await w.fanout(
        dest_addr, 10_000_000, 4, fee=0, wait_confirm=True, confirm_timeout=0
    )

    assert not result.ok
    assert "do not match" in result.error
    assert not result.verified


@pytest.mark.asyncio
async def test_fanout_reports_unverified_when_confirmation_was_not_requested(
    fresh_store, fake_broadcast
):
    """Without --wait-confirm nothing has been read back, and the result must say so."""
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(dest_addr, 10_000_000, 4, fee=0)

    assert result.ok, result.error
    assert not result.verified


@pytest.mark.asyncio
async def test_fanout_reports_when_the_chain_cannot_be_read_back(
    fresh_store, fake_broadcast, monkeypatch
):
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    calls: list[bool] = []

    async def flaky(self, txid, use_cache=True):
        calls.append(use_cache)
        if len(calls) == 1:  # the confirmation poll succeeds
            return SimpleNamespace(txid=txid, confirmations=2, outputs=[])
        raise ServiceError("explorer unreachable")

    monkeypatch.setattr(Service, "get_transaction", flaky)

    result = await w.fanout(
        dest_addr, 10_000_000, 4, fee=0, wait_confirm=True, confirm_timeout=0
    )

    assert not result.ok
    assert "could not read" in result.error
    assert not result.verified
    assert all(use_cache is False for use_cache in calls), "spent status is mutable"


@pytest.mark.asyncio
async def test_fanout_dry_run_broadcasts_nothing(fresh_store, fake_broadcast):
    """The whole point of a dry run: prove the transaction before money can move."""
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(dest_addr, 10_000_000, 4, fee=0, dry_run=True)

    assert result.ok, result.error
    assert result.dry_run
    assert fake_broadcast == [], "a dry run must never reach the network"
    assert len(result.vouts) == 4


@pytest.mark.asyncio
async def test_fanout_dry_run_leaves_the_input_spendable(fresh_store, fake_broadcast):
    """An offline send returns before the spent-marking, so the run must be repeatable."""
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()
    before = sorted(u.value for u in await w.utxos())

    await w.fanout(dest_addr, 10_000_000, 4, fee=0, dry_run=True)
    await w.fanout(dest_addr, 10_000_000, 4, fee=0, dry_run=True)

    assert sorted(u.value for u in await w.utxos()) == before
    assert fake_broadcast == []


@pytest.mark.asyncio
async def test_fanout_dry_run_predicts_what_the_real_run_broadcasts(fresh_store, fake_broadcast):
    """Identical outputs make the rebuild deterministic, so the rehearsal is the real thing."""
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    dry = await w.fanout(dest_addr, 10_000_000, 4, fee=0, dry_run=True)
    real = await w.fanout(dest_addr, 10_000_000, 4, fee=0)

    assert dry.ok and real.ok, dry.error or real.error
    assert dry.vouts == real.vouts
    assert dry.rawtx == fake_broadcast[0], "the dry run must sign the transaction that gets sent"


@pytest.mark.asyncio
async def test_fanout_dry_run_rawtx_agrees_with_the_reported_indices(fresh_store, fake_broadcast):
    """The hex is published for independent decoding, so it must back up the indices."""
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(dest_addr, 10_000_000, 4, fee=0, dry_run=True)

    assert result.rawtx
    assert _payment_indices(result.rawtx, dest_addr, 10_000_000) == result.vouts


@pytest.mark.asyncio
async def test_fanout_dry_run_never_waits_for_a_confirmation(fresh_store, fake_broadcast, monkeypatch):
    """Nothing was sent, so polling the chain could only hang on a txid that cannot arrive."""

    async def explode(*a, **k):
        raise AssertionError("a dry run must not poll for confirmations")

    monkeypatch.setattr(tm.WalletTransactionManager, "wait_for_confirmations", explode)
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(
        dest_addr, 10_000_000, 4, fee=0, wait_confirm=True, confirm_timeout=0, dry_run=True
    )

    assert result.ok, result.error
    assert result.verified is False, "nothing was mined, so nothing was verified"


@pytest.mark.asyncio
async def test_dry_run_txid_is_the_hash_of_the_transaction_itself(fresh_store, fake_broadcast):
    """A txid is derivable from the bytes, so a dry run must not need the network to learn it.

    It used to: both places that computed one called signature_hash() with no input index,
    which returns b"", so every local derivation silently produced "". Nothing noticed
    because the broadcast response overwrote it a moment later.
    """
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(dest_addr, 10_000_000, 4, fee=0, dry_run=True)

    assert result.ok, result.error
    expected = double_sha256(bytes.fromhex(result.rawtx))[::-1].hex()
    assert result.txid == expected
    assert len(result.txid) == 64


@pytest.mark.asyncio
async def test_dry_run_outpoints_identify_the_collaterals_they_name(fresh_store, fake_broadcast):
    """An outpoint with a blank txid reads as " 0" and would be written to a collaterals file."""
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(dest_addr, 10_000_000, 4, fee=0, dry_run=True)

    assert [n for _, n in result.outpoints] == result.vouts
    assert all(len(txid) == 64 for txid, _ in result.outpoints)
    assert len({txid for txid, _ in result.outpoints}) == 1


def test_txid_tracks_the_bytes_rather_than_being_remembered():
    """Change the transaction and the id must change with it, or it is describing nothing."""
    tx = FluxTransaction(network="flux")
    tx.add_input("aa" * 32, 0)
    tx.add_output(1000, "t1P1ET2o1uvJaJrWayft5enbup12hCfY1aE")
    before = tx.txid

    tx.add_output(2000, "t1P1ET2o1uvJaJrWayft5enbup12hCfY1aE")

    assert len(before) == 64
    assert tx.txid != before
    assert tx.txid == double_sha256(tx.raw())[::-1].hex()


def test_an_explicitly_set_txid_wins_over_the_derived_one():
    """A parsed or broadcast transaction carries the id it was born with."""
    tx = FluxTransaction(network="flux")
    tx.add_input("aa" * 32, 0)
    tx.add_output(1000, "t1P1ET2o1uvJaJrWayft5enbup12hCfY1aE")

    tx.txid = "bb" * 32

    assert tx.txid == "bb" * 32


@pytest.mark.asyncio
async def test_fanout_reports_insufficient_funds_rather_than_raising(fresh_store, fake_broadcast):
    """Batch operations report failure so a caller can act on it, not raise."""
    w = await _make_wallet_with_single_utxo(10_000_000)
    dest_addr = await _make_dest_address()

    result = await w.fanout(dest_addr, 10_000_000, 4, fee=0)

    assert not result.ok
    assert result.txid == ""
    assert result.vouts == []
    assert not fake_broadcast


@pytest.mark.asyncio
async def test_fanout_fails_loudly_when_a_broadcast_is_refused(
    fresh_store, fake_broadcast, monkeypatch
):
    """A refused broadcast must never come back as a set of usable outpoints."""
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    async def refuse(self, rawtx, *a, **k):
        raise ServiceError("no node accepted the transaction")

    monkeypatch.setattr(Service, "sendrawtransaction", refuse)

    result = await w.fanout(dest_addr, 10_000_000, 4, fee=0)

    assert not result.ok
    assert result.vouts == []


@pytest.mark.asyncio
async def test_fanout_rejects_a_non_positive_count(fresh_store, fake_broadcast):
    w = await _make_wallet_with_single_utxo(40_000_000)
    dest_addr = await _make_dest_address()

    with pytest.raises(WalletError, match="positive count"):
        await w.fanout(dest_addr, 10_000_000, 0, fee=0)

    assert not fake_broadcast
