"""Regression tests for output spent-status detection.

Covers the bug where the Insight parser dropped the explorer's authoritative
``spentTxId`` and ``transaction_update_spents`` downgraded spent outputs to
unspent on a partial (incremental) batch — stranding already-spent change
outputs as phantom UTXOs and causing transactions to spend non-existent inputs
("Missing inputs", RPC -25).
"""

from __future__ import annotations

from fluxwallet.networks import Network
from fluxwallet.services.insight import InsightClient
from fluxwallet.transactions import transaction_update_spents

ADDR = "t1KRvTTXmaYZmjpgEVbk7cAfu83uYJDoAn4"
TXID_A = "aa" * 32
TXID_B = "bb" * 32
UNITS = 100_000_000


def _parse(tx_data: dict):
    """Run the real Insight parser without standing up an httpx client.

    Built via __new__ so we skip __init__ (no network sockets); the parser only
    needs ``network`` and ``units``. Goes through _parse_tx_data so the
    transaction's txid is populated, matching production.
    """
    client = InsightClient.__new__(InsightClient)
    client.network = Network("flux")
    client.units = UNITS
    return client._parse_tx_data(tx_data)


def _tx_data(txid: str, vout: list[dict], vin: list[dict] | None = None) -> dict:
    return {
        "txid": txid,
        "version": 4,
        "locktime": 0,
        "confirmations": 100,
        "blockheight": 123,
        "fees": 0,
        "size": 200,
        "vin": vin or [],
        "vout": vout,
    }


def _vout(n: int, *, spent_txid: str | None = None, spent_index: int | None = None) -> dict:
    return {
        "n": n,
        "value": "4.99990000",
        "scriptPubKey": {"hex": "", "addresses": [ADDR]},
        "spentTxId": spent_txid,
        "spentIndex": spent_index,
        "spentHeight": 124 if spent_txid else None,
    }


def test_insight_parser_reads_spent_txid() -> None:
    """Parser must populate spent / spending_txid / spending_index_n from the API."""
    tx = _parse(_tx_data(TXID_A, [_vout(0, spent_txid=TXID_B, spent_index=0), _vout(1)]))

    spent_out, unspent_out = tx.outputs[0], tx.outputs[1]
    assert spent_out.spent is True
    assert spent_out.spending_txid == TXID_B
    assert spent_out.spending_index_n == 0
    # No spentTxId → stays unspent.
    assert unspent_out.spent is False


def test_transaction_update_spents_does_not_downgrade() -> None:
    """A spent output must survive an incremental batch that lacks its spender."""
    # Parser marks this output spent from the explorer's spentTxId...
    tx_a = _parse(_tx_data(TXID_A, [_vout(0, spent_txid=TXID_B, spent_index=0)]))
    assert tx_a.outputs[0].spent is True

    # ...and the spending tx (TXID_B) is NOT in this batch. The old code forced
    # spent=False here. It must now stay True.
    result = transaction_update_spents([tx_a], ADDR)
    assert result[0].outputs[0].spent is True


def test_transaction_update_spents_marks_within_batch() -> None:
    """The within-batch heuristic still promotes unspent → spent when both are present."""
    # Parser leaves this unspent (no spentTxId yet)...
    tx_a = _parse(_tx_data(TXID_A, [_vout(0)]))
    # ...but the spender is in the same batch.
    tx_b = _parse(
        _tx_data(
            TXID_B,
            [_vout(0)],
            vin=[{"txid": TXID_A, "vout": 0, "value": "4.99990000", "addr": ADDR}],
        )
    )

    assert tx_a.outputs[0].spent is False
    result = transaction_update_spents([tx_a, tx_b], ADDR)
    assert result[0].outputs[0].spent is True
    assert result[0].outputs[0].spending_txid == TXID_B
