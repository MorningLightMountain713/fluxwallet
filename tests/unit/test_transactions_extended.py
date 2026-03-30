"""Deeper coverage for FluxTransaction: parse, raw_hex round-trip, estimate_size, calculate_fee."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

import fluxwallet.wallet.core as _wmod
from fluxwallet.transactions import FluxTransaction
from fluxwallet.wallet import Wallet
from fluxwallet.wallet_store import WalletStore

KNOWN_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

TRANSACTIONS_RAW_PATH = Path(__file__).resolve().parents[1] / "transactions_raw.json"


def _load_raw_transactions() -> list[list]:
    """Load test vectors from transactions_raw.json."""
    with open(TRANSACTIONS_RAW_PATH) as f:
        data = json.load(f)
    return data["transactions"]


async def _build_flux_tx(fee: int = 10_000) -> FluxTransaction:
    """Create a signed FluxTransaction via wallet send (offline)."""
    _wmod._mgr.reset()
    _wmod._mgr.store = WalletStore()
    _wmod._mgr.password = "test"

    # Disable sapling derivation — these tests only need transparent keys,
    # and the sapling stub from test_sapling_pure can leave stale mock refs.
    with patch("fluxwallet.wallet.core.SHIELDED_AVAILABLE", False):
        w = await Wallet.from_mnemonic("tx_test", KNOWN_MNEMONIC, network="flux")
    for _ in range(3):
        await w.new_key()
    await w.new_key_change()

    keys = [k for k in await w.keys_address_payment() if k.key_type not in ("sapling", "sapling_address")]
    addr1 = keys[0].address
    await w.utxo_add(
        address=addr1,
        value=100_000_000,
        txid="aa" * 32,
        output_n=0,
        confirmations=10,
    )

    w2 = await Wallet.create("recipient_ext", network="flux")
    dest_key = await w2.new_key()
    wtx = await w.send([(dest_key.address, 10_000_000)], fee=fee, offline=True)
    return wtx.tx


# ---------------------------------------------------------------------------
# Tests using wallet-generated Flux transactions
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_parse_flux_tx_has_valid_txid():
    """Parsed Flux tx should have a 64-char lowercase hex txid."""
    tx = await _build_flux_tx()
    raw = tx.raw_hex()

    parsed = FluxTransaction.parse(raw, network="flux")

    assert len(parsed.txid) == 64
    assert all(c in "0123456789abcdef" for c in parsed.txid)


@pytest.mark.asyncio
async def test_parse_raw_hex_round_trip():
    """Parse -> rawtx bytes should match the original serialization exactly."""
    tx = await _build_flux_tx()
    original_hex = tx.raw_hex().lower()

    parsed = FluxTransaction.parse(original_hex, network="flux")

    # The parser stores verbatim raw bytes; verify they match the original
    assert parsed.rawtx.hex().lower() == original_hex

    # Also verify re-parsing the stored raw bytes yields the same txid
    reparsed = FluxTransaction.parse(parsed.rawtx, network="flux")
    assert reparsed.txid == parsed.txid


@pytest.mark.asyncio
async def test_parsed_tx_has_inputs_and_outputs():
    """A parsed transaction must have non-empty inputs and outputs lists."""
    tx = await _build_flux_tx()
    raw = tx.raw_hex()

    parsed = FluxTransaction.parse(raw, network="flux")

    assert isinstance(parsed.inputs, list)
    assert len(parsed.inputs) >= 1
    assert isinstance(parsed.outputs, list)
    assert len(parsed.outputs) >= 1


@pytest.mark.asyncio
async def test_parsed_tx_fee_non_negative():
    """After update_totals, fee should be >= 0 when input values are known."""
    tx = await _build_flux_tx(fee=10_000)

    # fee is set during construction via wallet.send
    assert tx.fee is not None
    assert tx.fee >= 0


@pytest.mark.asyncio
async def test_parsed_tx_size_positive():
    """Parsed tx should have size > 0."""
    tx = await _build_flux_tx()
    raw = tx.raw_hex()

    parsed = FluxTransaction.parse(raw, network="flux")

    assert parsed.size is not None
    assert parsed.size > 0


@pytest.mark.asyncio
async def test_estimate_size_returns_positive_int():
    """estimate_size() on a tx with inputs/outputs returns a positive integer."""
    tx = await _build_flux_tx()

    est = tx.estimate_size()

    assert isinstance(est, int)
    assert est > 0


@pytest.mark.asyncio
async def test_multiple_fee_values_parse_successfully():
    """Build several transactions with different fees; all must parse cleanly."""
    fees = [1_000, 10_000, 50_000]
    for fee in fees:
        tx = await _build_flux_tx(fee=fee)
        raw = tx.raw_hex()

        parsed = FluxTransaction.parse(raw, network="flux")

        assert len(parsed.txid) == 64, f"Failed for fee={fee}"
        assert len(parsed.inputs) >= 1, f"Failed for fee={fee}"
        assert len(parsed.outputs) >= 1, f"Failed for fee={fee}"
        assert (parsed.size or 0) > 0, f"Failed for fee={fee}"


# ---------------------------------------------------------------------------
# Tests using transactions_raw.json (Bitcoin test vectors)
# These verify the JSON file loads and has the expected structure.
# Bitcoin raw txs cannot be parsed by FluxTransaction (Sapling format),
# so we only validate structure here.
# ---------------------------------------------------------------------------


def test_transactions_raw_json_loads():
    """The test vector JSON file should load and contain a transactions list."""
    txs = _load_raw_transactions()

    assert isinstance(txs, list)
    assert len(txs) >= 1


def test_transactions_raw_json_structure():
    """Each entry should be [name, raw_hex, n_inputs, n_outputs, network]."""
    txs = _load_raw_transactions()

    for i, entry in enumerate(txs):
        assert len(entry) == 5, f"Entry {i} has {len(entry)} fields, expected 5"
        name, raw_hex, n_inputs, n_outputs, network = entry
        assert isinstance(name, str), f"Entry {i}: name should be str"
        assert isinstance(raw_hex, str), f"Entry {i}: raw_hex should be str"
        assert len(raw_hex) > 0, f"Entry {i}: raw_hex should not be empty"
        assert isinstance(n_inputs, int), f"Entry {i}: n_inputs should be int"
        assert isinstance(n_outputs, int), f"Entry {i}: n_outputs should be int"
        assert isinstance(network, str), f"Entry {i}: network should be str"
