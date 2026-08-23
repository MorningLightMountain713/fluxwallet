"""Integration tests for the fluxwallet CLI (typer app)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from typer.testing import CliRunner

from fluxwallet.cli import app
from fluxwallet.keys import sign_message
from fluxwallet.services.core import Service
from fluxwallet.wallet import Wallet

runner = CliRunner()


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


async def _create_wallet(name: str = "test1") -> Wallet:
    w = await Wallet.create(name, network="flux")
    await w.new_key()
    return w


async def _create_wallet_with_utxos(name: str = "test1") -> Wallet:
    w = await Wallet.create(name, network="flux")
    k = await w.new_key()
    await w.utxo_add(
        address=k.address,
        value=100_000_000,
        txid="aa" * 32,
        output_n=0,
        confirmations=10,
    )
    return w


# ---------------------------------------------------------------------------
# Top-level commands
# ---------------------------------------------------------------------------


def test_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for word in ("wallet", "address", "tx"):
        assert word in result.output


def test_mnemonic_24():
    result = runner.invoke(app, ["mnemonic"])
    assert result.exit_code == 0
    # The mnemonic is inside a Rich panel; extract words from the full output
    words = [w for w in result.output.split() if w.isalpha() and w.islower()]
    assert len(words) >= 24


def test_mnemonic_12():
    result = runner.invoke(app, ["mnemonic", "--words", "12"])
    assert result.exit_code == 0
    words = [w for w in result.output.split() if w.isalpha() and w.islower()]
    assert len(words) >= 12


def test_mnemonic_invalid_word_count():
    result = runner.invoke(app, ["mnemonic", "--words", "7"])
    assert result.exit_code == 1


# ---------------------------------------------------------------------------
# wallet commands
# ---------------------------------------------------------------------------


def test_wallet_list_empty(fresh_store):
    result = runner.invoke(app, ["wallet", "list"])
    assert result.exit_code == 0
    assert "No wallets" in result.output


def test_wallet_list_with_wallet(fresh_store):
    asyncio.run(_create_wallet("mywallet"))
    result = runner.invoke(app, ["wallet", "list"])
    assert result.exit_code == 0
    assert "mywallet" in result.output


def test_wallet_create(fresh_store):
    result = runner.invoke(app, ["wallet", "create", "test1"])
    assert result.exit_code == 0
    assert "Wallet Created" in result.output


def test_wallet_info(fresh_store):
    asyncio.run(_create_wallet("test1"))
    with patch.object(Wallet, "utxos_update", new_callable=AsyncMock):
        result = runner.invoke(app, ["wallet", "info", "test1"])
    assert result.exit_code == 0
    assert "test1" in result.output


def test_wallet_balance(fresh_store):
    asyncio.run(_create_wallet("test1"))
    with patch.object(Wallet, "utxos_update", new_callable=AsyncMock):
        result = runner.invoke(app, ["wallet", "balance", "test1"])
    assert result.exit_code == 0


def test_wallet_rename(fresh_store):
    asyncio.run(_create_wallet("test1"))
    result = runner.invoke(app, ["wallet", "rename", "test1", "test2"])
    assert result.exit_code == 0
    assert "Renamed" in result.output


def test_wallet_delete(fresh_store):
    asyncio.run(_create_wallet("test1"))
    result = runner.invoke(app, ["wallet", "delete", "test1", "--yes"])
    assert result.exit_code == 0
    assert "deleted" in result.output


def test_wallet_delete_nonexistent(fresh_store):
    result = runner.invoke(app, ["wallet", "delete", "nonexistent", "--yes"])
    assert result.exit_code == 1


def test_wallet_find(fresh_store):
    w = asyncio.run(_create_wallet("test1"))

    async def _get_addr():
        k = await w.get_key()
        return k.address

    addr = asyncio.run(_get_addr())
    result = runner.invoke(app, ["wallet", "find", addr])
    assert result.exit_code == 0
    assert "test1" in result.output


def test_wallet_export(fresh_store):
    asyncio.run(_create_wallet("test1"))
    result = runner.invoke(app, ["wallet", "export", "test1"])
    assert result.exit_code == 0
    # xpub-like string starts with xpub or contains key material
    assert len(result.output.strip()) > 20


def test_wallet_info_nonexistent(fresh_store):
    result = runner.invoke(app, ["wallet", "info", "nonexistent"])
    assert result.exit_code == 1


def test_wallet_scan(fresh_store):
    asyncio.run(_create_wallet("test1"))
    with patch.object(Wallet, "scan", new_callable=AsyncMock):
        result = runner.invoke(app, ["wallet", "scan", "test1"])
    assert result.exit_code == 0


# ---------------------------------------------------------------------------
# address commands
# ---------------------------------------------------------------------------


def test_address_list(fresh_store):
    asyncio.run(_create_wallet("test1"))
    result = runner.invoke(app, ["address", "list", "test1"])
    assert result.exit_code == 0
    assert "Addresses" in result.output


def test_address_new(fresh_store):
    asyncio.run(_create_wallet("test1"))
    result = runner.invoke(app, ["address", "new", "test1"])
    assert result.exit_code == 0
    assert "t1" in result.output


def test_address_new_change(fresh_store):
    asyncio.run(_create_wallet("test1"))
    result_recv = runner.invoke(app, ["address", "new", "test1"])
    result_chg = runner.invoke(app, ["address", "new", "test1", "--change"])
    assert result_chg.exit_code == 0
    # Change address should differ from the receive address
    recv_addr = result_recv.output.strip()
    chg_addr = result_chg.output.strip()
    assert recv_addr != chg_addr


def test_address_identity(fresh_store):
    asyncio.run(_create_wallet("test1"))
    result = runner.invoke(app, ["address", "identity", "test1"])
    assert result.exit_code == 0
    assert "FluxID" in result.output


def test_address_sign(fresh_store):
    asyncio.run(_create_wallet("test1"))
    result = runner.invoke(app, ["address", "sign", "test1", "hello"])
    assert result.exit_code == 0
    assert "Signature" in result.output


def test_address_sign_fluxid(fresh_store):
    asyncio.run(_create_wallet("test1"))
    result = runner.invoke(app, ["address", "sign", "test1", "hello", "--fluxid"])
    assert result.exit_code == 0
    # FluxID address starts with "1" (Bitcoin mainnet format)
    assert "1" in result.output


def test_address_verify_valid(fresh_store):
    w = asyncio.run(_create_wallet("test1"))

    async def _sign():
        k = await w.get_key()
        hdkey = k.key()
        assert hdkey is not None
        sig, _pub = sign_message("hello", hdkey)
        return k.address, base64.b64encode(sig).decode()

    addr, sig_b64 = asyncio.run(_sign())
    result = runner.invoke(app, ["address", "verify", addr, "hello", sig_b64])
    assert result.exit_code == 0
    assert "Valid" in result.output


def test_address_verify_invalid(fresh_store):
    w = asyncio.run(_create_wallet("test1"))

    async def _sign():
        k = await w.get_key()
        hdkey = k.key()
        assert hdkey is not None
        sig, _pub = sign_message("hello", hdkey)
        return k.address, base64.b64encode(sig).decode()

    addr, sig_b64 = asyncio.run(_sign())
    result = runner.invoke(app, ["address", "verify", addr, "wrong", sig_b64])
    assert result.exit_code == 1
    assert "Invalid" in result.output or "Error" in result.output


# ---------------------------------------------------------------------------
# tx commands
# ---------------------------------------------------------------------------


def test_tx_list(fresh_store):
    asyncio.run(_create_wallet("test1"))
    result = runner.invoke(app, ["tx", "list", "test1"])
    assert result.exit_code == 0
    assert "No transactions" in result.output


def test_tx_utxos(fresh_store):
    asyncio.run(_create_wallet("test1"))
    with patch.object(Wallet, "utxos_update", new_callable=AsyncMock):
        result = runner.invoke(app, ["tx", "utxos", "test1"])
    assert result.exit_code == 0
    assert "No UTXOs" in result.output


def test_tx_send(fresh_store):
    w = asyncio.run(_create_wallet_with_utxos("test1"))

    async def _get_dest():
        k = await w.new_key()
        return k.address

    dest = asyncio.run(_get_dest())
    result = runner.invoke(app, ["tx", "send", "test1", dest, "0.5", "--yes", "--fee", "10000"])
    assert result.exit_code == 0
    # Should output raw hex (a long hex string)
    out = result.output.strip()
    assert len(out) > 50


def test_tx_send_decode(fresh_store):
    w = asyncio.run(_create_wallet_with_utxos("test1"))

    async def _get_dest():
        k = await w.new_key()
        return k.address

    dest = asyncio.run(_get_dest())
    result = runner.invoke(
        app,
        ["tx", "send", "test1", dest, "0.5", "--yes", "--fee", "10000", "--decode"],
    )
    assert result.exit_code == 0
    assert "Transaction" in result.output


def test_tx_shield(fresh_store):
    asyncio.run(_create_wallet("test1"))
    result = runner.invoke(app, ["tx", "shield", "test1", "1.0"])
    assert result.exit_code == 1
    assert "not supported" in result.output


def test_tx_decode(fresh_store):
    w = asyncio.run(_create_wallet_with_utxos("test1"))

    async def _build_tx():
        k = await w.new_key()
        wt = await w.send([(k.address, 50_000_000)], fee=10000, offline=True)
        return wt.tx.raw_hex()

    raw_hex = asyncio.run(_build_tx())
    result = runner.invoke(app, ["tx", "decode", raw_hex])
    assert result.exit_code == 0
    assert "Transaction" in result.output


def test_tx_send_insufficient(fresh_store):
    asyncio.run(_create_wallet_with_utxos("test1"))
    # 99999 FLUX is way more than the 1 FLUX in the wallet
    result = runner.invoke(
        app,
        [
            "tx",
            "send",
            "test1",
            "t1Kef1MwEoZFQpnMEkPyEqibiHGfaLS4GYo",
            "99999",
            "--yes",
            "--fee",
            "10000",
        ],
    )
    assert result.exit_code == 1


# ---------------------------------------------------------------------------
# db commands
# ---------------------------------------------------------------------------


def test_db_info(fresh_store):
    result = runner.invoke(app, ["db", "info"])
    assert result.exit_code == 0
    assert "Wallet File" in result.output


def _invoke_shielded_send(args: list[str]) -> AsyncMock:
    """Invoke `tx send` to a z-address with the shielded handler mocked out."""
    sent = AsyncMock()
    with (
        patch("fluxwallet.cli.SHIELDED_AVAILABLE", True),
        patch("fluxwallet.cli._tx_send_shielded", sent),
    ):
        result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    return sent


def test_tx_send_shielded_zero_fee_not_coerced(fresh_store):
    asyncio.run(_create_wallet_with_utxos("test1"))
    sent = _invoke_shielded_send(
        ["tx", "send", "test1", "za1testaddress", "1.0", "--yes", "--fee", "0"],
    )
    assert sent.await_args.kwargs["fee"] == 0


def test_tx_send_shielded_default_fee(fresh_store):
    asyncio.run(_create_wallet_with_utxos("test1"))
    sent = _invoke_shielded_send(["tx", "send", "test1", "za1testaddress", "1.0", "--yes"])
    assert sent.await_args.kwargs["fee"] == 10000


def test_tx_send_warns_on_absorbed_dust_change(fresh_store):
    w = asyncio.run(_create_wallet_with_utxos("test1"))
    dest = asyncio.run(w.new_key()).address
    # The 1 FLUX UTXO leaves 500 sat of change, below the dust limit.
    result = runner.invoke(app, ["tx", "send", "test1", dest, "0.999995", "--yes", "--fee", "0"])
    assert result.exit_code == 0, result.output
    assert "Warning:" in result.output
    assert "dust limit" in result.output


def test_tx_send_no_warning_when_fee_honoured(fresh_store):
    w = asyncio.run(_create_wallet_with_utxos("test1"))
    dest = asyncio.run(w.new_key()).address
    result = runner.invoke(app, ["tx", "send", "test1", dest, "0.5", "--yes", "--fee", "10000"])
    assert result.exit_code == 0, result.output
    assert "Warning:" not in result.output


def _accept_broadcasts(monkeypatch):
    """Make broadcasts succeed locally with a txid derived from the raw tx."""

    async def _send(self, rawtx, *a, **k):
        return SimpleNamespace(txid=hashlib.sha256(rawtx.encode()).hexdigest())

    monkeypatch.setattr(Service, "sendrawtransaction", _send)


def test_tx_split_creates_utxos(fresh_store, monkeypatch):
    asyncio.run(_create_wallet_with_utxos("test1"))
    _accept_broadcasts(monkeypatch)

    result = runner.invoke(
        app, ["tx", "split", "test1", "--count", "3", "--size", "0.1", "--fee", "0", "--delay", "0", "--yes"]
    )
    assert result.exit_code == 0, result.output
    assert "Split Complete" in result.output
    assert result.output.count("[1/3]") == 1
    assert "[3/3]" in result.output


def test_tx_split_reports_partial_progress(fresh_store, monkeypatch):
    asyncio.run(_create_wallet_with_utxos("test1"))   # holds 1 FLUX
    _accept_broadcasts(monkeypatch)

    # Ask for more than the balance covers: the run must stop and say what landed.
    result = runner.invoke(
        app, ["tx", "split", "test1", "--count", "20", "--size", "0.3", "--fee", "0", "--delay", "0", "--yes"]
    )
    assert result.exit_code == 1
    assert "Split Incomplete" in result.output
    assert "[3/20]" in result.output


def test_tx_send_from_address_pins_input(fresh_store):
    w = asyncio.run(_create_wallet_with_utxos("test1"))
    funded = asyncio.run(w.utxos())[0].address
    dest = asyncio.run(w.new_key()).address

    result = runner.invoke(
        app, ["tx", "send", "test1", dest, "0.5", "--fee", "0", "--from-address", funded, "--yes"]
    )
    assert result.exit_code == 0, result.output


def test_tx_send_from_unknown_address_errors(fresh_store):
    w = asyncio.run(_create_wallet_with_utxos("test1"))
    dest = asyncio.run(w.new_key()).address

    result = runner.invoke(
        app,
        ["tx", "send", "test1", dest, "0.5", "--from-address", "t1NotInThisWalletAtAll111111111111", "--yes"],
    )
    assert result.exit_code == 1
    assert "not found in wallet" in result.output.lower()
