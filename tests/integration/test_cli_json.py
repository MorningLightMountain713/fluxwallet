"""Integration tests for the fluxwallet CLI --json output mode.

Every test invokes the CLI with --json and asserts on the structured
response envelope: {"ok": true, "data": {...}} or {"ok": false, "error": "..."}.
All wallet data is in-memory via the fresh_store fixture.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from typer.testing import CliRunner

from fluxwallet.cli import app
from fluxwallet.wallet import Wallet

runner = CliRunner()


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _json(args: list[str], *, input: str | None = None) -> dict:
    """Invoke the CLI with --json and return parsed output."""
    result = runner.invoke(app, ["--json", *args], input=input)
    assert result.output.strip(), f"Empty output for: {args}"
    return json.loads(result.output)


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
# envelope structure
# ---------------------------------------------------------------------------


def test_json_success_envelope(fresh_store):
    data = _json(["mnemonic"])
    assert data["ok"] is True
    assert "data" in data
    assert "error" not in data


def test_json_error_envelope(fresh_store):
    data = _json(["wallet", "info", "nonexistent"])
    assert data["ok"] is False
    assert "error" in data
    assert "data" not in data


# ---------------------------------------------------------------------------
# mnemonic
# ---------------------------------------------------------------------------


def test_mnemonic_json(fresh_store):
    data = _json(["mnemonic"])
    assert data["ok"] is True
    assert data["data"]["words"] == 24
    words = data["data"]["mnemonic"].split()
    assert len(words) == 24


def test_mnemonic_12_json(fresh_store):
    data = _json(["mnemonic", "--words", "12"])
    assert data["ok"] is True
    assert data["data"]["words"] == 12
    words = data["data"]["mnemonic"].split()
    assert len(words) == 12


# ---------------------------------------------------------------------------
# wallet lifecycle
# ---------------------------------------------------------------------------


def test_wallet_create_json(fresh_store, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    data = _json(["wallet", "create", "test1"])
    assert data["ok"] is True
    d = data["data"]
    assert d["name"] == "test1"
    assert d["network"] == "flux"
    assert d["address"].startswith("t1")
    assert "mnemonic_file" in d
    assert "mnemonic" not in d


def test_wallet_create_show_mnemonic_json(fresh_store, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    data = _json(["wallet", "create", "test1", "--show-mnemonic"])
    assert data["ok"] is True
    d = data["data"]
    assert "mnemonic" in d
    assert len(d["mnemonic"].split()) == 24
    assert "mnemonic_file" in d


def test_wallet_create_writes_mnemonic_file(fresh_store, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    data = _json(["wallet", "create", "test1", "--show-mnemonic"])
    mnemonic = data["data"]["mnemonic"]

    mnemonic_dir = tmp_path / "mnemonics"
    mnemonic_file = mnemonic_dir / "test1-mnemonic.txt"
    assert mnemonic_file.exists()
    assert mnemonic_file.read_text().strip() == mnemonic
    assert oct(mnemonic_file.stat().st_mode & 0o777) == "0o600"
    assert oct(mnemonic_dir.stat().st_mode & 0o777) == "0o700"
    # The seed must never land in whatever directory the user ran from.
    assert not (tmp_path / "test1-mnemonic.txt").exists()


def test_wallet_list_empty_json(fresh_store):
    data = _json(["wallet", "list"])
    assert data["ok"] is True
    assert data["data"]["wallets"] == []


def test_wallet_list_json(fresh_store):
    asyncio.run(_create_wallet("mywallet"))
    data = _json(["wallet", "list"])
    assert data["ok"] is True
    wallets = data["data"]["wallets"]
    assert len(wallets) == 1
    assert wallets[0]["name"] == "mywallet"
    assert wallets[0]["network"] == "flux"


def test_wallet_info_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    with patch.object(Wallet, "utxos_update", new_callable=AsyncMock):
        data = _json(["wallet", "info", "test1"])
    assert data["ok"] is True
    d = data["data"]
    assert d["name"] == "test1"
    assert d["network"] == "flux"
    assert d["scheme"] == "bip32"
    assert d["multisig"] is False
    assert "balance" in d
    assert "balance_sats" in d
    assert d["address"].startswith("t1")


def test_wallet_info_nonexistent_json(fresh_store):
    data = _json(["wallet", "info", "nonexistent"])
    assert data["ok"] is False
    assert "error" in data


def test_wallet_balance_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    with patch.object(Wallet, "utxos_update", new_callable=AsyncMock):
        data = _json(["wallet", "balance", "test1"])
    assert data["ok"] is True
    d = data["data"]
    assert d["wallet"] == "test1"
    assert d["balance_sats"] == 0


def test_wallet_rename_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    data = _json(["wallet", "rename", "test1", "test2"])
    assert data["ok"] is True
    assert data["data"]["old_name"] == "test1"
    assert data["data"]["new_name"] == "test2"


def test_wallet_find_json(fresh_store):
    w = asyncio.run(_create_wallet("test1"))
    addr = asyncio.run(w.get_key()).address
    data = _json(["wallet", "find", addr])
    assert data["ok"] is True
    assert data["data"]["wallet"] == "test1"


def test_wallet_find_not_found_json(fresh_store):
    data = _json(["wallet", "find", "t1NotARealAddressAtAll12345678"])
    assert data["ok"] is True
    assert data["data"]["found"] is False


def test_wallet_delete_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    data = _json(["wallet", "delete", "test1", "--force"])
    assert data["ok"] is True
    assert data["data"]["deleted"] == "test1"


def test_wallet_delete_requires_force_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    data = _json(["wallet", "delete", "test1"])
    assert data["ok"] is False
    assert "force" in data["error"].lower()


def test_wallet_scan_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    with patch.object(Wallet, "scan", new_callable=AsyncMock):
        data = _json(["wallet", "scan", "test1"])
    assert data["ok"] is True
    assert "balance" in data["data"]
    assert "balance_sats" in data["data"]


def test_wallet_export_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    data = _json(["wallet", "export", "test1"])
    assert data["ok"] is True
    assert data["data"]["type"] == "public"
    assert "key" in data["data"]


# ---------------------------------------------------------------------------
# address commands
# ---------------------------------------------------------------------------


def test_address_list_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    data = _json(["address", "list", "test1"])
    assert data["ok"] is True
    d = data["data"]
    assert isinstance(d["addresses"], list)
    assert "receive" in d
    assert "change" in d


def test_address_new_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    data = _json(["address", "new", "test1"])
    assert data["ok"] is True
    assert data["data"]["address"].startswith("t1")
    assert data["data"]["type"] == "receive"


def test_address_new_change_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    data = _json(["address", "new", "test1", "--change"])
    assert data["ok"] is True
    assert data["data"]["type"] == "change"


def test_address_identity_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    data = _json(["address", "identity", "test1"])
    assert data["ok"] is True
    assert "fluxid" in data["data"]
    assert data["data"]["wallet"] == "test1"


def test_address_sign_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    data = _json(["address", "sign", "test1", "hello world"])
    assert data["ok"] is True
    assert "address" in data["data"]
    assert "signature" in data["data"]


def test_address_sign_verify_roundtrip_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    sign_data = _json(["address", "sign", "test1", "test message"])
    assert sign_data["ok"] is True

    addr = sign_data["data"]["address"]
    sig = sign_data["data"]["signature"]
    verify_data = _json(["address", "verify", addr, "test message", sig])
    assert verify_data["ok"] is True
    assert verify_data["data"]["valid"] is True


def test_address_verify_invalid_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    sign_data = _json(["address", "sign", "test1", "hello"])
    assert sign_data["ok"] is True

    addr = sign_data["data"]["address"]
    sig = sign_data["data"]["signature"]
    verify_data = _json(["address", "verify", addr, "wrong message", sig])
    assert verify_data["ok"] is True
    assert verify_data["data"]["valid"] is False


# ---------------------------------------------------------------------------
# tx commands
# ---------------------------------------------------------------------------


def test_tx_list_empty_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    data = _json(["tx", "list", "test1"])
    assert data["ok"] is True
    assert data["data"]["transactions"] == []


def test_tx_utxos_empty_json(fresh_store):
    asyncio.run(_create_wallet("test1"))
    with patch.object(Wallet, "utxos_update", new_callable=AsyncMock):
        data = _json(["tx", "utxos", "test1"])
    assert data["ok"] is True
    assert data["data"]["utxos"] == []


def test_tx_send_json(fresh_store):
    w = asyncio.run(_create_wallet_with_utxos("test1"))
    dest = asyncio.run(w.new_key()).address
    data = _json(["tx", "send", "test1", dest, "0.5", "--fee", "10000"])
    assert data["ok"] is True
    assert "raw_hex" in data["data"]
    assert len(data["data"]["raw_hex"]) > 50


def test_tx_send_insufficient_json(fresh_store):
    w = asyncio.run(_create_wallet_with_utxos("test1"))
    dest = asyncio.run(w.new_key()).address
    data = _json(["tx", "send", "test1", dest, "99999", "--fee", "10000"])
    assert data["ok"] is False
    assert "error" in data


def test_tx_fanout_json(fresh_store):
    """The outpoints are the deliverable, so they must survive into --json output."""
    w = asyncio.run(_create_wallet_with_utxos("test1"))
    dest = asyncio.run(w.new_key()).address

    with patch(
        "fluxwallet.services.core.Service.sendrawtransaction",
        new=AsyncMock(return_value=SimpleNamespace(txid="cc" * 32)),
    ):
        data = _json(["tx", "fanout", "test1", dest, "-n", "4", "--size", "0.25", "--fee", "0", "-y"])

    assert data["ok"] is True, data
    d = data["data"]
    assert len(d["vouts"]) == 4
    assert d["created"] == 4
    assert d["requested"] == 4
    assert d["verified"] is False, "nothing was read back without --wait-confirm"
    assert d["outpoints"] == [f"{d['txid']} {n}" for n in d["vouts"]]
    assert d["error"] is None


def test_tx_fanout_dry_run_json(fresh_store):
    """--dry-run must report a full result while proving nothing was sent."""
    w = asyncio.run(_create_wallet_with_utxos("test1"))
    dest = asyncio.run(w.new_key()).address
    send = AsyncMock(return_value=SimpleNamespace(txid="cc" * 32))

    with patch("fluxwallet.services.core.Service.sendrawtransaction", new=send):
        data = _json([
            "tx", "fanout", "test1", dest, "-n", "4", "--size", "0.25", "--fee", "0", "--dry-run",
        ])

    assert data["ok"] is True, data
    d = data["data"]
    send.assert_not_awaited()
    assert d["dry_run"] is True
    assert d["rawtx"], "the hex is the deliverable of a dry run"
    assert len(d["vouts"]) == 4
    assert d["created"] == 4
    assert d["verified"] is False
    assert d["error"] is None


def test_tx_fanout_dry_run_needs_no_confirmation_prompt(fresh_store):
    """Nothing is spent, so --dry-run must work without -y."""
    w = asyncio.run(_create_wallet_with_utxos("test1"))
    dest = asyncio.run(w.new_key()).address

    data = _json([
        "tx", "fanout", "test1", dest, "-n", "4", "--size", "0.25", "--fee", "0", "--dry-run",
    ])

    assert data["ok"] is True, data
    assert data["data"]["dry_run"] is True


def test_tx_fanout_failure_envelope_still_carries_the_txid(fresh_store):
    """A broadcast that cannot be verified is exactly when a human must go and look."""
    w = asyncio.run(_create_wallet_with_utxos("test1"))
    dest = asyncio.run(w.new_key()).address

    async def never_confirms(self, txid, use_cache=True):
        return SimpleNamespace(txid=txid, confirmations=0)

    with (
        patch(
            "fluxwallet.services.core.Service.sendrawtransaction",
            new=AsyncMock(return_value=SimpleNamespace(txid="cc" * 32)),
        ),
        patch("fluxwallet.services.core.Service.get_transaction", never_confirms),
    ):
        data = _json([
            "tx", "fanout", "test1", dest, "-n", "4", "--size", "0.25",
            "--fee", "0", "--wait-confirm", "--confirm-timeout", "0", "-y",
        ])

    assert data["ok"] is False
    assert "never confirmed" in data["error"]
    assert data["txid"]
    assert data["verified"] is False


def test_tx_fanout_insufficient_json(fresh_store):
    w = asyncio.run(_create_wallet_with_utxos("test1"))
    dest = asyncio.run(w.new_key()).address
    data = _json(["tx", "fanout", "test1", dest, "-n", "4", "--size", "9999", "--fee", "0", "-y"])
    assert data["ok"] is False
    assert "error" in data


def test_tx_fanout_rejects_shielded_destination_json(fresh_store):
    """The shielded path is a different transaction entirely; fail rather than guess."""
    asyncio.run(_create_wallet_with_utxos("test1"))
    data = _json(["tx", "fanout", "test1", "za1abc", "-n", "4", "--size", "0.25", "-y"])
    assert data["ok"] is False
    assert "shielded" in data["error"]


def test_tx_decode_json(fresh_store):
    w = asyncio.run(_create_wallet_with_utxos("test1"))

    async def _build():
        k = await w.new_key()
        wt = await w.send([(k.address, 50_000_000)], fee=10000, offline=True)
        return wt.tx.raw_hex()

    raw_hex = asyncio.run(_build())
    data = _json(["tx", "decode", raw_hex])
    assert data["ok"] is True
    d = data["data"]
    assert "txid" in d
    assert "size" in d
    assert "inputs" in d
    assert "outputs" in d
    assert isinstance(d["inputs"], list)
    assert isinstance(d["outputs"], list)


# ---------------------------------------------------------------------------
# db commands
# ---------------------------------------------------------------------------


def test_db_info_json(fresh_store):
    data = _json(["db", "info"])
    assert data["ok"] is True
    d = data["data"]
    assert "path" in d
    assert "exists" in d
    assert "encrypted" in d


# ---------------------------------------------------------------------------
# network
# ---------------------------------------------------------------------------


def test_network_json(fresh_store):
    with patch("fluxwallet.cli.Service") as mock_svc:
        instance = mock_svc.return_value
        instance.blockcount = AsyncMock(return_value=1000000)
        instance.estimatefee = AsyncMock(return_value=10000)
        data = _json(["network"])
    assert data["ok"] is True
    d = data["data"]
    assert d["network"] == "flux"
    assert d["height"] == 1000000
    assert d["fee_sats"] == 10000


# ---------------------------------------------------------------------------
# full lifecycle
# ---------------------------------------------------------------------------


def test_wallet_lifecycle_json(fresh_store, tmp_path, monkeypatch):
    """End-to-end: create -> info -> sign -> verify -> rename -> delete."""
    monkeypatch.chdir(tmp_path)

    # Create
    create = _json(["wallet", "create", "lifecycle", "--show-mnemonic"])
    assert create["ok"] is True
    assert len(create["data"]["mnemonic"].split()) == 24
    assert create["data"]["address"].startswith("t1")

    # Info
    with patch.object(Wallet, "utxos_update", new_callable=AsyncMock):
        info = _json(["wallet", "info", "lifecycle"])
    assert info["ok"] is True
    assert info["data"]["name"] == "lifecycle"
    assert info["data"]["balance_sats"] == 0

    # Sign
    sign = _json(["address", "sign", "lifecycle", "lifecycle test"])
    assert sign["ok"] is True
    sig = sign["data"]["signature"]
    addr = sign["data"]["address"]

    # Verify
    verify = _json(["address", "verify", addr, "lifecycle test", sig])
    assert verify["ok"] is True
    assert verify["data"]["valid"] is True

    # List (should have 1 wallet)
    lst = _json(["wallet", "list"])
    assert lst["ok"] is True
    assert len(lst["data"]["wallets"]) == 1

    # Rename
    rename = _json(["wallet", "rename", "lifecycle", "lifecycle2"])
    assert rename["ok"] is True

    # Delete
    delete = _json(["wallet", "delete", "lifecycle2", "--force"])
    assert delete["ok"] is True
    assert delete["data"]["deleted"] == "lifecycle2"

    # Verify gone
    lst2 = _json(["wallet", "list"])
    assert lst2["data"]["wallets"] == []
