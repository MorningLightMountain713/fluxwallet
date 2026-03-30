"""Tests for the flat-file wallet store and LMDB cache."""

import os
import secrets
from datetime import UTC, datetime, timedelta

import pytest

from fluxwallet.cache_store import CacheStore
from fluxwallet.migrate import migrate_sqlite_to_store
from fluxwallet.secure_mem import SecureBuffer, secure_wipe, sodium_init
from fluxwallet.wallet_file import (
    load_wallet,
    save_wallet,
)
from fluxwallet.wallet_store import (
    StoredKey,
    StoredTransaction,
    StoredTxOutput,
    StoredWallet,
    WalletStore,
    _validate_wallet_name,
)


class TestWalletStore:
    def test_add_and_get_wallet(self):
        store = WalletStore()
        wid = store.add_wallet(StoredWallet(id=0, name="test", network_name="flux"))
        w_by_name = store.get_wallet(name="test")
        assert w_by_name is not None
        assert w_by_name.id == wid
        w_by_id = store.get_wallet(wallet_id=wid)
        assert w_by_id is not None
        assert w_by_id.name == "test"
        assert store.wallet_exists("test")

    def test_duplicate_wallet_rejected(self):
        store = WalletStore()
        store.add_wallet(StoredWallet(id=0, name="test"))
        with pytest.raises(ValueError, match="already exists"):
            store.add_wallet(StoredWallet(id=0, name="test"))

    def test_delete_wallet_cascades(self):
        store = WalletStore()
        wid = store.add_wallet(StoredWallet(id=0, name="test"))
        store.add_key(StoredKey(id=0, wallet_id=wid, address="t1abc"))
        store.add_transaction(StoredTransaction(id=0, wallet_id=wid, txid=b"\x01" * 32))
        store.delete_wallet(wid)
        assert not store.wallet_exists("test")
        assert len(store.keys) == 0
        assert len(store.transactions) == 0

    def test_rename_wallet(self):
        store = WalletStore()
        wid = store.add_wallet(StoredWallet(id=0, name="old"))
        store.rename_wallet(wid, "new")
        assert store.get_wallet(name="new") is not None
        assert not store.wallet_exists("old")

    def test_key_crud(self):
        store = WalletStore()
        wid = store.add_wallet(StoredWallet(id=0, name="w"))
        kid = store.add_key(StoredKey(id=0, wallet_id=wid, address="t1x", wif="L1x", balance=100))
        k_by_addr = store.get_key(address="t1x")
        assert k_by_addr is not None
        assert k_by_addr.id == kid
        k_by_wif = store.get_key(wif="L1x")
        assert k_by_wif is not None
        assert k_by_wif.id == kid
        k_by_id = store.get_key(key_id=kid)
        assert k_by_id is not None
        assert k_by_id.balance == 100

    def test_key_filters(self):
        store = WalletStore()
        wid = store.add_wallet(StoredWallet(id=0, name="w"))
        store.add_key(StoredKey(id=0, wallet_id=wid, is_private=True, used=False, balance=100))
        store.add_key(StoredKey(id=0, wallet_id=wid, is_private=False, used=True, balance=0))
        assert len(store.get_keys(wid, is_private=True)) == 1
        assert len(store.get_keys(wid, used=True)) == 1
        assert len(store.get_keys(wid, has_balance=True)) == 1

    def test_utxo_selection_randomized(self):
        store = WalletStore()
        wid = store.add_wallet(StoredWallet(id=0, name="w"))
        kid = store.add_key(StoredKey(id=0, wallet_id=wid, address="t1x"))
        for i in range(5):
            store.add_transaction(
                StoredTransaction(
                    id=0,
                    wallet_id=wid,
                    txid=bytes([i]) * 32,
                    confirmations=10,
                    outputs=[StoredTxOutput(output_n=0, key_id=kid, value=50000)],
                )
            )
        selected = store.select_utxos(wid, 40000)
        assert len(selected) == 1
        assert selected[0][1].value == 50000

    def test_utxo_locking(self):
        store = WalletStore()
        wid = store.add_wallet(StoredWallet(id=0, name="w"))
        kid = store.add_key(StoredKey(id=0, wallet_id=wid))
        store.add_transaction(
            StoredTransaction(
                id=0,
                wallet_id=wid,
                txid=b"\x01" * 32,
                confirmations=10,
                outputs=[
                    StoredTxOutput(output_n=0, key_id=kid, value=50000),
                    StoredTxOutput(output_n=1, key_id=kid, value=60000),
                ],
            )
        )
        selected = store.select_utxos(wid, 40000)
        store.lock_utxos(selected)
        remaining = store.get_utxos(wid)
        assert len(remaining) == 1

    def test_mark_output_spent(self):
        store = WalletStore()
        wid = store.add_wallet(StoredWallet(id=0, name="w"))
        kid = store.add_key(StoredKey(id=0, wallet_id=wid))
        tid = store.add_transaction(
            StoredTransaction(
                id=0,
                wallet_id=wid,
                txid=b"\x01" * 32,
                confirmations=10,
                outputs=[StoredTxOutput(output_n=0, key_id=kid, value=50000)],
            )
        )
        store.mark_output_spent(tid, 0, b"\x02" * 32, 0)
        assert store.transactions[tid].outputs[0].spent is True

    def test_name_validation(self):
        with pytest.raises(ValueError):
            _validate_wallet_name("")
        with pytest.raises(ValueError):
            _validate_wallet_name("<script>alert(1)</script>")
        with pytest.raises(ValueError):
            _validate_wallet_name("a" * 81)
        _validate_wallet_name("valid-wallet_name.1")


class TestWalletFilePersistence:
    def test_save_load_round_trip(self, tmp_path):
        store = WalletStore()
        store.add_wallet(StoredWallet(id=0, name="test", network_name="flux"))
        store.add_key(StoredKey(id=0, wallet_id=1, address="t1abc", private=b"\xaa" * 32))

        path = str(tmp_path / "test.fxwl")
        store.save("password123", path=path)

        store2 = WalletStore()
        store2.load(path, "password123")
        assert store2.wallet_exists("test")
        loaded_key = store2.get_key(address="t1abc")
        assert loaded_key is not None
        assert loaded_key.private == b"\xaa" * 32

    def test_wrong_password_rejected(self, tmp_path):
        path = str(tmp_path / "test.fxwl")
        save_wallet(path, {"data": "secret"}, "correct")
        with pytest.raises(Exception):  # noqa: B017
            load_wallet(path, "wrong")

    def test_no_plaintext_leak(self, tmp_path):
        path = str(tmp_path / "test.fxwl")
        save_wallet(path, {"name": "secret_wallet_name"}, "pw")
        with open(path, "rb") as f:
            raw = f.read()
        assert b"secret_wallet_name" not in raw


class TestCacheStore:
    def test_transaction_round_trip(self, tmp_path):
        enc_key = secrets.token_bytes(32)
        with CacheStore(str(tmp_path / "cache"), encryption_key=enc_key) as cache:
            txid = b"\x01" * 32
            cache.put_transaction(txid, {"fee": 5000, "confirmations": 10})
            tx = cache.get_transaction(txid)
            assert tx is not None
            assert tx["fee"] == 5000

    def test_encrypted_values(self, tmp_path):
        enc_key = secrets.token_bytes(32)
        cache_path = str(tmp_path / "cache")
        with CacheStore(cache_path, encryption_key=enc_key) as cache:
            cache.put_address("t1abc", {"balance": 999999})
        with open(os.path.join(cache_path, "data.mdb"), "rb") as f:
            raw = f.read()
        assert b"999999" not in raw

    def test_wrong_key_rejected(self, tmp_path):
        key1 = secrets.token_bytes(32)
        key2 = secrets.token_bytes(32)
        cache_path = str(tmp_path / "cache")
        with CacheStore(cache_path, encryption_key=key1) as cache:
            cache.put_transaction(b"\x01" * 32, {"test": True})
        with CacheStore(cache_path, encryption_key=key2) as cache, pytest.raises(Exception):  # noqa: B017
            cache.get_transaction(b"\x01" * 32)

    def test_var_ttl_expiry(self, tmp_path):
        with CacheStore(str(tmp_path / "cache")) as cache:
            past = datetime.now(UTC) - timedelta(hours=1)
            cache.put_var("old", "flux", "expired", expires=past)
            assert cache.get_var("old", "flux") is None

            future = datetime.now(UTC) + timedelta(hours=1)
            cache.put_var("new", "flux", "valid", expires=future)
            assert cache.get_var("new", "flux") == "valid"

    def test_clear(self, tmp_path):
        with CacheStore(str(tmp_path / "cache")) as cache:
            cache.put_transaction(b"\x01" * 32, {"x": 1})
            cache.put_address("t1abc", {"y": 2})
            cache.clear()
            assert cache.get_transaction(b"\x01" * 32) is None
            assert cache.get_address("t1abc") is None


class TestSecureMemory:
    def test_buffer_round_trip(self):
        sodium_init()
        with SecureBuffer(32) as buf:
            buf.write(b"\xcc" * 32)
            assert buf.read() == b"\xcc" * 32

    def test_buffer_close(self):
        sodium_init()
        buf = SecureBuffer(16)
        buf.close()
        assert buf.closed
        with pytest.raises(RuntimeError):
            buf.read()

    def test_wipe_bytearray(self):
        ba = bytearray(b"sensitive")
        secure_wipe(ba)
        assert ba == bytearray(9)

    def test_wipe_rejects_bytes(self):
        with pytest.raises(TypeError):
            secure_wipe(b"immutable")  # type: ignore[invalid-argument-type]


class TestMigration:
    def test_migrate_backup_db(self, tmp_path):
        db_path = os.path.expanduser(
            "~/code/flux/backups/fluxwallet-2026-03-21-pre-encryption-overhaul/fluxwallet.sqlite"
        )
        if not os.path.exists(db_path):
            pytest.skip("Backup database not available")

        store = migrate_sqlite_to_store(db_path)
        assert len(store.wallets) == 12
        assert len(store.keys) == 189
        assert len(store.transactions) == 968

        path = str(tmp_path / "migrated.fxwl")
        store.save("test_pw", path=path)

        store2 = WalletStore()
        store2.load(path, "test_pw")
        assert len(store2.wallets) == 12
        assert len(store2.keys) == 189
