"""Tests for _StoreManager — wallet persistence on first create."""

import pytest

from fluxwallet.wallet.store_access import _StoreManager
from fluxwallet.wallet_store import StoredWallet, WalletStore


@pytest.fixture
def mgr(tmp_path):
    m = _StoreManager()
    m.path = tmp_path / "test.fxwl"
    return m


@pytest.mark.asyncio
async def test_new_store_no_prompt_on_get(mgr):
    mgr.password_prompt = lambda: "testpass"
    store = await mgr.get()
    assert isinstance(store, WalletStore)
    assert mgr.password is None


@pytest.mark.asyncio
async def test_save_prompts_for_password(mgr):
    mgr.password_prompt = lambda: "testpass"
    store = await mgr.get()
    store.add_wallet(StoredWallet(id=0, name="oracle", network_name="flux"))
    await mgr.save()
    assert mgr.password == "testpass"
    assert mgr.path.exists()


@pytest.mark.asyncio
async def test_save_uses_new_password_prompt(mgr):
    mgr.password_prompt = lambda: "wrong"
    mgr.new_password_prompt = lambda: "newpass"
    store = await mgr.get()
    store.add_wallet(StoredWallet(id=0, name="oracle", network_name="flux"))
    await mgr.save()
    assert mgr.password == "newpass"


@pytest.mark.asyncio
async def test_persisted_wallet_reloads(mgr):
    mgr.password_prompt = lambda: "testpass"
    store = await mgr.get()
    store.add_wallet(StoredWallet(id=0, name="oracle", network_name="flux"))
    await mgr.save()

    store2 = WalletStore()
    store2.load(str(mgr.path), "testpass")
    assert store2.wallet_exists("oracle")


@pytest.mark.asyncio
async def test_no_prompt_no_save(mgr):
    store = await mgr.get()
    store.add_wallet(StoredWallet(id=0, name="oracle", network_name="flux"))
    await mgr.save()
    assert not mgr.path.exists()


@pytest.mark.asyncio
async def test_save_stores_master_key(mgr):
    mgr.password_prompt = lambda: "testpass"
    store = await mgr.get()
    store.add_wallet(StoredWallet(id=0, name="w", network_name="flux"))
    await mgr.save()
    assert mgr.master_key is not None
    assert isinstance(mgr.master_key, bytes)


@pytest.mark.asyncio
async def test_reload_with_master_key(mgr):
    mgr.password_prompt = lambda: "testpass"
    store = await mgr.get()
    store.add_wallet(StoredWallet(id=0, name="w", network_name="flux"))
    await mgr.save()

    mgr2 = _StoreManager()
    mgr2.path = mgr.path
    mgr2.master_key = mgr.master_key
    store2 = await mgr2.get()
    assert store2.wallet_exists("w")


@pytest.mark.asyncio
async def test_tpm_generates_random_password_without_prompt(mgr, monkeypatch):
    # With a TPM auth file configured, save must NOT prompt — it generates a
    # random throwaway password (the TPM holds the master key for auto-unlock).
    monkeypatch.setattr(
        "fluxwallet.wallet.store_access.store_key_in_keyring", lambda _: True,
    )
    mgr.tpm_auth_file = str(mgr.path.parent / "tpm-auth-secret")
    store = await mgr.get()
    store.add_wallet(StoredWallet(id=0, name="oracle", network_name="flux"))
    await mgr.save()  # no password_prompt set; must succeed regardless
    assert mgr.password and len(mgr.password) >= 32
    assert mgr.master_key is not None
    assert mgr.path.exists()


@pytest.mark.asyncio
async def test_tpm_random_password_requires_keyring_write(mgr, monkeypatch):
    # If the TPM keyring write fails, the random password was discarded and the
    # wallet would be unopenable — save must fail loudly rather than persist it.
    monkeypatch.setattr(
        "fluxwallet.wallet.store_access.store_key_in_keyring", lambda _: False,
    )
    mgr.tpm_auth_file = str(mgr.path.parent / "tpm-auth-secret")
    store = await mgr.get()
    store.add_wallet(StoredWallet(id=0, name="oracle", network_name="flux"))
    with pytest.raises(RuntimeError, match="TPM keyring write failed"):
        await mgr.save()
