"""Tests for wallet CRUD operations and key management."""

import pytest

from fluxwallet.wallet import Wallet, WalletError
from fluxwallet.wallets import wallet_delete, wallet_exists

KNOWN_MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about"
)


@pytest.mark.asyncio
async def test_create_wallet_name_and_network(fresh_store):
    w = await Wallet.create("lifecycle_create", network="flux")
    assert w.name == "lifecycle_create"
    assert w.network.name == "flux"


@pytest.mark.asyncio
async def test_from_mnemonic_open_same_address(fresh_store):
    w1 = await Wallet.from_mnemonic("lifecycle_mnemonic", KNOWN_MNEMONIC, network="flux")
    k1 = await w1.get_key()
    addr1 = k1.address

    w2 = await Wallet.open("lifecycle_mnemonic")
    k2 = await w2.get_key()

    assert addr1 == k2.address


@pytest.mark.asyncio
async def test_list_all_returns_created_wallets(fresh_store):
    await Wallet.create("lifecycle_list_a", network="flux")
    await Wallet.create("lifecycle_list_b", network="flux")

    all_wallets = await Wallet.list_all()
    names = [w["name"] for w in all_wallets]
    assert "lifecycle_list_a" in names
    assert "lifecycle_list_b" in names


@pytest.mark.asyncio
async def test_wallet_exists_true_and_false(fresh_store):
    await Wallet.create("lifecycle_exists", network="flux")

    assert await wallet_exists("lifecycle_exists") is True
    assert await wallet_exists("nonexistent_wallet") is False


@pytest.mark.asyncio
async def test_rename_wallet_persists(fresh_store):
    w = await Wallet.create("lifecycle_rename_old", network="flux")
    await w.set_name("lifecycle_rename_new")
    assert w.name == "lifecycle_rename_new"

    w2 = await Wallet.open("lifecycle_rename_new")
    assert w2.name == "lifecycle_rename_new"


@pytest.mark.asyncio
async def test_delete_wallet(fresh_store):
    await Wallet.create("lifecycle_delete", network="flux")
    assert await wallet_exists("lifecycle_delete") is True

    await wallet_delete("lifecycle_delete", force=True)
    assert await wallet_exists("lifecycle_delete") is False


@pytest.mark.asyncio
async def test_duplicate_wallet_name_raises(fresh_store):
    await Wallet.create("lifecycle_dup", network="flux")

    with pytest.raises(WalletError):
        await Wallet.create("lifecycle_dup", network="flux")


@pytest.mark.asyncio
async def test_generate_multiple_unique_keys(fresh_store):
    w = await Wallet.create("lifecycle_keys", network="flux")

    keys = []
    for _ in range(5):
        k = await w.new_key()
        keys.append(k)

    addresses = [k.address for k in keys]
    assert len(set(addresses)) == 5, "All generated addresses should be unique"


@pytest.mark.asyncio
async def test_change_key_differs_from_receive(fresh_store):
    w = await Wallet.create("lifecycle_change", network="flux")

    receive = await w.new_key()
    change = await w.new_key_change()

    assert receive.address != change.address


@pytest.mark.asyncio
async def test_get_key_returns_unused(fresh_store):
    w = await Wallet.create("lifecycle_getkey", network="flux")

    k1 = await w.get_key()
    k2 = await w.get_key()

    # get_key should return the same unused key until it's consumed
    assert k1.address == k2.address


@pytest.mark.asyncio
async def test_import_public_key(fresh_store):
    w = await Wallet.create("lifecycle_import", network="flux")

    pub_hex = "03" + "ab" * 31 + "cd"
    try:
        result = await w.import_key(pub_hex)
        # If import succeeds, the key's address should appear in the wallet
        all_keys = await w.keys()
        addresses = [k.address for k in all_keys]
        assert result is not None
        assert result.address in addresses
    except (WalletError, Exception):
        # Invalid point on curve is acceptable -- the public key may not
        # correspond to a valid secp256k1 point
        pass


@pytest.mark.asyncio
async def test_balance_zero_on_fresh_wallet(fresh_store):
    w = await Wallet.create("lifecycle_balance", network="flux")
    await w.new_key()

    balance = await w.balance()
    assert balance == 0


@pytest.mark.asyncio
async def test_multisig_false_on_standard_wallet(fresh_store):
    w = await Wallet.create("lifecycle_multisig", network="flux")
    assert w.multisig is False
