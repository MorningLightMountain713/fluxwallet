"""Tests for wallet-level multisig creation and key management.

The existing test_multisig.py covers low-level address generation
(create_multisig_address, redeemscript structure, etc.). These tests
focus on creating multisig wallets through the Wallet API and verifying
the resulting wallet properties.
"""

import pytest
import pytest_asyncio

from fluxwallet.keys import HDKey, Mnemonic
from fluxwallet.wallet import Wallet, WalletError
from fluxwallet.wallet_store import WalletStore
import fluxwallet.wallet.core as _wmod

MNEMONIC_1 = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about"
)
MNEMONIC_2 = (
    "zoo zoo zoo zoo zoo zoo "
    "zoo zoo zoo zoo zoo wrong"
)

def _hdkey_from_mnemonic(mnemonic: str) -> HDKey:
    """Derive an HDKey master from a mnemonic."""
    seed = Mnemonic().to_seed(mnemonic)
    return HDKey.from_seed(seed, network="flux")


@pytest_asyncio.fixture()
async def multisig_wallet(fresh_store):
    """Create a 2-of-2 multisig wallet with cosigner 0 holding the private key."""
    k1 = _hdkey_from_mnemonic(MNEMONIC_1)
    k2 = _hdkey_from_mnemonic(MNEMONIC_2)

    # cosigner 0 keeps private key; cosigner 1 is public-only
    ms = await Wallet.from_multisig(
        "ms_test",
        [k1, k2.public_master_multisig()],
        sigs_required=2,
        network="flux",
        cosigner_id=0,
    )
    return ms


@pytest.mark.asyncio
async def test_multisig_wallet_flag(multisig_wallet):
    """Multisig wallet must report multisig=True."""
    ms = multisig_wallet
    assert ms.multisig is True


@pytest.mark.asyncio
async def test_multisig_address_prefix(multisig_wallet):
    """Derived multisig addresses are P2SH and start with 't3'."""
    ms = multisig_wallet
    key = await ms.new_key()
    assert key.address.startswith("t3"), (
        f"Expected P2SH address starting with 't3', got {key.address!r}"
    )


@pytest.mark.asyncio
async def test_multisig_cosigner_count(multisig_wallet):
    """Wallet should have two cosigner sub-wallets."""
    ms = multisig_wallet
    assert ms.cosigner is not None
    assert len(ms.cosigner) == 2


@pytest.mark.asyncio
async def test_multisig_keys_listed(multisig_wallet):
    """keys_addresses should return the derived multisig key."""
    ms = multisig_wallet
    await ms.new_key()
    keys = await ms.keys_addresses()
    addresses = [k.address for k in keys]
    assert len(addresses) >= 1
    assert all(a.startswith("t3") for a in addresses)


@pytest.mark.asyncio
async def test_multisig_sigs_required(multisig_wallet):
    """Wallet records the correct number of required signatures."""
    ms = multisig_wallet
    assert ms.multisig_n_required == 2


@pytest.mark.asyncio
async def test_multisig_requires_two_keys(fresh_store):
    """from_multisig must reject fewer than 2 keys."""
    k1 = _hdkey_from_mnemonic(MNEMONIC_1)
    with pytest.raises(WalletError, match="at least 2 keys"):
        await Wallet.from_multisig(
            "ms_fail",
            [k1],
            sigs_required=1,
            network="flux",
        )


@pytest.mark.asyncio
async def test_multisig_sigs_exceeds_keys(fresh_store):
    """from_multisig must reject sigs_required > number of keys."""
    k1 = _hdkey_from_mnemonic(MNEMONIC_1)
    k2 = _hdkey_from_mnemonic(MNEMONIC_2)
    with pytest.raises(WalletError, match="greater then number of keys"):
        await Wallet.from_multisig(
            "ms_fail",
            [k1, k2.public_master_multisig()],
            sigs_required=3,
            network="flux",
            cosigner_id=0,
        )


# --- Transaction signing is not tested here ---
# Full multisig transaction signing requires all private keys to produce
# a valid transaction. In a 2-of-2 setup the wallet only holds one
# cosigner's private key; the second signature comes from an external
# signer (e.g. SSP relay). Partial signing is already covered in
# tests/test_ssp.py::test_partial_signing.
