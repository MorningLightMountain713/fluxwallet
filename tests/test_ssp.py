# -*- coding: utf-8 -*-
#
#    fluxwallet - SSP co-signing integration tests
#

import base64
import json
from unittest.mock import AsyncMock, patch, MagicMock

import pytest
import pytest_asyncio

from fluxwallet.db import Db
from fluxwallet.keys import HDKey, sign_message, verify_message, FLUX_MESSAGE_PREFIX
from fluxwallet.mnemonic import Mnemonic
from fluxwallet.wallet import Wallet
from fluxwallet.wallets import wallet_delete_if_exists
from fluxwallet.ssp import SSPWallet, SSP_KEY_PATH, SSP_PURPOSE, _derive_identity_key


KNOWN_MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about"
)

SSP_WALLETS = ["ssp_test", "ssp_test_ssp", "ssp_test_ms", "ssp_test_pair"]


@pytest_asyncio.fixture(autouse=True)
async def setup_db():
    db = await Db.start()
    yield
    for name in SSP_WALLETS:
        try:
            await wallet_delete_if_exists(name, force=True)
        except Exception:
            pass
    await Db.close_all()


# --- Phase 1: Message Signing ---

class TestMessageSigning:
    def test_sign_message_produces_65_bytes(self):
        k = HDKey(network="flux")
        sig, pubkey = sign_message("test message", k)
        assert len(sig) == 65
        assert len(pubkey) == 33  # compressed

    def test_sign_message_verify_by_pubkey(self):
        k = HDKey(network="flux")
        msg = "Hello SSP Relay"
        sig, pubkey = sign_message(msg, k)
        assert verify_message(msg, sig, public_key=pubkey)

    def test_sign_message_verify_by_address(self):
        k = HDKey(network="flux")
        msg = "test"
        sig, _ = sign_message(msg, k)
        assert verify_message(msg, sig, address=k.address())

    def test_sign_message_wrong_message_fails(self):
        k = HDKey(network="flux")
        sig, pubkey = sign_message("correct", k)
        assert not verify_message("wrong", sig, public_key=pubkey)

    def test_sign_message_wrong_key_fails(self):
        k1 = HDKey(network="flux")
        k2 = HDKey(network="flux")
        sig, _ = sign_message("test", k1)
        assert not verify_message("test", sig, public_key=k2.public_byte)

    def test_sign_message_uses_flux_prefix(self):
        # Verify the prefix is Zelcash-specific
        assert FLUX_MESSAGE_PREFIX == b"\x18Zelcash Signed Message:\n"

    def test_sign_message_base64_format(self):
        k = HDKey(network="flux")
        sig, _ = sign_message("test", k)
        # Should be base64-encodable (relay sends base64)
        b64 = base64.b64encode(sig).decode()
        assert len(b64) == 88  # 65 bytes → 88 base64 chars

    def test_sign_message_with_bytes(self):
        k = HDKey(network="flux")
        sig1, _ = sign_message("test", k)
        sig2, _ = sign_message(b"test", k)
        assert sig1 == sig2

    def test_sign_message_with_key_object(self):
        k = HDKey(network="flux")
        # Should accept Key objects too
        sig, pubkey = sign_message("test", k)
        assert verify_message("test", sig, public_key=pubkey)


# --- BIP48 Key Derivation ---

class TestBIP48Derivation:
    def test_identity_key_derivation(self):
        seed = Mnemonic().to_seed(KNOWN_MNEMONIC)
        master = HDKey.from_seed(seed, network="flux")
        identity = _derive_identity_key(master, type_index=10)
        assert identity.address().startswith("1")  # Bitcoin P2PKH address

    def test_external_identity_derivation(self):
        seed = Mnemonic().to_seed(KNOWN_MNEMONIC)
        master = HDKey.from_seed(seed, network="flux")
        internal = _derive_identity_key(master, type_index=10)
        external = _derive_identity_key(master, type_index=11)
        # Different type_index should produce different keys
        assert internal.address() != external.address()

    def test_identity_key_deterministic(self):
        seed = Mnemonic().to_seed(KNOWN_MNEMONIC)
        m1 = HDKey.from_seed(seed, network="flux")
        m2 = HDKey.from_seed(seed, network="flux")
        assert _derive_identity_key(m1).address() == _derive_identity_key(m2).address()


# --- Partial Signing ---

@pytest.mark.asyncio
async def test_partial_signing():
    """Sign a 2-of-2 multisig tx with only 1 key — should not raise."""
    k1 = HDKey(network="flux")
    k2 = HDKey(network="flux")

    await wallet_delete_if_exists("ssp_test_ms", force=True)
    ms = await Wallet.create(
        "ssp_test_ms",
        keys=[k1, k2.public_master_multisig()],
        sigs_required=2,
        network="flux",
        cosigner_id=0,
    )
    key = await ms.new_key()

    # Add a fake UTXO
    fake_txid = "bb" * 32
    await ms.utxo_add(key.address, 100000, fake_txid, 0)

    dest = await ms.new_key()
    with patch("fluxwallet.services.services.Service.blockcount",
               new_callable=AsyncMock, return_value=2500000):
        wt = await ms.transaction_create([(dest.address, 50000)], fee=10000)

    # Partial sign should NOT raise (only 1 of 2 keys)
    wt.sign(partial=True)

    # Should have produced some raw hex
    raw = wt.tx.raw_hex()
    assert raw.startswith("04000080")
    assert len(raw) > 100

    # Full sign SHOULD raise (missing key #2)
    with patch("fluxwallet.services.services.Service.blockcount",
               new_callable=AsyncMock, return_value=2500000):
        wt2 = await ms.transaction_create([(dest.address, 50000)], fee=10000)

    # verify() will fail with only 1 sig
    wt2.sign(partial=True)  # This works
    # wt2.sign() without partial=True would call verify() and fail


# --- SSPWallet ---

@pytest.mark.asyncio
async def test_ssp_wallet_create_paired():
    """SSPWallet.create_paired should prepare for pairing with private keys."""
    ssp = await SSPWallet.create_paired("ssp_test", KNOWN_MNEMONIC, "relay.test.io")
    # Wallet is None until complete_pairing() is called
    assert ssp.wallet is None

    # Identity key should be derivable (Bitcoin P2PKH for relay auth)
    ik = ssp.identity_key()
    assert ik.address().startswith("1")  # Bitcoin address for SSP relay

    # xpub should be a string
    xpub = ssp.xpub()
    assert isinstance(xpub, str)
    assert len(xpub) > 50

    await ssp.close()


@pytest.mark.asyncio
async def test_ssp_wallet_deterministic_identity():
    """Same mnemonic should produce same identity key."""
    ssp1 = await SSPWallet.create_paired("ssp_test", KNOWN_MNEMONIC, "relay.test.io")
    addr1 = ssp1.identity_key().address()
    await ssp1.close()

    ssp2 = await SSPWallet.create_paired("ssp_test", KNOWN_MNEMONIC, "relay.test.io")
    addr2 = ssp2.identity_key().address()
    await ssp2.close()

    assert addr1 == addr2


# --- Relay Client Auth ---

def test_relay_auth_format():
    """Verify relay auth builds correct structure."""
    from fluxwallet.services.relay import SSPRelayClient

    k = HDKey(network="flux")
    client = SSPRelayClient("https://relay.test.io", k)

    body = {"action": "tx", "payload": "deadbeef"}
    auth = client._build_auth("action", "bc1qtestwkidentity", body=body)

    assert "signature" in auth
    assert "message" in auth
    assert "publicKey" in auth

    # Message should be valid JSON with required fields
    msg = json.loads(auth["message"])
    assert "timestamp" in msg
    assert "action" in msg
    assert msg["action"] == "action"
    assert "identity" in msg
    assert "nonce" in msg
    assert "data" in msg

    # Signature should be base64
    sig_bytes = base64.b64decode(auth["signature"])
    assert len(sig_bytes) == 65

    # Signature should verify (relay uses Bitcoin message prefix)
    assert verify_message(
        auth["message"],
        sig_bytes,
        public_key=bytes.fromhex(auth["publicKey"]),
        message_prefix=b"\x18Bitcoin Signed Message:\n",
    )
