from fluxwallet.keys import HDKey, derive_identity_key, sign_message, verify_message
from fluxwallet.mnemonic import Mnemonic

MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
BITCOIN_MESSAGE_PREFIX = b"\x18Bitcoin Signed Message:\n"


def _master_key():
    seed = Mnemonic().to_seed(MNEMONIC)
    return HDKey.from_seed(seed, network="flux")


def test_derive_identity_key_produces_bitcoin_p2pkh():
    master = _master_key()
    identity = derive_identity_key(master)
    assert identity.address().startswith("1")


def test_derive_identity_key_deterministic():
    master1 = _master_key()
    master2 = _master_key()
    addr1 = derive_identity_key(master1).address()
    addr2 = derive_identity_key(master2).address()
    assert addr1 == addr2


def test_derive_identity_key_different_type_index():
    master = _master_key()
    identity_10 = derive_identity_key(master, type_index=10)
    identity_11 = derive_identity_key(master, type_index=11)
    assert identity_10.address() != identity_11.address()


def test_sign_verify_round_trip_flux_prefix():
    master = _master_key()
    identity = derive_identity_key(master)
    message = "test message for flux identity"
    sig, pubkey = sign_message(message, identity)
    assert verify_message(message, sig, address=identity.address())


def test_sign_verify_round_trip_bitcoin_prefix():
    master = _master_key()
    identity = derive_identity_key(master)
    message = "test message with bitcoin prefix"
    sig, pubkey = sign_message(message, identity, message_prefix=BITCOIN_MESSAGE_PREFIX)
    assert verify_message(message, sig, address=identity.address(), message_prefix=BITCOIN_MESSAGE_PREFIX)


def test_verify_rejects_wrong_address():
    master = _master_key()
    identity = derive_identity_key(master)
    message = "test message"
    sig, pubkey = sign_message(message, identity)
    # Use a different identity key to get a different address
    other_identity = derive_identity_key(master, type_index=10)
    assert not verify_message(message, sig, address=other_identity.address())


def test_verify_rejects_tampered_message():
    master = _master_key()
    identity = derive_identity_key(master)
    message = "original message"
    sig, pubkey = sign_message(message, identity)
    assert not verify_message("tampered message", sig, address=identity.address())


def test_signature_is_65_bytes():
    master = _master_key()
    identity = derive_identity_key(master)
    sig, pubkey = sign_message("some message", identity)
    assert len(sig) == 65


def test_public_key_is_33_bytes():
    master = _master_key()
    identity = derive_identity_key(master)
    sig, pubkey = sign_message("some message", identity)
    assert len(pubkey) == 33
