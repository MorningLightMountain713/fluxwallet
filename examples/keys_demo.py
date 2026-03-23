#!/usr/bin/env python3
"""
Keys demo — HD key derivation, address generation, and multisig addresses.

Usage:
    uv run python examples/keys_demo.py
"""

from fluxwallet.keys import HDKey, create_multisig_address
from fluxwallet.mnemonic import Mnemonic


def main():
    # Generate a random key
    k = HDKey(network="flux")
    print("Random key:")
    print(f"  Address:    {k.address()}")
    print(f"  Public key: {k.public_hex}")
    print(f"  Compressed: {k.compressed}")
    print()

    # Derive from mnemonic
    m = Mnemonic()
    phrase = m.generate()
    seed = m.to_seed(phrase)
    master = HDKey.from_seed(seed, network="flux")

    print(f"From mnemonic: {phrase[:30]}...")
    print(f"  Master xpub: {master.wif_public()[:40]}...")
    print()

    # BIP44 derivation for Flux
    account = master.subkey_for_path("44'/19167'/0'")
    receive_0 = account.subkey_for_path("0/0")
    receive_1 = account.subkey_for_path("0/1")
    change_0 = account.subkey_for_path("1/0")

    print("BIP44 derived addresses:")
    print(f"  Receive 0: {receive_0.address()}")
    print(f"  Receive 1: {receive_1.address()}")
    print(f"  Change 0:  {change_0.address()}")
    print()

    # Create a 2-of-2 multisig address (t3)
    k1 = HDKey(network="flux")
    k2 = HDKey(network="flux")

    assert k1.public_byte is not None, "Key 1 must have public bytes"
    assert k2.public_byte is not None, "Key 2 must have public bytes"

    address, redeem_script = create_multisig_address(
        [k1.public_byte, k2.public_byte], n_required=2, network="flux"
    )

    print("2-of-2 Multisig:")
    print(f"  Address:       {address}")
    print(f"  Starts with t3: {address.startswith('t3')}")
    print(f"  Redeem script: {redeem_script.hex()[:40]}...")
    print()

    # Public key only (no private key)
    pub_only = HDKey(k1.wif_public(), network="flux")
    print(f"Public-only key:")
    print(f"  Address:    {pub_only.address()}")
    print(f"  Is private: {pub_only.is_private}")


if __name__ == "__main__":
    main()
