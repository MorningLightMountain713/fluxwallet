#!/usr/bin/env python3
"""
Mnemonic demo — generate BIP39 seed phrases and derive keys.

Usage:
    uv run python examples/mnemonic_demo.py
"""

from fluxwallet.keys import HDKey
from fluxwallet.mnemonic import Mnemonic


def main():
    m = Mnemonic()

    # Generate 12-word mnemonic
    phrase_12 = m.generate(strength=128)
    print("12-word mnemonic:")
    print(f"  {phrase_12}")
    print()

    # Generate 24-word mnemonic
    phrase_24 = m.generate(strength=256)
    print("24-word mnemonic:")
    print(f"  {phrase_24}")
    print()

    # Derive a seed from a mnemonic
    seed = m.to_seed(phrase_12)
    print(f"Seed (hex): {seed.hex()[:32]}...")
    print()

    # Derive a master key from the seed
    master = HDKey.from_seed(seed, network="flux")
    print(f"Master key (xpub): {master.wif_public()[:40]}...")
    print(f"Master key depth: {master.depth}")
    print()

    # Derive a BIP44 address: m/44'/19167'/0'/0/0
    child = master.subkey_for_path("44'/19167'/0'/0/0")
    print(f"First address (m/44'/19167'/0'/0/0):")
    print(f"  {child.address()}")
    print()

    # Validate a mnemonic
    print(f"Valid mnemonic: {bool(m.to_entropy(phrase_12))}")

    # Detect language
    lang = Mnemonic.detect_language(phrase_12)
    print(f"Language: {lang}")


if __name__ == "__main__":
    main()
