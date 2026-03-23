#!/usr/bin/env python3
"""
Flux Wallet Demo — create wallets, generate t1 and t3 addresses.

Usage:
    uv run python examples/wallet_demo.py
"""

import asyncio
import os
import sys

from fluxwallet.keys import HDKey, create_multisig_address
from fluxwallet.wallet import Wallet
from fluxwallet.wallets import wallet_delete_if_exists


async def demo_single_sig():
    """Create a standard single-sig wallet with t1 addresses."""
    print("=" * 60)
    print("SINGLE-SIG WALLET (t1 addresses)")
    print("=" * 60)

    await wallet_delete_if_exists("demo_single", force=True)
    w = await Wallet.create("demo_single", network="flux")

    print(f"Wallet: {w.name}")
    print(f"Network: {w.network.name}")
    print()

    # Generate receiving addresses
    print("Receiving addresses:")
    for i in range(3):
        key = await w.new_key()
        print(f"  {key.path:30s} {key.address}")

    # Generate change address
    change = await w.new_key(change=1)
    print(f"\nChange address:")
    print(f"  {change.path:30s} {change.address}")
    print()


async def demo_from_mnemonic():
    """Create a wallet from a mnemonic seed phrase."""
    print("=" * 60)
    print("WALLET FROM MNEMONIC")
    print("=" * 60)

    from fluxwallet.mnemonic import Mnemonic

    # Generate a new mnemonic
    m = Mnemonic()
    passphrase = m.generate()
    print(f"Mnemonic: {passphrase}")
    print()

    await wallet_delete_if_exists("demo_mnemonic", force=True)
    w = await Wallet.create("demo_mnemonic", keys=passphrase, network="flux")

    key = await w.new_key()
    print(f"First address: {key.address}")
    print(f"Path: {key.path}")
    print()


async def demo_multisig_address():
    """Demonstrate t3 (P2SH multisig) address generation."""
    print("=" * 60)
    print("MULTISIG ADDRESS (t3 addresses)")
    print("=" * 60)

    # Generate two key pairs
    k1 = HDKey(network="flux")
    k2 = HDKey(network="flux")

    print(f"Key 1 (public): {k1.public_hex}")
    print(f"Key 2 (public): {k2.public_hex}")
    print()

    assert k1.public_byte is not None, "Key 1 must have public bytes"
    assert k2.public_byte is not None, "Key 2 must have public bytes"

    # Create a 2-of-2 multisig address
    address, redeem_script = create_multisig_address(
        [k1.public_byte, k2.public_byte], n_required=2, network="flux"
    )

    print(f"2-of-2 Multisig Address: {address}")
    print(f"Redeem Script: {redeem_script.hex()}")
    print(f"Starts with t3: {address.startswith('t3')}")
    print()

    # Also show 1-of-2 (assertions above already narrowed public_byte to bytes)
    address_1of2, _ = create_multisig_address(
        [k1.public_byte, k2.public_byte], n_required=1, network="flux"
    )
    print(f"1-of-2 Multisig Address: {address_1of2}")
    print()


async def demo_wallet_info():
    """Show wallet details and key listing."""
    print("=" * 60)
    print("WALLET INFO")
    print("=" * 60)

    await wallet_delete_if_exists("demo_info", force=True)
    w = await Wallet.create("demo_info", network="flux")

    # Generate a few keys
    for _ in range(3):
        await w.new_key()
    await w.new_key(change=1)

    keys = await w.keys()
    print(f"Wallet: {w.name}")
    print(f"Keys: {len(keys)}")
    print(f"Scheme: {w.scheme}")
    print(f"Purpose: {w.purpose}")
    print(f"Encoding: {w.encoding}")
    print()

    print("All keys:")
    for k in keys:
        key_type = "change" if k.change else "receive"
        if k.depth and k.depth < 4:
            key_type = "master" if k.depth == 0 else "account"
        print(f"  {str(k.path):30s} {str(k.address):36s} [{key_type}]")
    print()


async def main():
    await demo_single_sig()
    await demo_from_mnemonic()
    await demo_multisig_address()
    await demo_wallet_info()

    # Clean up demo wallets
    for name in ["demo_single", "demo_mnemonic", "demo_info"]:
        await wallet_delete_if_exists(name, force=True)

    print("Done! All demo wallets cleaned up.")


if __name__ == "__main__":
    asyncio.run(main())
