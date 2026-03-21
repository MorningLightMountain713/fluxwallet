#!/usr/bin/env python3
"""
Multisig wallet demo — create 2-of-2 and 2-of-3 multisig wallets.

Usage:
    uv run python examples/multisig_demo.py
"""

import asyncio
from unittest.mock import AsyncMock, patch

from fluxwallet.db import Db
from fluxwallet.keys import HDKey
from fluxwallet.wallet import Wallet
from fluxwallet.wallets import wallet_delete_if_exists


async def demo_2of2():
    """Create a 2-of-2 multisig wallet (like SSP without the relay)."""
    print("=" * 60)
    print("2-of-2 MULTISIG WALLET")
    print("=" * 60)

    await wallet_delete_if_exists("demo_multisig_2of2", force=True)

    k1 = HDKey(network="flux")
    k2 = HDKey(network="flux")

    w = await Wallet.create(
        "demo_multisig_2of2",
        keys=[k1, k2.public_master_multisig()],
        sigs_required=2,
        network="flux",
        cosigner_id=0,
    )

    key = await w.new_key()

    print(f"Wallet:       {w.name}")
    print(f"Multisig:     {w.multisig}")
    print(f"Sigs required: 2")
    print(f"Cosigners:    {len(w.cosigner)}")
    print(f"Address:      {key.address}")
    print(f"Starts with t3: {key.address.startswith('t3')}")
    print()


async def demo_2of3():
    """Create a 2-of-3 multisig wallet."""
    print("=" * 60)
    print("2-of-3 MULTISIG WALLET")
    print("=" * 60)

    await wallet_delete_if_exists("demo_multisig_2of3", force=True)

    k1 = HDKey(network="flux")
    k2 = HDKey(network="flux")
    k3 = HDKey(network="flux")

    w = await Wallet.create(
        "demo_multisig_2of3",
        keys=[k1, k2.public_master_multisig(), k3.public_master_multisig()],
        sigs_required=2,
        network="flux",
        cosigner_id=0,
    )

    key = await w.new_key()

    print(f"Wallet:       {w.name}")
    print(f"Multisig:     {w.multisig}")
    print(f"Sigs required: 2 of 3")
    print(f"Cosigners:    {len(w.cosigner)}")
    print(f"Address:      {key.address}")
    print()

    # List all keys
    keys = await w.keys()
    print("Keys:")
    for k in keys:
        if k.depth and k.depth >= 5:
            print(f"  {str(k.path):30s} {k.address}")
    print()


async def demo_partial_sign():
    """Create and partially sign a 2-of-2 multisig transaction."""
    print("=" * 60)
    print("PARTIAL SIGNING (2-of-2)")
    print("=" * 60)

    await wallet_delete_if_exists("demo_partial_sign", force=True)

    k1 = HDKey(network="flux")
    k2 = HDKey(network="flux")

    w = await Wallet.create(
        "demo_partial_sign",
        keys=[k1, k2.public_master_multisig()],
        sigs_required=2,
        network="flux",
        cosigner_id=0,
    )

    key = await w.new_key()

    # Add a fake UTXO
    fake_txid = "aa" * 32
    await w.utxo_add(key.address, 100000, fake_txid, 0)

    dest = await w.new_key()

    with patch(
        "fluxwallet.services.services.Service.blockcount",
        new_callable=AsyncMock,
        return_value=2500000,
    ):
        wt = await w.transaction_create([(dest.address, 50000)], fee=10000)

    # Partial sign — only key #1 signs
    wt.sign(partial=True)

    raw = wt.tx.raw_hex()
    print(f"Partially signed tx: {raw[:60]}...")
    print(f"Raw hex length: {len(raw)} chars")
    print(f"Signatures:    {len(wt.tx.inputs[0].signatures)}")
    print(f"Sigs required: 2")
    print()
    print("This transaction would be sent to a co-signer (e.g. SSP Key)")
    print("for the second signature before broadcast.")
    print()


async def main():
    await Db.start()

    await demo_2of2()
    await demo_2of3()
    await demo_partial_sign()

    # Clean up
    for name in ["demo_multisig_2of2", "demo_multisig_2of3", "demo_partial_sign"]:
        await wallet_delete_if_exists(name, force=True)

    print("Done! All demo wallets cleaned up.")


if __name__ == "__main__":
    asyncio.run(main())
