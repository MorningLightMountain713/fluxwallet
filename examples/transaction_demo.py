#!/usr/bin/env python3
"""
Flux Transaction Demo — create, sign, and inspect a Flux transaction.

Demonstrates the complete transaction lifecycle:
1. Create wallet from mnemonic
2. Generate address
3. Add a test UTXO as input
4. Create transaction
5. Sign transaction
6. Show raw hex (ready for broadcast)

Usage:
    uv run python examples/transaction_demo.py
"""

import asyncio

from fluxwallet.db import Db
from fluxwallet.wallet import Wallet
from fluxwallet.wallets import wallet_delete_if_exists

MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about"
)


async def main():
    db = await Db.start()

    wallet_name = "tx_demo"
    await wallet_delete_if_exists(wallet_name, force=True)

    print("=" * 60)
    print("FLUX TRANSACTION DEMO")
    print("=" * 60)

    # 1. Create wallet from mnemonic
    w = await Wallet.create(wallet_name, keys=MNEMONIC, network="flux")
    print(f"\nWallet: {w.name}")
    print(f"Network: {w.network.name}")

    # 2. Generate addresses
    sender_key = await w.new_key()
    receiver_key = await w.new_key()
    print(f"\nSender address:   {sender_key.address}")
    print(f"Receiver address: {receiver_key.address}")

    # 3. Create transaction with a fake UTXO
    # In production, UTXOs come from the network via wallet.scan() or utxos_update()
    fake_txid = "a1b2c3d4e5f6" * 10 + "a1b2c3d4"  # 64 hex chars
    utxo_value = 100000  # 0.001 FLUX in satoshis

    input_arr = [(fake_txid, 0, sender_key.key_id, utxo_value)]
    output_arr = [(receiver_key.address, 50000)]  # Send 0.0005 FLUX

    print(f"\n--- Transaction Creation ---")
    print(f"Input:  {utxo_value} sat from UTXO {fake_txid[:16]}...")
    print(f"Output: 50000 sat to {receiver_key.address}")

    wt = await w.transaction_create(
        output_arr,
        input_arr=input_arr,
        fee=10000,  # 0.0001 FLUX fee
    )

    print(f"Fee:    {wt.tx.fee} sat")
    print(f"Change: {wt.tx.change} sat")
    print(f"Inputs: {len(wt.tx.inputs)}")
    print(f"Outputs: {len(wt.tx.outputs)}")

    # 5. Sign transaction
    print(f"\n--- Signing ---")
    wt.sign()
    print("Transaction signed successfully!")

    # 6. Show raw hex
    raw_hex = wt.tx.raw_hex()
    print(f"\n--- Raw Transaction ---")
    print(f"Size: {len(raw_hex) // 2} bytes")
    print(f"Version bytes: {raw_hex[:8]} (Sapling v4)")
    print(f"Raw hex (first 120 chars): {raw_hex[:120]}...")

    # Verify Sapling format
    assert raw_hex.startswith("04000080"), "Expected Sapling version bytes"
    print(f"\nSapling format verified!")

    # Cleanup
    await wallet_delete_if_exists(wallet_name, force=True)
    print("\nDone! Demo wallet cleaned up.")


if __name__ == "__main__":
    asyncio.run(main())
