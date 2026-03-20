#!/usr/bin/env python3
"""
Check wallet balance and list UTXOs.

Usage:
    uv run python examples/wallet_balance.py <wallet_name>
    uv run python examples/wallet_balance.py bernard_ssp
"""

import asyncio
import sys

from fluxwallet.db import Db
from fluxwallet.wallet import Wallet


async def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <wallet_name>")
        sys.exit(1)

    wallet_name = sys.argv[1]

    await Db.start()
    w = await Wallet.open(wallet_name)

    print(f"Wallet: {w.name}")
    print(f"Network: {w.network.name}")
    print(f"Scheme: {w.scheme}")
    print()

    # Fetch UTXOs from network and update balance
    print("Updating UTXOs from network...")
    await w.utxos_update()

    balance = await w.balance(as_string=True)
    print(f"Balance: {balance}")

    key = await w.get_key()
    print(f"Receive address: {key.address}")
    print()

    # List addresses
    addresses = await w.addresslist()
    print(f"Addresses ({len(addresses)}):")
    for addr in addresses:
        print(f"  {addr}")
    print()

    # Show UTXOs
    utxos = await w.utxos()
    if utxos:
        print(f"UTXOs ({len(utxos)}):")
        for u in utxos:
            print(f"  {u['txid'][:16]}... idx={u['output_n']} value={u['value']}")
    else:
        print("No UTXOs found.")


if __name__ == "__main__":
    asyncio.run(main())
