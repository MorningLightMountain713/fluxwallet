#!/usr/bin/env python3
"""
SSP Send — send a transaction from an SSP multisig wallet with 2FA co-signing.

Usage:
    uv run python examples/ssp_send.py [--wallet bernard_ssp] [--to ADDRESS] [--amount 100000]

If --to is omitted, prints the balance and address of the multisig wallet.
Amount is in satoshis (100000 = 0.001 FLUX).
"""

import argparse
import asyncio

from fluxwallet.db import Db
from fluxwallet.ssp import SSPWallet
from fluxwallet.wallet import Wallet

DEFAULT_RELAY = "relay.sspwallet.io"


async def main():
    parser = argparse.ArgumentParser(description="Send from SSP multisig wallet")
    parser.add_argument("--wallet", default="bernard_ssp", help="Multisig wallet name")
    parser.add_argument("--to", default=None, help="Destination address")
    parser.add_argument("--amount", type=int, default=100000, help="Amount in satoshis (default: 100000 = 0.001 FLUX)")
    parser.add_argument("--relay", default=DEFAULT_RELAY, help=f"Relay server (default: {DEFAULT_RELAY})")
    args = parser.parse_args()

    db = await Db.start()

    w = await Wallet.open(args.wallet)
    bal = await w.balance()
    key = await w.get_key()

    print("=" * 60)
    print(f"Wallet:  {w.name}")
    print(f"Balance: {bal} FLUX")
    print(f"Address: {key.address}")
    print(f"Multisig: {w.multisig}")
    print("=" * 60)

    if not args.to:
        print("\nNo --to address provided. Use --to ADDRESS to send.")
        await db.close()
        return

    if not w.multisig:
        print("\nError: This is not a multisig wallet. Pair first with ssp_pair.py.")
        await db.close()
        return

    print(f"\nSending {args.amount} sat ({args.amount / 100_000_000:.8f} FLUX)")
    print(f"To: {args.to}")

    ssp = await SSPWallet.from_existing(w, args.relay)

    print("\nWaiting for SSP Key approval on your phone...")
    try:
        txid = await ssp.send([(args.to, args.amount)])
        print(f"\nTransaction sent! txid: {txid}")
    except Exception as e:
        print(f"\nTransaction failed: {e}")
    finally:
        await ssp.close()


if __name__ == "__main__":
    asyncio.run(main())
