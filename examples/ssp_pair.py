#!/usr/bin/env python3
"""
SSP Pairing — pair an existing fluxwallet with SSP Key mobile app.

Usage:
    uv run python examples/ssp_pair.py [wallet_name]
    uv run python examples/ssp_pair.py bernard --relay relay.sspwallet.io
"""

import argparse
import asyncio
import io

import qrcode

from fluxwallet.db import Db
from fluxwallet.ssp import SSPWallet
from fluxwallet.wallet import Wallet

DEFAULT_RELAY = "relay.sspwallet.io"


def print_qr(data: str) -> None:
    """Print a QR code to the terminal."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=1,
        border=1,
    )
    qr.add_data(data)
    qr.make(fit=True)
    buf = io.StringIO()
    qr.print_ascii(out=buf, invert=True)
    print(buf.getvalue())


async def main():
    parser = argparse.ArgumentParser(description="Pair fluxwallet with SSP Key")
    parser.add_argument("wallet", nargs="?", default="bernard", help="Wallet name to pair")
    parser.add_argument("--relay", default=DEFAULT_RELAY, help=f"Relay server URL (default: {DEFAULT_RELAY})")
    args = parser.parse_args()

    db = await Db.start()

    wallet_name = args.wallet
    relay_url = args.relay

    print("=" * 60)
    print(f"SSP PAIRING — wallet: {wallet_name}")
    print("=" * 60)

    # Open existing wallet
    w = await Wallet.open(wallet_name)
    bal = await w.balance()
    print(f"\nWallet: {w.name}")
    print(f"Balance: {bal} FLUX")
    print(f"Network: {w.network.name}")

    # Wrap in SSPWallet
    ssp = await SSPWallet.from_existing(w, relay_url)

    # Get xpubs
    xpub = await ssp.pair_with_key()
    identity = ssp.identity_key()
    btc_xpub = ssp.xpub_identity()

    # Step 1a: BTC identity sync
    btc_data = f"btc:{btc_xpub}"

    print("\n" + "=" * 60)
    print("STEP 1: Sync BTC identity chain")
    print("=" * 60)
    print(f"\nScan this QR code with SSP Key, or paste manually:\n")
    print_qr(btc_xpub)
    print(f"Manual input: {btc_data}")
    input("\nPress Enter after BTC sync succeeds in SSP Key...")

    # Step 1b: Flux chain sync
    flux_data = f"flux:{xpub}"

    print("\n" + "=" * 60)
    print("STEP 2: Sync Flux chain")
    print("=" * 60)
    print(f"\nSwitch to Flux in SSP Key, then scan this QR code:\n")
    print_qr(flux_data)
    print(f"Manual input: {flux_data}")
    print(f"Wallet identity: {identity.address()}")

    print("\n" + "=" * 60)
    print("Waiting for SSP Key Flux sync...")
    print("=" * 60)

    try:
        peer_xpub = await ssp.wait_for_pairing(timeout=300)
        print(f"\nReceived SSP Key Flux xpub!")
    except Exception as e:
        print(f"\nPairing failed: {e}")
        await ssp.close()
        return

    # Create multisig wallet
    print("\n" + "=" * 60)
    print("STEP 3: Creating 2-of-2 multisig wallet")
    print("=" * 60)

    ms_wallet = await ssp.complete_pairing(name=f"{wallet_name}_ssp")
    key = await ms_wallet.new_key()

    print(f"\nMultisig wallet: {ms_wallet.name}")
    print(f"First address:   {key.address}")
    print(f"Starts with t3:  {key.address.startswith('t3')}")

    print("\n" + "=" * 60)
    print("Pairing complete!")
    print("=" * 60)
    print(f"\nTo send via SSP co-signing:")
    print(f"  ssp = await SSPWallet.from_existing(await Wallet.open('{ms_wallet.name}'), '{relay_url}')")
    print(f"  txid = await ssp.send([(address, amount)])")

    await ssp.close()


if __name__ == "__main__":
    asyncio.run(main())
