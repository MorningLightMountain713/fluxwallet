#!/usr/bin/env python3
"""
SSP Pairing Demo — pair fluxwallet with SSP Key mobile app.

This script:
1. Creates a wallet from a mnemonic (or uses an existing one)
2. Derives the BIP48 xpub for Flux
3. Displays the xpub for SSP Key to scan/input
4. Polls the relay for SSP Key's response
5. Creates the 2-of-2 multisig wallet
6. Shows the first multisig address (t3...)

Usage:
    uv run python examples/ssp_pair.py
"""

import asyncio

from fluxwallet.db import Db
from fluxwallet.keys import HDKey
from fluxwallet.mnemonic import Mnemonic
from fluxwallet.ssp import SSPWallet, _derive_identity_key
from fluxwallet.wallets import wallet_delete_if_exists

# Change this to your relay server
RELAY_URL = "relay.sspwallet.io"


async def main():
    db = await Db.start()

    print("=" * 60)
    print("SSP WALLET PAIRING")
    print("=" * 60)

    # Generate or use existing mnemonic
    m = Mnemonic()
    mnemonic = m.generate(256)  # 24 words
    print(f"\nMnemonic (SAVE THIS):\n{mnemonic}\n")

    # Create SSP wallet
    await wallet_delete_if_exists("ssp_demo", force=True)
    ssp = await SSPWallet.create("ssp_demo", mnemonic, RELAY_URL)

    # Get our xpub to share with SSP Key
    our_xpub = ssp.xpub()
    identity = ssp.identity_key()

    print("=" * 60)
    print("STEP 1: Share this xpub with SSP Key")
    print("=" * 60)
    print(f"\nXpub (copy or scan as QR):\n{our_xpub}")
    print(f"\nFor manual input in SSP Key, use:\nflux:{our_xpub}")
    print(f"\nWallet identity: {identity.address()}")

    print("\n" + "=" * 60)
    print("STEP 2: Waiting for SSP Key to respond...")
    print("(Open SSP Key app → scan/paste the xpub above)")
    print("=" * 60)

    # Poll the relay for SSP Key's xpub response
    try:
        peer_xpub = await ssp.wait_for_pairing(timeout=300)
        print(f"\nReceived SSP Key xpub: {peer_xpub[:20]}...")
    except Exception as e:
        print(f"\nPairing failed: {e}")
        print("Make sure SSP Key app is open and you've scanned the xpub")
        await ssp.close()
        return

    # Create the multisig wallet
    print("\n" + "=" * 60)
    print("STEP 3: Creating 2-of-2 multisig wallet")
    print("=" * 60)

    ms_wallet = await ssp.complete_pairing()
    key = await ms_wallet.new_key()

    print(f"\nMultisig wallet: {ms_wallet.name}")
    print(f"First address:   {key.address}")
    print(f"Starts with t3:  {key.address.startswith('t3')}")

    print("\nPairing complete! You can now send transactions using:")
    print("  txid = await ssp.send([(address, amount)])")

    await ssp.close()
    print("\nDone!")


if __name__ == "__main__":
    asyncio.run(main())
