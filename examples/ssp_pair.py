#!/usr/bin/env python3
"""SSP Pairing — pair a wallet with SSP Key mobile app.

For new wallets:
    uv run python examples/ssp_pair.py --new my_ssp              # generates mnemonic
    uv run python examples/ssp_pair.py --new my_ssp --restore   # restore from existing mnemonic (prompted)

For existing multisig wallets (re-pair):
    uv run python examples/ssp_pair.py my_ssp
"""

import argparse
import asyncio
import io

import qrcode

from fluxwallet.mnemonic import Mnemonic
from fluxwallet.ssp import SSPWallet
from fluxwallet.wallet import Wallet
from fluxwallet.wallets import wallet_exists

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
    parser = argparse.ArgumentParser(description="Pair wallet with SSP Key")
    parser.add_argument("wallet", nargs="?", help="Existing multisig wallet name (for re-pairing)")
    parser.add_argument("--new", metavar="NAME", help="Create a new multisig wallet with this name")
    parser.add_argument(
        "--restore",
        action="store_true",
        help="Restore from existing mnemonic (prompted)",
    )
    parser.add_argument(
        "--relay",
        default=DEFAULT_RELAY,
        help=f"Relay server URL (default: {DEFAULT_RELAY})",
    )
    args = parser.parse_args()

    if not args.wallet and not args.new:
        parser.error("Provide a wallet name to re-pair, or --new NAME to create one")

    if args.new:
        # --- New wallet ---
        name = args.new
        if await wallet_exists(name):
            print(f"Error: Wallet '{name}' already exists.")
            return

        if args.restore:
            mnemonic = input("Mnemonic seed phrase: ")
        else:
            m = Mnemonic()
            mnemonic = m.generate()
            print(f"Generated mnemonic (SAVE THIS):\n  {mnemonic}\n")

        ssp = await SSPWallet.create_paired(name, mnemonic, args.relay)
        is_repair = False
    else:
        # --- Re-pair existing ---
        name = args.wallet
        if not await wallet_exists(name):
            print(f"Error: Wallet '{name}' not found.")
            return

        w = await Wallet.open(name)
        if not w.multisig:
            print(f"Error: '{name}' is not a multisig wallet. Use --new to create one.")
            return

        ssp = await SSPWallet.repair(w, args.relay)
        is_repair = True

    print("=" * 60)
    print(f"SSP PAIRING — {'re-pair' if is_repair else 'new'}: {name}")
    print("=" * 60)

    # Step 1: BTC identity sync
    btc_xpub = ssp.xpub_identity()
    identity = ssp.identity_key()

    print("\nSTEP 1: Sync BTC identity chain")
    print("Scan this QR code with SSP Key:\n")
    print_qr(btc_xpub)
    print(f"Manual input: btc:{btc_xpub}")

    print("\nWaiting for SSP Key BTC sync response...")
    try:
        await ssp.wait_for_btc_sync(timeout=300)
        print("BTC sync received!")
    except Exception as e:
        print(f"\nBTC sync failed: {e}")
        await ssp.close()
        return

    # Step 2: Flux chain sync
    flux_xpub = await ssp.pair_with_key()

    print("\nSTEP 2: Sync Flux chain")
    print("Switch to Flux in SSP Key, then scan:\n")
    print_qr(flux_xpub)
    print(f"Manual input: flux:{flux_xpub}")
    print(f"Wallet identity: {identity.address()}")

    print("\nWaiting for SSP Key Flux sync response...")
    try:
        await ssp.wait_for_chain_sync(timeout=300)
        print("Flux sync received!")
    except Exception as e:
        print(f"\nFlux sync failed: {e}")
        await ssp.close()
        return

    # Step 3: Complete
    if is_repair:
        await ssp.complete_repair()
        ms_wallet = ssp.wallet
        if ms_wallet is None:
            print("\nError: repair did not produce a wallet.")
            await ssp.close()
            return
        print(f"\nRe-pairing complete for: {ms_wallet.name}")
    else:
        ms_wallet = await ssp.complete_pairing()
        if ms_wallet is None:
            print("\nError: pairing did not produce a wallet.")
            await ssp.close()
            return
        key = await ms_wallet.new_key()
        print(f"\nMultisig wallet created: {ms_wallet.name}")
        print(f"First address: {key.address}")

    print("\nTo send via SSP co-signing:")
    print(f"  uv run python examples/ssp_send.py --wallet {ms_wallet.name} --to ADDRESS --amount SATS")

    await ssp.close()


if __name__ == "__main__":
    asyncio.run(main())
