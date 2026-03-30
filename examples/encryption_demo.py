#!/usr/bin/env python3
"""Encryption demo — save, unlock, and change password on a wallet file.

Uses a temporary file so it won't affect your real wallet.

Usage:
    uv run python examples/encryption_demo.py
"""

import asyncio
import os
import tempfile

from fluxwallet.wallet import Wallet
from fluxwallet.wallet.store_access import _mgr
from fluxwallet.wallet_file import (
    change_password,
    is_wallet_file,
    load_wallet,
    unwrap_master_key,
)


async def main():
    # Use a temporary file for the demo
    fd, tmp_path = tempfile.mkstemp(suffix=".fxwl")
    os.close(fd)
    os.unlink(tmp_path)

    password = "my_secure_password_123"

    try:
        # Point the store manager at our temp file
        _mgr.configure(path=tmp_path, password=password)

        # Create a wallet (triggers first save with encryption)
        w = await Wallet.create("encrypt_demo", network="flux")
        key = await w.get_key()
        print(f"Created wallet: {w.name}")
        print(f"Address: {key.address}")
        print()

        # Force a save so the file exists on disk
        await _mgr.save()
        print(f"Wallet file saved: {is_wallet_file(tmp_path)}")
        print()

        # Simulate restart — reset in-memory state
        _mgr.reset()

        print("After 'restart' — encryption state reset.")
        print("Wallet file is encrypted, must unlock before reading keys.")
        print()

        # Unlock with password (unwrap master key via Argon2id)
        print("Unlocking with password...")
        mk = unwrap_master_key(tmp_path, password)
        print(f"Master key (hex): {mk.hex()[:16]}...")
        print(f"Key length: {len(mk)} bytes")
        print()

        # Re-open the store with the master key
        _mgr.configure(path=tmp_path, password=password)
        w2 = await Wallet.open("encrypt_demo")
        key2 = await w2.get_key()
        print(f"Reopened wallet: {w2.name}")
        print(f"Same address: {key.address == key2.address}")
        print()

        # Change password (only rewrites the header, payload untouched)
        print("Changing password...")
        new_password = "new_password_456!"
        change_password(tmp_path, password, new_password)
        print("Password changed successfully.")
        print()

        # Verify new password works
        _mgr.reset()
        new_mk = unwrap_master_key(tmp_path, new_password)
        data = load_wallet(tmp_path, master_key=new_mk)
        print(f"Unlock with new password: True (loaded {len(data.get('wallets', []))} wallet(s))")

        # Verify old password fails
        try:
            unwrap_master_key(tmp_path, password)
            print("Unlock with old password: True (unexpected!)")
        except Exception:
            print("Unlock with old password: False (expected)")
        print()

        print("Done!")
    finally:
        _mgr.reset()
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)


if __name__ == "__main__":
    asyncio.run(main())
