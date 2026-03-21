#!/usr/bin/env python3
"""
Encryption demo — encrypt, unlock, and change password on a database.

This uses an in-memory database so it won't affect your real wallet.

Usage:
    uv run python examples/encryption_demo.py
"""

import asyncio

from fluxwallet.db import Db, EncryptedBinary, EncryptedString
from fluxwallet.wallet import Wallet


def _reset_encryption():
    EncryptedBinary.key = None
    EncryptedBinary.encryption_enabled = False
    EncryptedString.key = None
    EncryptedString.encryption_enabled = False


async def main():
    # Use in-memory database for demo
    db_uri = "sqlite+aiosqlite://"
    db = await Db.start(db_uri=db_uri)

    # Create a wallet (unencrypted)
    w = await Wallet.create("encrypt_demo", network="flux", db_uri=db_uri)
    key = await w.get_key()
    print(f"Created wallet: {w.name}")
    print(f"Address: {key.address}")
    print()

    # Encrypt the database
    print("Encrypting database...")
    derived_key = await db.encrypt_with_password("my_secure_password")
    print(f"Derived key (hex): {derived_key[:16]}...")
    print(f"Key length: {len(derived_key)} chars (32 bytes)")
    print()

    # Simulate restart — reset encryption state
    _reset_encryption()

    # Try to read without unlocking — would fail
    print("After 'restart' — encryption state reset.")
    print("Database is encrypted, must unlock before reading keys.")
    print()

    # Unlock with password
    print("Unlocking with password...")
    success = await db.unlock_with_password("my_secure_password")
    print(f"Unlock success: {success}")
    print()

    # Read the wallet — works now
    w2 = await Wallet.open("encrypt_demo", db_uri=db_uri)
    key2 = await w2.get_key()
    print(f"Reopened wallet: {w2.name}")
    print(f"Same address: {key.address == key2.address}")
    print()

    # Change password
    print("Changing password...")
    new_key = await db.change_password("my_secure_password", "new_password_456")
    print(f"New derived key: {new_key[:16]}...")
    print()

    # Verify new password works
    _reset_encryption()
    success = await db.unlock_with_password("new_password_456")
    print(f"Unlock with new password: {success}")

    # Verify old password fails
    _reset_encryption()
    success = await db.unlock_with_password("my_secure_password")
    print(f"Unlock with old password: {success}")
    print()

    print("Done!")
    await Db.close_all()


if __name__ == "__main__":
    asyncio.run(main())
