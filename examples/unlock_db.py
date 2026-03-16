#!/usr/bin/env python3
"""
Unlock an encrypted fluxwallet database.

The encryption key is sha256(password).hexdigest().
Pass the password as a command-line argument or enter interactively.

Usage:
    uv run python examples/unlock_db.py [password]
"""

import asyncio
import hashlib
import sys

from fluxwallet.config.config import DEFAULT_DATABASE
from fluxwallet.db import Db


async def try_password(password: str) -> bool:
    key = hashlib.sha256(password.encode("utf-8")).hexdigest()
    print(f"Trying key: {key[:16]}...")

    db = await Db.start()
    await db.set_db_encryption(key)

    if await db.validate_key():
        print("Password correct!")
        return True
    else:
        print("Wrong password.")
        return False


async def main():
    if len(sys.argv) > 1:
        password = sys.argv[1]
    else:
        password = input("Enter database password: ")

    if await try_password(password):
        # Open a wallet to prove it works
        from fluxwallet.wallet import Wallet

        for name in ["beaver", "chud", "bernard"]:
            try:
                w = await Wallet.open(name)
                keys = await w.keys()
                main_key = w.main_key
                print(f"  {name}: {len(keys)} keys, private={main_key.is_private}")

                # Try to get WIF of first address key
                addr_keys = [k for k in keys if k.depth == 5 and k.address.startswith("t1")]
                if addr_keys:
                    k = addr_keys[0]
                    print(f"    first key WIF starts with: {k.wif[:8]}...")
            except Exception as e:
                print(f"  {name}: {type(e).__name__}: {e}")


if __name__ == "__main__":
    asyncio.run(main())
