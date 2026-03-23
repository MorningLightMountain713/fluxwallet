from __future__ import annotations

try:
    import fluxwallet_sapling as _sapling  # noqa: F401  # type: ignore[unresolved-import]
    SHIELDED_AVAILABLE = True
except ImportError:
    SHIELDED_AVAILABLE = False

from fluxwallet.sapling.keys import (
    SaplingSpendingKey,
    SaplingFullViewingKey,
    SaplingIncomingViewingKey,
    SaplingPaymentAddress,
)

if SHIELDED_AVAILABLE:
    from fluxwallet.sapling.scanner import SaplingScanner
    from fluxwallet.sapling.tree import SaplingTree
    from fluxwallet.sapling.wallet import ShieldedWallet

__all__ = [
    "SHIELDED_AVAILABLE",
    "SaplingSpendingKey",
    "SaplingFullViewingKey",
    "SaplingIncomingViewingKey",
    "SaplingPaymentAddress",
]

if SHIELDED_AVAILABLE:
    __all__ += [
        "SaplingScanner",
        "SaplingTree",
        "ShieldedWallet",
    ]
