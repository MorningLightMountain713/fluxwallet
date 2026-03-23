"""Reusable TypeIs guard functions for fluxwallet.

These narrow types in *both* branches of an ``if`` / ``else``, unlike
``TypeGuard`` which only narrows the truthy branch.  Lazy imports are
used inside each function body to avoid circular-import issues.

Example::

    from fluxwallet.type_guards import is_network

    def connect(target: str | Network) -> None:
        if is_network(target):
            target.name        # narrowed to Network
        else:
            Network(target)    # narrowed to str
"""

from __future__ import annotations

from typing import TYPE_CHECKING, TypeIs

if TYPE_CHECKING:
    from fluxwallet.keys import HDKey, Key
    from fluxwallet.networks import Network
    from fluxwallet.transactions import TransactionMixin
    from fluxwallet.wallet.wallet_key import WalletKey


# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------

def is_network(val: str | Network) -> TypeIs[Network]:
    """Narrow *val* to :class:`~fluxwallet.networks.Network`."""
    from fluxwallet.networks import Network

    return isinstance(val, Network)


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------

def is_hdkey(val: HDKey | Key | str | bytes | None) -> TypeIs[HDKey]:
    """Narrow *val* to :class:`~fluxwallet.keys.HDKey`."""
    from fluxwallet.keys import HDKey

    return isinstance(val, HDKey)


def is_key(val: HDKey | Key | str | bytes | None) -> TypeIs[Key]:
    """Narrow *val* to :class:`~fluxwallet.keys.Key` (but not ``HDKey``)."""
    from fluxwallet.keys import HDKey, Key

    return isinstance(val, Key) and not isinstance(val, HDKey)


def is_wallet_key(val: WalletKey | HDKey | None) -> TypeIs[WalletKey]:
    """Narrow *val* to :class:`~fluxwallet.wallet.wallet_key.WalletKey`."""
    from fluxwallet.wallet.wallet_key import WalletKey

    return isinstance(val, WalletKey)


# ---------------------------------------------------------------------------
# Primitives
# ---------------------------------------------------------------------------

def is_bytes(val: str | bytes) -> TypeIs[bytes]:
    """Narrow *val* to ``bytes``."""
    return isinstance(val, bytes)


def is_str(val: str | bytes | int) -> TypeIs[str]:
    """Narrow *val* to ``str``."""
    return isinstance(val, str)


# ---------------------------------------------------------------------------
# Transactions
# ---------------------------------------------------------------------------

def is_transaction_mixin(val: object) -> TypeIs[TransactionMixin]:
    """Narrow *val* to :class:`~fluxwallet.transactions.TransactionMixin`."""
    from fluxwallet.transactions import TransactionMixin

    return isinstance(val, TransactionMixin)
