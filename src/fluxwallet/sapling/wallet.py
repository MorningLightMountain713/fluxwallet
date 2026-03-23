from __future__ import annotations

from fluxwallet.sapling import SHIELDED_AVAILABLE
from fluxwallet.sapling.keys import SaplingPaymentAddress, SaplingSpendingKey
from fluxwallet.sapling.notes import SaplingNote
from fluxwallet.sapling.scanner import SaplingScanner
from fluxwallet.sapling.tree import SaplingTree


def _require_sapling() -> None:
    if not SHIELDED_AVAILABLE:
        raise RuntimeError(
            "fluxwallet_sapling is not installed. "
            "Install it with: pip install fluxwallet-sapling"
        )


class ShieldedWallet:
    """Manages shielded wallet state: notes, balances, and transactions.

    Coordinates scanning, tree building, and transaction construction
    for a single Sapling spending key.
    """

    def __init__(
        self,
        spending_key: SaplingSpendingKey,
        explorer_url: str,
    ) -> None:
        _require_sapling()
        self._spending_key = spending_key
        self._explorer_url = explorer_url.rstrip("/")
        self._notes: list[SaplingNote] = []
        self._last_scanned_height: int = 0

        fvk = spending_key.full_viewing_key()
        ivk = fvk.incoming_viewing_key()
        self._scanner = SaplingScanner(explorer_url, ivk)
        self._tree = SaplingTree()

    async def sync(self, up_to_height: int | None = None) -> int:
        """Scan for new notes from last scanned height.

        Returns the count of new notes found.
        """
        if up_to_height is None:
            raise ValueError(
                "up_to_height is required (chain tip not auto-detected yet)"
            )

        if up_to_height <= self._last_scanned_height:
            return 0

        # Scan for new notes
        new_notes = await self._scanner.scan_range(
            self._last_scanned_height + 1,
            up_to_height,
        )

        # Sync the commitment tree
        await self._tree.sync_from_explorer(
            self._explorer_url,
            self._last_scanned_height + 1,
            up_to_height,
        )

        # Check which existing notes have been spent
        if self._notes:
            await self._scanner.check_spent(self._notes, up_to_height)

        # Check which new notes are already spent
        if new_notes:
            await self._scanner.check_spent(new_notes, up_to_height)

        self._notes.extend(new_notes)
        self._last_scanned_height = up_to_height

        return len(new_notes)

    def balance(self) -> int:
        """Sum of unspent note values in satoshis."""
        return sum(n.value for n in self._notes if not n.spent)

    def unspent_notes(self) -> list[SaplingNote]:
        """All unspent notes."""
        return [n for n in self._notes if not n.spent]

    @property
    def last_scanned_height(self) -> int:
        """The last block height that was scanned."""
        return self._last_scanned_height

    async def shield(
        self,
        value: int,
        fee: int = 10000,
    ) -> bytes:
        """Create t->z shielding transaction.

        Returns raw transaction bytes.
        """
        raise NotImplementedError(
            "Shielding transactions require proof generation, "
            "which is not yet implemented."
        )

    async def send(
        self,
        to_address: SaplingPaymentAddress,
        value: int,
        fee: int = 10000,
        memo: bytes = b"",
    ) -> bytes:
        """Create z->z shielded transaction.

        Returns raw transaction bytes.
        """
        raise NotImplementedError(
            "Shielded send requires proof generation, "
            "which is not yet implemented."
        )

    async def deshield(
        self,
        to_address: str,
        value: int,
        fee: int = 10000,
    ) -> bytes:
        """Create z->t deshielding transaction.

        Returns raw transaction bytes.
        """
        raise NotImplementedError(
            "Deshielding transactions require proof generation, "
            "which is not yet implemented."
        )
