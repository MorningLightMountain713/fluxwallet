from __future__ import annotations

from typing import TYPE_CHECKING

from fluxwallet.encoding import addr_base58_to_pubkeyhash
from fluxwallet.sapling import fluxwallet_sapling, require_sapling
from fluxwallet.sapling.scanner import SaplingScanner
from fluxwallet.sapling.tree import SaplingTree

if TYPE_CHECKING:
    from fluxwallet.sapling.keys import SaplingPaymentAddress, SaplingSpendingKey
    from fluxwallet.sapling.notes import SaplingNote


def _ensure_params_loaded() -> None:
    """Load Sapling proving parameters if not already loaded."""
    require_sapling()
    if not fluxwallet_sapling.params_loaded():
        fluxwallet_sapling.load_sapling_params()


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
        require_sapling()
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

    def _select_notes(self, amount_needed: int) -> list[SaplingNote]:
        """Pick unspent notes whose total value covers the required amount.

        Uses largest-first selection to minimise the number of spends.
        """
        available = sorted(self.unspent_notes(), key=lambda n: n.value, reverse=True)
        selected: list[SaplingNote] = []
        total = 0
        for note in available:
            selected.append(note)
            total += note.value
            if total >= amount_needed:
                return selected
        raise ValueError(
            f"Insufficient shielded balance: need {amount_needed}, have {total}"
        )

    def _build_spend_dicts(
        self,
        notes: list[SaplingNote],
    ) -> list[dict[str, bytes | int]]:
        """Build the spend input dicts that the Rust builder expects."""
        fvk_bytes = self._spending_key.full_viewing_key().raw_bytes()
        spend_dicts: list[dict[str, bytes | int]] = []
        for note in notes:
            witness_bytes = self._tree.witness(note.position)
            spend_dicts.append(
                {
                    "fvk_bytes": fvk_bytes,
                    "note_value": note.value,
                    "rcm_bytes": note.rcm,
                    "address_bytes": note.address,
                    "witness_bytes": witness_bytes,
                }
            )
        return spend_dicts

    async def shield(
        self,
        transparent_inputs: list[dict[str, bytes | int]],
        value: int,
        fee: int = 10000,
    ) -> bytes:
        """Create t->z shielding transaction.

        transparent_inputs: list of dicts, each with:
            txid: bytes (32-byte txid, internal byte order)
            vout: int
            address_hash: bytes (20-byte pubkeyhash)
            value: int (satoshis)
            secret_key: bytes (32-byte raw private key)

        The Rust builder handles the transparent input signing and
        creates the shielded output to our default z-address.
        """
        _ensure_params_loaded()

        # Shielded output goes to our own default address
        default_addr = self._spending_key.default_address()
        outputs: list[dict[str, bytes | int]] = [
            {
                "address_bytes": default_addr.to_bytes(),
                "value": value,
                "memo": b"",
            },
        ]

        # No sapling spends, no anchor needed for output-only
        # but builder requires one — use the current tree root
        anchor = self._tree.root()

        result = fluxwallet_sapling.build_shielded_transaction(
            spending_key_bytes=self._spending_key.raw_bytes(),
            spends=[],
            outputs=outputs,
            anchor_bytes=anchor,
            fee=fee,
            transparent_inputs=transparent_inputs,
        )

        return bytes(result["raw_tx"])

    async def send(
        self,
        to_address: SaplingPaymentAddress,
        value: int,
        fee: int = 10000,
        memo: bytes = b"",
    ) -> bytes:
        """Create z->z shielded transaction.

        Selects unspent notes, builds witnesses, generates proofs via the
        Rust crate, and returns the raw serialized transaction bytes.
        """
        _ensure_params_loaded()

        total_needed = value + fee
        selected = self._select_notes(total_needed)

        anchor = self._tree.root()
        spend_dicts = self._build_spend_dicts(selected)

        # Primary output: send to recipient
        outputs: list[dict[str, bytes | int]] = [
            {
                "address_bytes": to_address.to_bytes(),
                "value": value,
                "memo": memo,
            },
        ]

        # Change output: return surplus to our own default address
        input_total = sum(n.value for n in selected)
        change = input_total - total_needed
        if change > 0:
            outputs.append(
                {
                    "address_bytes": self._spending_key.default_address().to_bytes(),
                    "value": change,
                    "memo": b"",
                }
            )

        result = fluxwallet_sapling.build_shielded_transaction(
            spending_key_bytes=self._spending_key.raw_bytes(),
            spends=spend_dicts,
            outputs=outputs,
            anchor_bytes=anchor,
            fee=fee,
        )

        return bytes(result["raw_tx"])

    async def deshield(
        self,
        to_address: str,
        value: int,
        fee: int = 10000,
    ) -> bytes:
        """Create z->t deshielding transaction.

        Spends shielded notes and sends to a transparent address.
        """
        _ensure_params_loaded()

        total_needed = value + fee
        selected = self._select_notes(total_needed)

        anchor = self._tree.root()
        spend_dicts = self._build_spend_dicts(selected)

        # Decode the transparent destination address
        pkh = addr_base58_to_pubkeyhash(to_address)
        # Flux uses t1 (p2pkh) and t3 (p2sh) prefixes
        address_type = "p2sh" if to_address.startswith("t3") else "p2pkh"

        transparent_outputs: list[dict[str, bytes | int | str]] = [
            {
                "address_hash": pkh,
                "address_type": address_type,
                "value": value,
            },
        ]

        # Shielded change output for surplus
        sapling_outputs: list[dict[str, bytes | int]] = []
        input_total = sum(n.value for n in selected)
        change = input_total - total_needed
        if change > 0:
            sapling_outputs.append(
                {
                    "address_bytes": self._spending_key.default_address().to_bytes(),
                    "value": change,
                    "memo": b"",
                }
            )

        result = fluxwallet_sapling.build_shielded_transaction(
            spending_key_bytes=self._spending_key.raw_bytes(),
            spends=spend_dicts,
            outputs=sapling_outputs,
            anchor_bytes=anchor,
            fee=fee,
            transparent_outputs=transparent_outputs,
        )

        return bytes(result["raw_tx"])
