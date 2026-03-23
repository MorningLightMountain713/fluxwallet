from __future__ import annotations

import httpx

from fluxwallet.sapling import SHIELDED_AVAILABLE
from fluxwallet.sapling.keys import SaplingIncomingViewingKey
from fluxwallet.sapling.notes import SaplingNote


def _require_sapling() -> None:
    if not SHIELDED_AVAILABLE:
        raise RuntimeError(
            "fluxwallet_sapling is not installed. "
            "Install it with: pip install fluxwallet-sapling"
        )


class SaplingScanner:
    """Fetches Sapling data from the explorer and trial-decrypts locally."""

    def __init__(self, explorer_url: str, ivk: SaplingIncomingViewingKey) -> None:
        _require_sapling()
        self._explorer_url = explorer_url.rstrip("/")
        self._ivk = ivk

    async def scan_range(
        self,
        from_height: int,
        to_height: int,
    ) -> list[SaplingNote]:
        """Fetch commitments from explorer, trial-decrypt each locally.

        Returns a list of successfully decrypted notes that belong to this key.
        """
        notes: list[SaplingNote] = []
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{self._explorer_url}/api/v1/sapling/commitments",
                params={"from": from_height, "to": to_height},
                timeout=60.0,
            )
            response.raise_for_status()
            commitments = response.json()

        for commitment in commitments:
            cmu = bytes.fromhex(commitment["cmu"])
            epk = bytes.fromhex(commitment["epk"])
            enc_ciphertext = bytes.fromhex(commitment["enc_ciphertext"])
            height = commitment["height"]

            result = self._ivk.try_decrypt(cmu, epk, enc_ciphertext, height)
            if result is not None:
                note = SaplingNote(
                    value=result["value"],
                    rcm=result["rcm"],
                    address=result["address"],
                    position=commitment["position"],
                    block_height=height,
                    txid=commitment["txid"],
                    output_index=commitment["output_index"],
                    nullifier=result["nullifier"],
                )
                notes.append(note)

        return notes

    async def check_spent(
        self,
        notes: list[SaplingNote],
        up_to_height: int,
    ) -> list[str]:
        """Fetch nullifiers from explorer, return txids of spent notes.

        Also marks notes as spent in-place.
        """
        if not notes:
            return []

        min_height = min(n.block_height for n in notes)
        nullifier_map = {n.nullifier.hex(): n for n in notes}
        spent_txids: list[str] = []

        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{self._explorer_url}/api/v1/sapling/nullifiers",
                params={"from": min_height, "to": up_to_height},
                timeout=60.0,
            )
            response.raise_for_status()
            nullifiers = response.json()

        for nf_entry in nullifiers:
            nf_hex = nf_entry["nullifier"]
            if nf_hex in nullifier_map:
                note = nullifier_map[nf_hex]
                note.spent = True
                note.spending_txid = nf_entry["txid"]
                spent_txids.append(nf_entry["txid"])

        return spent_txids

    async def get_tree_root(self, height: int) -> bytes:
        """Get Sapling tree root at height from explorer."""
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{self._explorer_url}/api/v1/sapling/tree-state/{height}",
                timeout=30.0,
            )
            response.raise_for_status()
            data = response.json()

        return bytes.fromhex(data["root"])
