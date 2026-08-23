"""Shared data models for the wallet package."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Utxo:
    """An unspent transaction output available for spending."""

    key_id: int
    output_n: int
    value: int
    spent: bool
    script: bytes | None
    script_type: str
    address: str
    confirmations: int
    txid: str
    network_name: str
    transaction_id: int


@dataclass
class BatchSendResult:
    """Outcome of spending a set of UTXOs one transaction at a time."""

    txids: list[str]
    spent: int = 0
    error: str | None = None
    unconfirmed: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.error is None


@dataclass
class SplitResult:
    """Outcome of a UTXO split.

    Batch operations report partial progress rather than raising, so a run that
    dies halfway still tells the caller exactly which transactions were broadcast.
    """

    txids: list[str]
    error: str | None = None
    unconfirmed: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.error is None
