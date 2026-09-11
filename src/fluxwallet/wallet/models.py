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


@dataclass
class FanoutResult:
    """Outcome of paying many equal outputs from a single transaction.

    Carries the real vout indices of the payment outputs. Outputs are shuffled
    before signing, so nothing downstream may assume they run 0..count-1 — and a
    collateral is identified by its outpoint, so a wrong index is a dead node.
    """

    txid: str = ""
    vouts: list[int] = field(default_factory=list)
    error: str | None = None
    unconfirmed: list[str] = field(default_factory=list)
    verified: bool = False
    """Whether `vouts` was confirmed against the mined transaction, not just the signed one."""
    dry_run: bool = False
    """Whether the transaction was built and signed but deliberately never broadcast."""
    rawtx: str = ""
    """Signed transaction hex. Populated only on a dry run, so the caller can decode it
    with something other than the code that built it before committing real money."""

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def outpoints(self) -> list[tuple[str, int]]:
        """The payment outputs as (txid, index) pairs, as a node config needs them."""
        return [(self.txid, n) for n in self.vouts]
