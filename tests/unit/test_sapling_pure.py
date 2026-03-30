"""Tests for Sapling pure-Python logic — no Rust dependency required."""

from __future__ import annotations

import sys
from unittest.mock import MagicMock

import pytest

from fluxwallet.sapling import SHIELDED_AVAILABLE
from fluxwallet.sapling.notes import SaplingNote


def _make_note(
    value: int = 100_000,
    position: int = 0,
    spent: bool = False,
    spending_txid: str | None = None,
) -> SaplingNote:
    """Helper to build a SaplingNote with sensible defaults."""
    return SaplingNote(
        value=value,
        rcm=b"\x01" * 32,
        address=b"\x02" * 43,
        position=position,
        block_height=500_000,
        txid="aa" * 32,
        output_index=0,
        nullifier=b"\x03" * 32,
        spent=spent,
        spending_txid=spending_txid,
    )


# ---------------------------------------------------------------------------
# SHIELDED_AVAILABLE flag
# ---------------------------------------------------------------------------


class TestShieldedAvailable:
    def test_is_bool(self):
        assert isinstance(SHIELDED_AVAILABLE, bool)


# ---------------------------------------------------------------------------
# SaplingNote dataclass
# ---------------------------------------------------------------------------


class TestSaplingNote:
    def test_create_with_all_fields(self):
        note = SaplingNote(
            value=50_000,
            rcm=b"\xaa" * 32,
            address=b"\xbb" * 43,
            position=7,
            block_height=600_000,
            txid="cc" * 32,
            output_index=2,
            nullifier=b"\xdd" * 32,
            spent=True,
            spending_txid="ee" * 32,
        )
        assert note.value == 50_000
        assert note.rcm == b"\xaa" * 32
        assert note.address == b"\xbb" * 43
        assert note.position == 7
        assert note.block_height == 600_000
        assert note.txid == "cc" * 32
        assert note.output_index == 2
        assert note.nullifier == b"\xdd" * 32
        assert note.spent is True
        assert note.spending_txid == "ee" * 32

    def test_defaults(self):
        note = _make_note()
        assert note.spent is False
        assert note.spending_txid is None

    def test_equality(self):
        a = _make_note(value=1000, position=1)
        b = _make_note(value=1000, position=1)
        assert a == b

    def test_inequality_on_value(self):
        a = _make_note(value=1000)
        b = _make_note(value=2000)
        assert a != b


# ---------------------------------------------------------------------------
# SaplingPaymentAddress — import requires stubbing fluxwallet_sapling
# ---------------------------------------------------------------------------


class TestSaplingPaymentAddress:
    """SaplingPaymentAddress lives in keys.py which has a top-level ``import fluxwallet_sapling``.

    We stub that module so the import succeeds even without the Rust extension.
    """

    @pytest.fixture(autouse=True)
    def _stub_rust_module(self):
        """Temporarily add a fake fluxwallet_sapling to sys.modules."""
        fake = MagicMock()
        old = sys.modules.get("fluxwallet_sapling")
        sys.modules["fluxwallet_sapling"] = fake

        # Force re-import so keys.py picks up the stub
        mods_to_clear = [k for k in sys.modules if k.startswith("fluxwallet.sapling.keys")]
        saved = {k: sys.modules.pop(k) for k in mods_to_clear}

        yield

        # Restore original state
        for k, v in saved.items():
            sys.modules[k] = v
        if old is not None:
            sys.modules["fluxwallet_sapling"] = old
        else:
            sys.modules.pop("fluxwallet_sapling", None)

    def test_to_bytes_returns_input(self):
        from fluxwallet.sapling.keys import SaplingPaymentAddress  # noqa: PLC0415

        raw = b"\x00" * 43
        addr = SaplingPaymentAddress(raw)
        assert addr.to_bytes() == raw
        assert isinstance(addr.to_bytes(), bytes)

    def test_to_bytes_preserves_content(self):
        from fluxwallet.sapling.keys import SaplingPaymentAddress  # noqa: PLC0415

        raw = bytes(range(43))
        addr = SaplingPaymentAddress(raw)
        assert addr.to_bytes() == raw

    def test_repr(self):
        from fluxwallet.sapling.keys import SaplingPaymentAddress  # noqa: PLC0415

        addr = SaplingPaymentAddress(b"\xab\xcd" * 22)
        r = repr(addr)
        assert "SaplingPaymentAddress" in r


# ---------------------------------------------------------------------------
# Balance calculation (logic extracted from ShieldedWallet.balance)
# ---------------------------------------------------------------------------


class TestBalanceCalculation:
    """The balance/unspent logic is simple list comprehension — test it directly on plain SaplingNote lists without
    constructing a ShieldedWallet."""

    @staticmethod
    def _balance(notes: list[SaplingNote]) -> int:
        return sum(n.value for n in notes if not n.spent)

    @staticmethod
    def _unspent(notes: list[SaplingNote]) -> list[SaplingNote]:
        return [n for n in notes if not n.spent]

    def test_all_unspent(self):
        notes = [_make_note(value=v) for v in (10_000, 20_000, 30_000)]
        assert self._balance(notes) == 60_000
        assert len(self._unspent(notes)) == 3

    def test_mixed_spent_unspent(self):
        notes = [
            _make_note(value=10_000, spent=False),
            _make_note(value=20_000, spent=True, spending_txid="ff" * 32),
            _make_note(value=30_000, spent=False),
        ]
        assert self._balance(notes) == 40_000
        assert len(self._unspent(notes)) == 2

    def test_all_spent(self):
        notes = [_make_note(value=50_000, spent=True)]
        assert self._balance(notes) == 0
        assert self._unspent(notes) == []

    def test_empty(self):
        assert self._balance([]) == 0
        assert self._unspent([]) == []


# ---------------------------------------------------------------------------
# Coin selection — largest-first (logic from ShieldedWallet._select_notes)
# ---------------------------------------------------------------------------


def _select_notes(notes: list[SaplingNote], amount_needed: int) -> list[SaplingNote]:
    """Replica of ShieldedWallet._select_notes for testing without Rust."""
    available = sorted([n for n in notes if not n.spent], key=lambda n: n.value, reverse=True)
    selected: list[SaplingNote] = []
    total = 0
    for note in available:
        selected.append(note)
        total += note.value
        if total >= amount_needed:
            return selected
    raise ValueError(f"Insufficient shielded balance: need {amount_needed}, have {total}")


class TestCoinSelection:
    def test_single_note_sufficient(self):
        notes = [_make_note(value=100_000)]
        selected = _select_notes(notes, 50_000)
        assert len(selected) == 1
        assert selected[0].value == 100_000

    def test_largest_first_ordering(self):
        notes = [
            _make_note(value=10_000, position=0),
            _make_note(value=50_000, position=1),
            _make_note(value=30_000, position=2),
        ]
        selected = _select_notes(notes, 40_000)
        # Should pick 50_000 first (largest), which is already enough
        assert len(selected) == 1
        assert selected[0].value == 50_000

    def test_multiple_notes_needed(self):
        notes = [
            _make_note(value=10_000, position=0),
            _make_note(value=20_000, position=1),
            _make_note(value=30_000, position=2),
        ]
        # Need 45_000 — should pick 30_000 then 20_000 = 50_000
        selected = _select_notes(notes, 45_000)
        assert len(selected) == 2
        values = [n.value for n in selected]
        assert values == [30_000, 20_000]

    def test_exact_amount(self):
        notes = [_make_note(value=25_000, position=i) for i in range(4)]
        selected = _select_notes(notes, 100_000)
        assert sum(n.value for n in selected) == 100_000

    def test_skips_spent_notes(self):
        notes = [
            _make_note(value=100_000, spent=True),
            _make_note(value=20_000, position=1),
        ]
        selected = _select_notes(notes, 20_000)
        assert len(selected) == 1
        assert selected[0].value == 20_000

    def test_insufficient_balance_raises(self):
        notes = [_make_note(value=10_000)]
        with pytest.raises(ValueError, match="Insufficient shielded balance"):
            _select_notes(notes, 50_000)

    def test_insufficient_balance_empty(self):
        with pytest.raises(ValueError, match="Insufficient shielded balance"):
            _select_notes([], 1)


# ---------------------------------------------------------------------------
# ScanResult frozen dataclass (scanner.py has top-level httpx import,
# but ScanResult itself is a plain frozen dataclass — test if importable)
# ---------------------------------------------------------------------------


class TestScanResult:
    """ScanResult is defined in scanner.py which imports httpx at module level.

    httpx should be installed as a project dependency, so the import should work.  If not, skip gracefully.
    """

    @pytest.fixture(autouse=True)
    def _import_scan_result(self):
        try:
            from fluxwallet.sapling.scanner import ScanResult  # noqa: PLC0415

            self.ScanResult = ScanResult
            self.available = True
        except (ImportError, RuntimeError):
            self.available = False

    def test_importable(self):
        if not self.available:
            pytest.skip("ScanResult not importable without dependencies")
        assert self.ScanResult is not None

    def test_frozen(self):
        if not self.available:
            pytest.skip("ScanResult not importable without dependencies")
        assert self.ScanResult.__dataclass_params__.frozen is True

    def test_construction(self):
        if not self.available:
            pytest.skip("ScanResult not importable without dependencies")
        note = _make_note()
        result = self.ScanResult(notes=[note], chain_height=600_000, commitments=[])
        assert result.chain_height == 600_000
        assert len(result.notes) == 1

    def test_immutable(self):
        if not self.available:
            pytest.skip("ScanResult not importable without dependencies")
        from dataclasses import FrozenInstanceError  # noqa: PLC0415

        result = self.ScanResult(notes=[], chain_height=1, commitments=[])
        with pytest.raises(FrozenInstanceError):
            result.chain_height = 2  # type: ignore[misc]
