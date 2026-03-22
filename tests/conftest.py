"""Global test configuration."""

import sys

import pytest


@pytest.fixture(autouse=True)
def _restore_stdin(monkeypatch: pytest.MonkeyPatch):
    """Ensure sys.stdin.isatty() returns True during tests."""
    monkeypatch.setattr("sys.stdin", sys.__stdin__)


@pytest.fixture(autouse=True)
def _reset_store():
    """Reset wallet store state between tests."""
    import fluxwallet.wallet.core as _wmod
    yield
    _wmod._mgr.reset()
