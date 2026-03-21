"""Global test configuration.

Restores real stdin and resets encryption state between tests.
"""

import sys

import pytest

from fluxwallet.db import EncryptedBinary, EncryptedString


@pytest.fixture(autouse=True)
def _restore_stdin(monkeypatch: pytest.MonkeyPatch):
    """Ensure sys.stdin.isatty() returns True during tests.

    pytest replaces stdin with DontReadFromInput which reports
    isatty()=False, causing load_key_from_stdin() to try reading.
    We restore the real stdin so isatty() correctly returns True
    (tests are run from a terminal, not a pipe).
    """
    monkeypatch.setattr("sys.stdin", sys.__stdin__)


@pytest.fixture(autouse=True)
def _reset_encryption():
    """Reset encryption class variables between tests.

    EncryptedBinary/EncryptedString use class-level state that
    persists across tests. Without this, an encryption test can
    leave encryption_enabled=True, causing subsequent tests on
    unencrypted DBs to fail.
    """
    yield
    EncryptedBinary.key = None
    EncryptedBinary.encryption_enabled = False
    EncryptedString.key = None
    EncryptedString.encryption_enabled = False
