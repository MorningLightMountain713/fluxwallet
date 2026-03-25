"""Tests for wallet_file key loading and auto-unlock priority."""

from __future__ import annotations

import io
from unittest.mock import patch

from fluxwallet.wallet_file import (
    load_key_from_stdin,
    try_auto_unlock,
)

_TEST_KEY = bytes.fromhex("ab" * 32)
_TEST_HEX = "ab" * 32


def test_load_key_from_stdin_piped():
    fake_stdin = io.StringIO(_TEST_HEX + "\n")
    fake_stdin.isatty = lambda: False  # type: ignore[attr-defined]
    with patch("sys.stdin", fake_stdin):
        result = load_key_from_stdin()
    assert result == _TEST_KEY


def test_load_key_from_stdin_tty():
    fake_stdin = io.StringIO(_TEST_HEX + "\n")
    fake_stdin.isatty = lambda: True  # type: ignore[attr-defined]
    with patch("sys.stdin", fake_stdin):
        result = load_key_from_stdin()
    assert result is None


def test_load_key_from_stdin_empty():
    fake_stdin = io.StringIO("\n")
    fake_stdin.isatty = lambda: False  # type: ignore[attr-defined]
    with patch("sys.stdin", fake_stdin):
        result = load_key_from_stdin()
    assert result is None


def test_try_auto_unlock_stdin_wins(tmp_path):
    """stdin takes priority over key file and keyring."""
    key_file = tmp_path / "key.hex"
    key_file.write_text("cc" * 32)
    key_file.chmod(0o600)

    fake_stdin = io.StringIO(_TEST_HEX + "\n")
    fake_stdin.isatty = lambda: False  # type: ignore[attr-defined]
    with (
        patch("sys.stdin", fake_stdin),
        patch(
            "fluxwallet.wallet_file.load_key_from_keyring",
            return_value=bytes.fromhex("dd" * 32),
        ),
    ):
        result = try_auto_unlock("dummy.fxwl", key_file=str(key_file))
    assert result == _TEST_KEY


def test_try_auto_unlock_keyfile_over_keyring(tmp_path):
    """Key file wins when stdin is a TTY."""
    key_file = tmp_path / "key.hex"
    key_file.write_text("cc" * 32)
    key_file.chmod(0o600)

    fake_stdin = io.StringIO("")
    fake_stdin.isatty = lambda: True  # type: ignore[attr-defined]
    with (
        patch("sys.stdin", fake_stdin),
        patch(
            "fluxwallet.wallet_file.load_key_from_keyring",
            return_value=bytes.fromhex("dd" * 32),
        ),
    ):
        result = try_auto_unlock("dummy.fxwl", key_file=str(key_file))
    assert result == bytes.fromhex("cc" * 32)


def test_try_auto_unlock_keyring_fallback():
    """Keyring is used when stdin and key file are unavailable."""
    keyring_key = bytes.fromhex("dd" * 32)
    fake_stdin = io.StringIO("")
    fake_stdin.isatty = lambda: True  # type: ignore[attr-defined]
    with (
        patch("sys.stdin", fake_stdin),
        patch("fluxwallet.wallet_file.load_key_from_keyring", return_value=keyring_key),
    ):
        result = try_auto_unlock("dummy.fxwl")
    assert result == keyring_key


def test_try_auto_unlock_none_when_no_sources():
    """Returns None when all sources are unavailable."""
    fake_stdin = io.StringIO("")
    fake_stdin.isatty = lambda: True  # type: ignore[attr-defined]
    with (
        patch("sys.stdin", fake_stdin),
        patch("fluxwallet.wallet_file.load_key_from_keyring", return_value=None),
    ):
        result = try_auto_unlock("dummy.fxwl")
    assert result is None
