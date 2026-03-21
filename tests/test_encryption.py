"""Tests for database encryption: AES-GCM, Argon2id, keyring, and round-trips."""

import secrets
from unittest.mock import patch, MagicMock

import pytest
import pytest_asyncio

from fluxwallet.db import (
    Db,
    DbKey,
    EncryptedBinary,
    EncryptedString,
    store_key_in_keyring,
    load_key_from_keyring,
    delete_key_from_keyring,
)
from fluxwallet.encoding import aes_encrypt, aes_decrypt

TEST_DB_URI = "sqlite+aiosqlite://"


# ---------------------------------------------------------------------------
# AES-GCM
# ---------------------------------------------------------------------------


def test_aes_gcm_round_trip():
    key = secrets.token_bytes(32)
    plaintext = b"hello world private key data"
    encrypted = aes_encrypt(plaintext, key)
    decrypted = aes_decrypt(encrypted, key)
    assert decrypted == plaintext


def test_aes_gcm_wrong_key_fails():
    key1 = secrets.token_bytes(32)
    key2 = secrets.token_bytes(32)
    encrypted = aes_encrypt(b"secret", key1)
    with pytest.raises(Exception):
        aes_decrypt(encrypted, key2)


def test_aes_gcm_nonce_uniqueness():
    key = secrets.token_bytes(32)
    plaintext = b"same data"
    enc1 = aes_encrypt(plaintext, key)
    enc2 = aes_encrypt(plaintext, key)
    # Different nonces → different ciphertext
    assert enc1 != enc2
    # But both decrypt to same plaintext
    assert aes_decrypt(enc1, key) == plaintext
    assert aes_decrypt(enc2, key) == plaintext


def test_aes_gcm_output_format():
    key = secrets.token_bytes(32)
    plaintext = b"test"
    encrypted = aes_encrypt(plaintext, key)
    # nonce (12) + ciphertext (len(plaintext)) + tag (16) = 12 + 4 + 16 = 32
    assert len(encrypted) == 12 + len(plaintext) + 16


def test_aes_gcm_tampered_data_fails():
    key = secrets.token_bytes(32)
    encrypted = aes_encrypt(b"test data", key)
    # Flip a byte in the ciphertext
    tampered = encrypted[:15] + bytes([encrypted[15] ^ 0xFF]) + encrypted[16:]
    with pytest.raises(Exception):
        aes_decrypt(tampered, key)


# ---------------------------------------------------------------------------
# Argon2id Key Derivation
# ---------------------------------------------------------------------------


def test_argon2id_key_length():
    salt = secrets.token_bytes(16)
    key = Db.derive_key("test_password", salt)
    assert len(key) == 64  # 32 bytes as hex = 64 chars


def test_argon2id_deterministic():
    salt = secrets.token_bytes(16)
    key1 = Db.derive_key("same_password", salt)
    key2 = Db.derive_key("same_password", salt)
    assert key1 == key2


def test_argon2id_different_passwords():
    salt = secrets.token_bytes(16)
    key1 = Db.derive_key("password1", salt)
    key2 = Db.derive_key("password2", salt)
    assert key1 != key2


def test_argon2id_different_salts():
    salt1 = secrets.token_bytes(16)
    salt2 = secrets.token_bytes(16)
    key1 = Db.derive_key("same_password", salt1)
    key2 = Db.derive_key("same_password", salt2)
    assert key1 != key2


# ---------------------------------------------------------------------------
# TypeDecorator round-trip
# ---------------------------------------------------------------------------


def test_encrypted_binary_round_trip():
    key = secrets.token_bytes(32)
    EncryptedBinary.key = key
    EncryptedBinary.encryption_enabled = True

    eb = EncryptedBinary()
    original = b"\x01\x02\x03" * 16  # 48 bytes like a private key
    encrypted = eb.process_bind_param(original, None)
    assert encrypted != original
    decrypted = eb.process_result_value(encrypted, None)
    assert decrypted == original

    # Cleanup
    EncryptedBinary.key = None
    EncryptedBinary.encryption_enabled = False


def test_encrypted_string_round_trip():
    key = secrets.token_bytes(32)
    EncryptedString.key = key
    EncryptedString.encryption_enabled = True

    es = EncryptedString()
    original = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
    encrypted = es.process_bind_param(original, None)
    assert encrypted != original
    assert isinstance(encrypted, str)  # Stored as hex string
    decrypted = es.process_result_value(encrypted, None)
    assert decrypted == original

    # Cleanup
    EncryptedString.key = None
    EncryptedString.encryption_enabled = False


def test_encrypted_binary_none_passthrough():
    eb = EncryptedBinary()
    assert eb.process_bind_param(None, None) is None
    assert eb.process_result_value(None, None) is None


def test_encrypted_disabled_passthrough():
    EncryptedBinary.key = secrets.token_bytes(32)
    EncryptedBinary.encryption_enabled = False

    eb = EncryptedBinary()
    data = b"plaintext"
    assert eb.process_bind_param(data, None) == data

    EncryptedBinary.key = None


# ---------------------------------------------------------------------------
# Keyring (mocked)
# ---------------------------------------------------------------------------


def test_store_key_in_keyring_success():
    mock_keyring = MagicMock()
    with patch.dict("sys.modules", {"keyring": mock_keyring}):
        result = store_key_in_keyring("deadbeef" * 8)
        assert result is True
        mock_keyring.set_password.assert_called_once()


def test_load_key_from_keyring_success():
    mock_keyring = MagicMock()
    mock_keyring.get_password.return_value = "deadbeef" * 8
    with patch.dict("sys.modules", {"keyring": mock_keyring}):
        result = load_key_from_keyring()
        assert result == "deadbeef" * 8


def test_keyring_not_available():
    with patch.dict("sys.modules", {"keyring": None}):
        assert store_key_in_keyring("test") is False
        assert load_key_from_keyring() is None
        assert delete_key_from_keyring() is False


# ---------------------------------------------------------------------------
# Database encrypt/unlock round-trip
# ---------------------------------------------------------------------------


def _reset_encryption_state():
    EncryptedBinary.key = None
    EncryptedBinary.encryption_enabled = False
    EncryptedString.key = None
    EncryptedString.encryption_enabled = False


@pytest_asyncio.fixture(autouse=True)
async def setup_db():
    _reset_encryption_state()
    await Db.close_all()
    db = await Db.start(db_uri=TEST_DB_URI)
    yield db
    _reset_encryption_state()
    await Db.close_all()


@pytest.mark.asyncio
async def test_encrypt_then_unlock():
    from fluxwallet.wallet import Wallet

    # Create a wallet (unencrypted)
    w = await Wallet.create("enc_test", network="flux", db_uri=TEST_DB_URI)
    key = await w.get_key()
    address = key.address

    # Encrypt
    db = Db(db_uri=TEST_DB_URI)
    derived_key = await db.encrypt_with_password("test_password_123")
    assert len(derived_key) == 64

    # Reset encryption state (simulate restart)
    _reset_encryption_state()

    # Unlock with correct password
    success = await db.unlock_with_password("test_password_123")
    assert success is True

    # Verify we can read the wallet — get_key returns same unused address
    w2 = await Wallet.open("enc_test", db_uri=TEST_DB_URI)
    key2 = await w2.get_key()
    assert key2.address == address


@pytest.mark.asyncio
async def test_unlock_wrong_password():
    from fluxwallet.wallet import Wallet

    w = await Wallet.create("enc_test2", network="flux", db_uri=TEST_DB_URI)
    await w.new_key()

    db = Db(db_uri=TEST_DB_URI)
    await db.encrypt_with_password("correct_password")

    # Reset
    EncryptedBinary.key = None
    EncryptedBinary.encryption_enabled = False
    EncryptedString.key = None
    EncryptedString.encryption_enabled = False

    success = await db.unlock_with_password("wrong_password")
    assert success is False


@pytest.mark.asyncio
async def test_change_password():
    from fluxwallet.wallet import Wallet

    w = await Wallet.create("enc_test3", network="flux", db_uri=TEST_DB_URI)
    key = await w.new_key()
    address = key.address

    db = Db(db_uri=TEST_DB_URI)
    await db.encrypt_with_password("old_password")

    # Change password
    new_key = await db.change_password("old_password", "new_password")
    assert len(new_key) == 64

    # Reset and unlock with new password
    EncryptedBinary.key = None
    EncryptedBinary.encryption_enabled = False
    EncryptedString.key = None
    EncryptedString.encryption_enabled = False

    success = await db.unlock_with_password("new_password")
    assert success is True

    # Old password should fail
    EncryptedBinary.key = None
    EncryptedBinary.encryption_enabled = False
    EncryptedString.key = None
    EncryptedString.encryption_enabled = False

    success = await db.unlock_with_password("old_password")
    assert success is False


# ---------------------------------------------------------------------------
# Key file loading
# ---------------------------------------------------------------------------


def test_load_key_from_file_success(tmp_path):
    key_hex = "aa" * 32
    key_file = tmp_path / "test.key"
    key_file.write_text(key_hex)
    key_file.chmod(0o600)

    from fluxwallet.db import load_key_from_file

    result = load_key_from_file(key_file)
    assert result == key_hex


def test_load_key_from_file_strips_whitespace(tmp_path):
    key_hex = "bb" * 32
    key_file = tmp_path / "test.key"
    key_file.write_text(key_hex + "\n  ")
    key_file.chmod(0o600)

    from fluxwallet.db import load_key_from_file

    result = load_key_from_file(key_file)
    assert result == key_hex


def test_load_key_from_file_missing():
    from fluxwallet.db import load_key_from_file

    result = load_key_from_file("/nonexistent/path/key.file")
    assert result is None


def test_load_key_from_file_insecure_permissions(tmp_path):
    import os

    if os.name == "nt":
        pytest.skip("Permission check not enforced on Windows")

    key_file = tmp_path / "insecure.key"
    key_file.write_text("cc" * 32)
    key_file.chmod(0o644)  # group-readable — should be rejected

    from fluxwallet.db import load_key_from_file

    result = load_key_from_file(key_file)
    assert result is None


# ---------------------------------------------------------------------------
# Stdin loading
# ---------------------------------------------------------------------------


def test_load_key_from_stdin_tty():
    """isatty=True means no piped data — should return None."""
    from fluxwallet.db import load_key_from_stdin

    # conftest.py restores real stdin which is a TTY in test
    result = load_key_from_stdin()
    assert result is None


# ---------------------------------------------------------------------------
# Auto-unlock chain
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_try_auto_unlock_from_keyring():
    from fluxwallet.wallet import Wallet

    db = Db(db_uri=TEST_DB_URI)
    w = await Wallet.create("unlock_test", network="flux", db_uri=TEST_DB_URI)
    await w.get_key()

    key_hex = await db.encrypt_with_password("test123")
    _reset_encryption_state()

    # Mock keyring to return the key
    with patch("fluxwallet.db.load_key_from_keyring", return_value=key_hex):
        with patch("fluxwallet.db.load_key_from_stdin", return_value=None):
            success = await db.try_auto_unlock()
            assert success is True


@pytest.mark.asyncio
async def test_try_auto_unlock_from_file(tmp_path):
    from fluxwallet.wallet import Wallet

    db = Db(db_uri=TEST_DB_URI)
    w = await Wallet.create("unlock_test2", network="flux", db_uri=TEST_DB_URI)
    await w.get_key()

    key_hex = await db.encrypt_with_password("test456")
    _reset_encryption_state()

    # Write key to file
    key_file = tmp_path / "test.key"
    key_file.write_text(key_hex)
    key_file.chmod(0o600)

    # Mock keyring as unavailable
    with patch("fluxwallet.db.load_key_from_keyring", return_value=None):
        with patch("fluxwallet.db.load_key_from_stdin", return_value=None):
            success = await db.try_auto_unlock(key_file=str(key_file))
            assert success is True


@pytest.mark.asyncio
async def test_try_auto_unlock_stdin_overrides_keyring():
    from fluxwallet.wallet import Wallet

    db = Db(db_uri=TEST_DB_URI)
    w = await Wallet.create("unlock_test3", network="flux", db_uri=TEST_DB_URI)
    await w.get_key()

    key_hex = await db.encrypt_with_password("test789")
    _reset_encryption_state()

    # stdin returns the correct key, keyring returns a wrong key
    with patch("fluxwallet.db.load_key_from_stdin", return_value=key_hex):
        with patch("fluxwallet.db.load_key_from_keyring", return_value="wrong" * 8):
            success = await db.try_auto_unlock()
            assert success is True
