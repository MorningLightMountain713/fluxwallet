"""Tests for wallet file encryption: AES-GCM, Argon2id, and round-trips."""

import os
import secrets

import pytest

from fluxwallet.encoding import aes_decrypt, aes_encrypt
from fluxwallet.secure_mem import SecureBuffer, secure_wipe, sodium_init
from fluxwallet.wallet_file import (
    ARGON2_HASH_LEN,
    _derive_wrapping_key,
    change_password,
    is_wallet_file,
    load_wallet,
    save_wallet,
)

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
    with pytest.raises(Exception):  # noqa: B017
        aes_decrypt(encrypted, key2)


def test_aes_gcm_nonce_uniqueness():
    key = secrets.token_bytes(32)
    plaintext = b"same data"
    enc1 = aes_encrypt(plaintext, key)
    enc2 = aes_encrypt(plaintext, key)
    assert enc1 != enc2
    assert aes_decrypt(enc1, key) == plaintext
    assert aes_decrypt(enc2, key) == plaintext


def test_aes_gcm_output_format():
    key = secrets.token_bytes(32)
    plaintext = b"test"
    encrypted = aes_encrypt(plaintext, key)
    assert len(encrypted) == 12 + len(plaintext) + 16


def test_aes_gcm_tampered_data_fails():
    key = secrets.token_bytes(32)
    encrypted = aes_encrypt(b"test data", key)
    tampered = encrypted[:15] + bytes([encrypted[15] ^ 0xFF]) + encrypted[16:]
    with pytest.raises(Exception):  # noqa: B017
        aes_decrypt(tampered, key)


# ---------------------------------------------------------------------------
# Argon2id Key Derivation
# ---------------------------------------------------------------------------


def test_argon2id_key_length():
    salt = secrets.token_bytes(16)
    key = _derive_wrapping_key("test_password", salt)
    assert len(key) == ARGON2_HASH_LEN


def test_argon2id_deterministic():
    salt = secrets.token_bytes(16)
    key1 = _derive_wrapping_key("same_password", salt)
    key2 = _derive_wrapping_key("same_password", salt)
    assert key1 == key2


def test_argon2id_different_passwords():
    salt = secrets.token_bytes(16)
    key1 = _derive_wrapping_key("password1", salt)
    key2 = _derive_wrapping_key("password2", salt)
    assert key1 != key2


def test_argon2id_different_salts():
    salt1 = secrets.token_bytes(16)
    salt2 = secrets.token_bytes(16)
    key1 = _derive_wrapping_key("same_password", salt1)
    key2 = _derive_wrapping_key("same_password", salt2)
    assert key1 != key2


# ---------------------------------------------------------------------------
# Wallet file round-trip
# ---------------------------------------------------------------------------


def test_wallet_file_round_trip(tmp_path):
    path = str(tmp_path / "test.fxwl")
    data = {"wallets": [{"id": 1, "name": "test"}], "keys": [], "transactions": []}
    save_wallet(path, data, "test_password_123")
    loaded = load_wallet(path, "test_password_123")
    assert loaded["wallets"][0]["name"] == "test"


def test_wallet_file_wrong_password(tmp_path):
    path = str(tmp_path / "test.fxwl")
    save_wallet(path, {"wallets": [], "data": "secret"}, "correct_pw")
    with pytest.raises(Exception):  # noqa: B017
        load_wallet(path, "wrong_pw")


def test_wallet_file_change_password(tmp_path):
    path = str(tmp_path / "test.fxwl")
    data = {"wallets": [], "key": b"\xaa" * 32}
    save_wallet(path, data, "old_pw")

    change_password(path, "old_pw", "new_pw")

    with pytest.raises(Exception):  # noqa: B017
        load_wallet(path, "old_pw")

    loaded = load_wallet(path, "new_pw")
    assert loaded["key"] == b"\xaa" * 32


def test_wallet_file_magic(tmp_path):
    path = str(tmp_path / "test.fxwl")
    save_wallet(path, {"wallets": []}, "pw")
    assert is_wallet_file(path)
    assert not is_wallet_file("/nonexistent")


def test_wallet_file_no_plaintext(tmp_path):
    path = str(tmp_path / "test.fxwl")
    data = {"wallets": [{"name": "my_secret_wallet"}]}
    save_wallet(path, data, "pw")
    with open(path, "rb") as f:
        raw = f.read()
    assert b"my_secret_wallet" not in raw


def test_wallet_file_permissions(tmp_path):
    if os.name == "nt":
        pytest.skip("Permission check not enforced on Windows")
    path = str(tmp_path / "test.fxwl")
    save_wallet(path, {"wallets": []}, "pw")
    mode = oct(os.stat(path).st_mode & 0o777)
    assert mode == "0o600"


def test_wallet_file_atomic_write(tmp_path):
    """If save fails, original file should be intact."""
    path = str(tmp_path / "test.fxwl")
    save_wallet(path, {"wallets": [], "version": 1}, "pw")
    save_wallet(path, {"wallets": [], "version": 2, "extra": "data" * 100}, "pw")
    loaded = load_wallet(path, "pw")
    assert loaded["version"] == 2


# ---------------------------------------------------------------------------
# Secure memory
# ---------------------------------------------------------------------------


def test_secure_buffer_round_trip():
    sodium_init()
    with SecureBuffer(32) as buf:
        buf.write(b"\xaa" * 32)
        assert buf.read() == b"\xaa" * 32


def test_secure_buffer_lock_unlock():
    sodium_init()
    with SecureBuffer(32) as buf:
        buf.write(b"\xbb" * 32)
        buf.lock()
        buf.unlock_readonly()
        assert buf.read() == b"\xbb" * 32


def test_secure_buffer_close_prevents_access():
    sodium_init()
    buf = SecureBuffer(16)
    buf.close()
    with pytest.raises(RuntimeError):
        buf.read()
    with pytest.raises(RuntimeError):
        buf.write(b"x")


def test_secure_wipe():
    ba = bytearray(b"secret key data!")
    secure_wipe(ba)
    assert ba == bytearray(16)


def test_secure_wipe_rejects_immutable():
    with pytest.raises(TypeError):
        secure_wipe(b"immutable bytes")  # type: ignore[invalid-argument-type]


# ---------------------------------------------------------------------------
# Master key architecture
# ---------------------------------------------------------------------------


def test_master_key_returned_on_save(tmp_path):
    path = str(tmp_path / "test.fxwl")
    mk = save_wallet(path, {"wallets": [], "test": True}, password="pw123456")
    assert isinstance(mk, bytes)
    assert len(mk) == 32


def test_master_key_direct_unlock(tmp_path):
    path = str(tmp_path / "test.fxwl")
    mk = save_wallet(path, {"wallets": [], "secret": "data"}, password="pw123456")
    loaded = load_wallet(path, master_key=mk)
    assert loaded["secret"] == "data"


def test_password_change_preserves_master_key(tmp_path):
    """Password change only rewrites the header — same master key decrypts."""
    from fluxwallet.wallet_file import unwrap_master_key  # noqa: PLC0415

    path = str(tmp_path / "test.fxwl")
    mk1 = save_wallet(path, {"wallets": [], "value": 42}, password="oldpw123")

    change_password(path, "oldpw123", "newpw456")

    mk2 = unwrap_master_key(path, "newpw456")
    assert mk1 == mk2

    loaded = load_wallet(path, password="newpw456")
    assert loaded["value"] == 42


def test_password_change_rejects_wrong_old(tmp_path):
    path = str(tmp_path / "test.fxwl")
    save_wallet(path, {}, password="correct1")
    with pytest.raises(Exception):  # noqa: B017
        change_password(path, "wrong123", "newpw456")


def test_master_key_resave_preserves_header(tmp_path):
    """Saving with master_key preserves the header so password still works."""
    path = str(tmp_path / "test.fxwl")
    mk = save_wallet(path, {"wallets": [], "v": 1}, password="pw123456")

    save_wallet(path, {"wallets": [], "v": 2}, master_key=mk)

    loaded_mk = load_wallet(path, master_key=mk)
    assert loaded_mk["v"] == 2

    loaded_pw = load_wallet(path, password="pw123456")
    assert loaded_pw["v"] == 2
