"""Tests for the TPM 2.0 NV Index keyring backend (mocked, no real TPM)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from fluxwallet.tpm_keyring import TPMKeyring, configure_tpm_auth

# ---------------------------------------------------------------------------
# In-memory mock of _EsapiContext
# ---------------------------------------------------------------------------


class FakeEsapiContext:
    _store: dict[int, bytes] = {}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def tr_from_tpm_public(self, handle):
        if handle not in self._store:
            raise RuntimeError(
                f"Esys_TR_FromTPMPublic failed: 0x{0x0000018B:08X}",
            )
        return handle

    def tr_set_auth(self, handle, auth_bytes):
        pass

    def nv_define_space(self, auth_bytes, nv_index, data_size):
        if nv_index in self._store:
            raise RuntimeError(
                f"Esys_NV_DefineSpace failed: 0x{0x0000014C:08X}",
            )
        return nv_index

    def nv_write(self, nv_handle, data):
        self._store[nv_handle] = bytes(data)

    def nv_read(self, nv_handle, size):
        if nv_handle not in self._store:
            raise RuntimeError(
                f"Esys_NV_Read failed: 0x{0x0000018B:08X}",
            )
        return self._store[nv_handle]

    def nv_undefine_space(self, nv_handle):
        if nv_handle in self._store:
            del self._store[nv_handle]
        else:
            raise RuntimeError(
                f"Esys_NV_UndefineSpace failed: 0x{0x0000018B:08X}",
            )


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _clear_store():
    FakeEsapiContext._store.clear()
    yield
    FakeEsapiContext._store.clear()


@pytest.fixture()
def _no_tpm_device():
    orig = Path.exists

    def _patched(self: Path) -> bool:
        if str(self) == "/dev/tpmrm0":
            return False
        return orig(self)

    with patch.object(Path, "exists", _patched):
        yield


@pytest.fixture()
def tpm_keyring():
    with (
        patch(
            "fluxwallet.tpm_keyring._EsapiContext",
            return_value=FakeEsapiContext(),
        ),
        patch(
            "fluxwallet.tpm_keyring._machine_auth",
            return_value=b"\x00" * 32,
        ),
    ):
        yield TPMKeyring()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_priority_no_device(_no_tpm_device):
    with pytest.raises(RuntimeError, match="No TPM"):
        _ = TPMKeyring().priority


def test_priority_no_library():
    orig = Path.exists

    def _patched(self: Path) -> bool:
        if str(self) == "/dev/tpmrm0":
            return True
        return orig(self)

    with (
        patch.object(Path, "exists", _patched),
        patch("ctypes.util.find_library", return_value=None),
        pytest.raises(RuntimeError, match="libtss2-esys"),
    ):
        _ = TPMKeyring().priority


def test_priority_available():
    orig = Path.exists

    def _patched(self: Path) -> bool:
        if str(self) == "/dev/tpmrm0":
            return True
        return orig(self)

    with (
        patch.object(Path, "exists", _patched),
        patch("ctypes.util.find_library", return_value="libtss2-esys.so"),
    ):
        assert TPMKeyring().priority == 5


def test_round_trip(tpm_keyring):
    tpm_keyring.set_password("fluxwallet", "master_key", "ab" * 32)
    result = tpm_keyring.get_password("fluxwallet", "master_key")
    assert result == "ab" * 32


def test_set_overwrites(tpm_keyring):
    tpm_keyring.set_password("fluxwallet", "master_key", "aa" * 32)
    tpm_keyring.set_password("fluxwallet", "master_key", "bb" * 32)
    result = tpm_keyring.get_password("fluxwallet", "master_key")
    assert result == "bb" * 32


def test_get_nonexistent(tpm_keyring):
    result = tpm_keyring.get_password("fluxwallet", "master_key")
    assert result is None


def test_delete_idempotent(tpm_keyring):
    tpm_keyring.delete_password("fluxwallet", "master_key")


def test_delete_removes(tpm_keyring):
    tpm_keyring.set_password("fluxwallet", "master_key", "ab" * 32)
    tpm_keyring.delete_password("fluxwallet", "master_key")
    assert tpm_keyring.get_password("fluxwallet", "master_key") is None


# ---------------------------------------------------------------------------
# Auth secret file tests
# ---------------------------------------------------------------------------


def test_configure_sets_and_clears():
    configure_tpm_auth("/custom/path/secret")
    import fluxwallet.tpm_keyring as mod

    assert mod._tpm_auth_file == Path("/custom/path/secret")
    configure_tpm_auth(None)
    assert mod._tpm_auth_file is None


def test_round_trip_with_auth_secret(tmp_path):
    secret_file = tmp_path / "tpm-auth-secret"
    secret_file.write_bytes(b"some-random-entropy-here")

    configure_tpm_auth(str(secret_file))
    try:
        with patch(
            "fluxwallet.tpm_keyring._EsapiContext",
            return_value=FakeEsapiContext(),
        ):
            kr = TPMKeyring()
            kr.set_password("fluxwallet", "master_key", "cc" * 32)
            assert kr.get_password("fluxwallet", "master_key") == "cc" * 32
    finally:
        configure_tpm_auth(None)


def test_default_convention_path_used_when_exists(tmp_path):
    secret_file = tmp_path / "tpm-auth-secret"
    secret_file.write_bytes(b"convention-entropy")

    with patch("fluxwallet.tpm_keyring._DEFAULT_AUTH_SECRET", secret_file):
        configure_tpm_auth(None)
        with patch(
            "fluxwallet.tpm_keyring._EsapiContext",
            return_value=FakeEsapiContext(),
        ):
            kr = TPMKeyring()
            kr.set_password("fluxwallet", "master_key", "dd" * 32)
            assert kr.get_password("fluxwallet", "master_key") == "dd" * 32
