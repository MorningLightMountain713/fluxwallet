"""Global test configuration and shared fixtures."""

import os
import shutil
import socket
import sys
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock

# Point the library at a throwaway data dir BEFORE fluxwallet is imported below.
# read_config() runs at import time; left alone it creates ~/.fluxwallet/wallets,
# rewrites networks.json and providers.json, opens the rotating log, and leaves
# the LMDB service cache resolving to the developer's real cache.lmdb. Ordering
# is the whole point here, so these statements must stay above the imports.
_TEST_DATA_DIR = Path(tempfile.mkdtemp(prefix="fluxwallet-tests-"))
_TEST_CONFIG = _TEST_DATA_DIR / "config.ini"
_TEST_CONFIG.write_text(
    f"[locations]\ndata_dir = {_TEST_DATA_DIR}\n\n[logs]\nenable_fluxwallet_logging = false\n"
)
os.environ["FW_CONFIG_FILE"] = str(_TEST_CONFIG)

import keyring
import pytest

import fluxwallet.wallet.core as _wmod
from fluxwallet.services import Service
from fluxwallet.wallet import Wallet
from fluxwallet.wallet_store import WalletStore

STUB_BLOCK_HEIGHT = 2_000_000
STUB_FEE_PER_KB = 1000

KNOWN_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

KNOWN_MNEMONIC_24 = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon art"
)


@pytest.fixture(autouse=True)
def _stub_chain_queries(request, monkeypatch: pytest.MonkeyPatch):
    """Keep the suite off the real explorer.

    transaction_create() calls Service.blockcount() on every build, so any test
    that constructs a transaction reaches explorer.runonflux.io unless a warm
    LMDB cache happens to answer first. That made which tests hit the network
    depend on cache state rather than on the test itself.

    Opt out with @pytest.mark.no_chain_stub where the real method is under test.
    """
    if request.node.get_closest_marker("no_chain_stub"):
        return
    monkeypatch.setattr(Service, "blockcount", AsyncMock(return_value=STUB_BLOCK_HEIGHT))
    monkeypatch.setattr(Service, "estimatefee", AsyncMock(return_value=STUB_FEE_PER_KB))


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch):
    """Fail loudly if anything still reaches for a socket."""

    def _blocked(self, address, *a, **k):
        raise RuntimeError(
            f"Test attempted a real network connection to {address}. "
            "Mock the client (pytest-httpx) or stub the Service method."
        )

    monkeypatch.setattr(socket.socket, "connect", _blocked)


@pytest.fixture(autouse=True)
def _isolate_keyring(monkeypatch: pytest.MonkeyPatch):
    """Keep the suite off the real OS keychain.

    _StoreManager.save() caches the master key via keyring, which is a process-wide
    side effect that tmp_path isolation does not cover: without this, running the
    suite overwrites the developer's own fluxwallet master_key entry with a
    throwaway test key and locks them out of their real wallet.
    """
    fake: dict[tuple[str, str], str] = {}
    monkeypatch.setattr(keyring, "set_password", lambda s, u, p: fake.__setitem__((s, u), p))
    monkeypatch.setattr(keyring, "get_password", lambda s, u: fake.get((s, u)))
    monkeypatch.setattr(keyring, "delete_password", lambda s, u: fake.pop((s, u), None))


@pytest.fixture(autouse=True)
def _isolate_mnemonic_dir(monkeypatch: pytest.MonkeyPatch, tmp_path):
    """Keep generated mnemonics out of the working directory.

    `wallet create` writes a plaintext seed via cli._save_mnemonic; without this
    every CLI test that creates a wallet drops one into the repo root.
    """
    monkeypatch.setattr("fluxwallet.cli._mnemonic_dir", lambda: tmp_path / "mnemonics")


@pytest.fixture(autouse=True)
def _restore_stdin(monkeypatch: pytest.MonkeyPatch):
    """Ensure sys.stdin.isatty() returns True during tests."""
    monkeypatch.setattr("sys.stdin", sys.__stdin__)


@pytest.fixture(autouse=True)
def _reset_store():
    """Reset wallet store state between tests."""
    yield
    _wmod._mgr.reset()


@pytest.fixture()
def fresh_store():
    """Provide a clean in-memory WalletStore for each test."""
    _wmod._mgr.reset()
    _wmod._mgr.store = WalletStore()
    _wmod._mgr.password = "test"
    yield _wmod._mgr.store
    _wmod._mgr.reset()


@pytest.fixture()
async def test_wallet(fresh_store):
    """A wallet created from a known mnemonic."""
    return await Wallet.from_mnemonic("test_wallet", KNOWN_MNEMONIC, network="flux")


@pytest.fixture()
async def test_wallet_with_keys(test_wallet):
    """A wallet with 3 receive keys and 1 change key."""
    w = test_wallet
    for _ in range(3):
        await w.new_key()
    await w.new_key_change()
    return w


@pytest.fixture()
async def test_wallet_with_utxos(test_wallet_with_keys):
    """A wallet with mock UTXOs for transaction testing."""
    w = test_wallet_with_keys
    keys = await w.keys_addresses()

    # Add UTXOs to the first two receive addresses
    addr1 = keys[0].address
    addr2 = keys[1].address

    await w.utxo_add(
        address=addr1,
        value=100_000_000,  # 1 FLUX
        txid="aa" * 32,
        output_n=0,
        confirmations=10,
    )
    await w.utxo_add(
        address=addr2,
        value=50_000_000,  # 0.5 FLUX
        txid="bb" * 32,
        output_n=1,
        confirmations=5,
    )
    return w


def pytest_sessionfinish(session, exitstatus):
    """Remove the throwaway data dir created at import time."""
    shutil.rmtree(_TEST_DATA_DIR, ignore_errors=True)
