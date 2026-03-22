import asyncio
import logging

from fluxwallet.config import DEFAULT_WITNESS_TYPE
from fluxwallet.keys import (
    Address,
    BKeyError,
    HDKey,
    check_network_and_key,
    path_expand,
)
from fluxwallet.mnemonic import Mnemonic
from fluxwallet.networks import Network
from fluxwallet.wallet import Wallet

_logger = logging.getLogger(__name__)


class WalletError(Exception):
    def __init__(self, msg=""):
        self.msg = msg
        _logger.error(msg)

    def __str__(self):
        return self.msg


async def wallets_list(db_uri=None, include_cosigners=False):
    """List wallets. Returns list of dicts with id, name, owner, network, etc."""
    from fluxwallet.wallet.core import _get_store

    store = await _get_store()
    wallets = []
    for w in store.list_wallets():
        if w.parent_id and not include_cosigners:
            continue
        wallets.append(
            {
                "id": w.id,
                "name": w.name,
                "owner": w.owner,
                "network": w.network_name,
                "purpose": w.purpose,
                "scheme": w.scheme,
                "main_key_id": w.main_key_id,
                "parent_id": w.parent_id,
            }
        )
    return wallets


async def wallet_exists(wallet, db_uri=None):
    """Check if wallet exists by name or ID."""
    wl = await wallets_list(db_uri)
    if wallet in [x["name"] for x in wl]:
        return True
    if isinstance(wallet, int) and wallet in [x["id"] for x in wl]:
        return True
    return False


async def wallet_create_or_open(
    name,
    keys="",
    owner="",
    network=None,
    account_id=0,
    purpose=None,
    scheme="bip32",
    sort_keys=True,
    password="",
    witness_type=None,
    encoding=None,
    multisig=None,
    sigs_required=None,
    cosigner_id=None,
    key_path=None,
    db_uri=None,
):
    """Create a wallet if it doesn't exist, otherwise open it."""
    if await wallet_exists(name, db_uri=db_uri):
        if keys or owner or password or witness_type or key_path:
            _logger.warning("Opening existing wallet, extra options are ignored")
        return Wallet(name, db_uri=db_uri)
    else:
        return Wallet.create(
            name, keys, owner, network, account_id, purpose, scheme,
            sort_keys, password, witness_type, encoding, multisig,
            sigs_required, cosigner_id, key_path, db_uri=db_uri,
        )


async def wallet_delete(
    wallet: Wallet | int | str, db_uri: str | None = None, force: bool = False
):
    """Delete wallet and associated keys and transactions."""
    from fluxwallet.wallet.core import _get_store, _save_store

    store = await _get_store()

    # Find wallet
    if isinstance(wallet, int) or (isinstance(wallet, str) and wallet.isdigit()):
        w = store.get_wallet(wallet_id=int(wallet) if isinstance(wallet, str) else wallet)
    else:
        w = store.get_wallet(name=str(wallet))

    if not w:
        raise WalletError("Wallet '%s' not found" % wallet)

    wallet_id = w.id

    # Check for unspent outputs
    if not force:
        keys = store.get_keys(wallet_id)
        if any(k.balance and k.is_private for k in keys):
            raise WalletError(
                "Wallet still has unspent outputs. Use 'force=True' to delete this wallet"
            )

    store.delete_wallet(wallet_id)
    await _save_store()

    _logger.info("Wallet '%s' deleted" % wallet)
    return True


async def wallet_empty(wallet: Wallet | int | str, db_uri: str | None = None):
    """Remove all generated keys and transactions from wallet, keeping the masterkey."""
    from fluxwallet.wallet.core import _get_store, _save_store

    store = await _get_store()

    if isinstance(wallet, int) or (isinstance(wallet, str) and wallet.isdigit()):
        w = store.get_wallet(wallet_id=int(wallet) if isinstance(wallet, str) else wallet)
    else:
        w = store.get_wallet(name=str(wallet))

    if not w:
        raise WalletError("Wallet '%s' not found" % wallet)

    wallet_id = w.id

    # Remove non-master keys (parent_id != 0)
    keys_to_remove = [k for k in store.get_keys(wallet_id) if k.parent_id and k.parent_id != 0]
    for k in keys_to_remove:
        store._remove_key(k.id)

    # Remove all transactions
    tx_ids = list(store._txs_by_wallet.get(wallet_id, []))
    for tid in tx_ids:
        store._remove_transaction(tid)

    await _save_store()
    _logger.info("All keys and transactions from wallet '%s' deleted" % wallet)
    return True


async def wallet_delete_if_exists(wallet, db_uri=None, force=False):
    """Delete wallet if it exists, otherwise return False."""
    if await wallet_exists(wallet, db_uri):
        return await wallet_delete(wallet, db_uri, force)
    return False


def normalize_path(path):
    """Normalize BIP0044 key path — use single quotes for hardened keys."""
    levels = path.split("/")
    npath = ""
    for level in levels:
        if not level:
            raise WalletError("Could not parse path. Index is empty.")
        nlevel = level
        if level[-1] in "'HhPp":
            nlevel = level[:-1] + "'"
        npath += nlevel + "/"
    if npath[-1] == "/":
        npath = npath[:-1]
    return npath


from fluxwallet.wallet.wallet_key import WalletKey
