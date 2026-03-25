from __future__ import annotations

import asyncio
import logging
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from itertools import groupby
from operator import itemgetter
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Literal, overload

import msgpack

from fluxwallet.config import (
    DEFAULT_NETWORK,
    DEFAULT_WALLET_FILE,
    DEFAULT_WITNESS_TYPE,
    FW_DATA_DIR,
    MAX_TRANSACTIONS,
    WALLET_KEY_STRUCTURES,
)
from fluxwallet.encoding import (
    addr_base58_to_pubkeyhash,
    int_to_varbyteint,
    to_bytes,
    to_hexstring,
    varstr,
)
from fluxwallet.keys import (
    Address,
    BKeyError,
    HDKey,
    Key,
    Signature,
    check_network_and_key,
    path_expand,
)
from fluxwallet.main import get_encoding_from_witness, script_type_default
from fluxwallet.mnemonic import Mnemonic
from fluxwallet.networks import Network, network_defined
from fluxwallet.scripts import Script
from fluxwallet.services.core import Service, provider_url_for_capability
from fluxwallet.services.models import ProviderUtxo
from fluxwallet.transactions import (
    FluxTransaction,
    Input,
    Output,
    TransactionMixin,
    get_unlocking_script_type,
)
from fluxwallet.type_guards import (
    is_hdkey,
    is_network,
    is_transaction_mixin,
    is_wallet_key,
)
from fluxwallet.values import Value, value_to_satoshi
from fluxwallet.wallet import WalletTransaction
from fluxwallet.wallet.errors import WalletError
from fluxwallet.wallet.wallet_key import WalletKey
from fluxwallet.wallet_file import (
    store_key_in_keyring,
    try_auto_unlock,
    unwrap_master_key,
)
from fluxwallet.wallet_store import (
    StoredKey,
    StoredTransaction,
    StoredTxInput,
    StoredTxOutput,
    StoredWallet,
    WalletStore,
)

if TYPE_CHECKING:
    from fluxwallet.sapling.keys import SaplingSpendingKey
    from fluxwallet.sapling.wallet import ShieldedWallet

_logger = logging.getLogger(__name__)

# Bitcoin keys are used for FluxOS ZelID authentication (message signing).
# They are not used for transactions and should be excluded from network
# operations like scanning, balance updates, and UTXO queries.
AUTH_ONLY_NETWORKS = frozenset({"bitcoin"})

# ---------------------------------------------------------------------------
# Module-level store globals
# ---------------------------------------------------------------------------


class _StoreManager:
    """Manages the singleton WalletStore lifecycle."""

    def __init__(self) -> None:
        self.store: WalletStore | None = None
        self.password: str | None = None
        self.master_key: bytes | None = None
        self.path: Path | None = None
        self.key_file: str | None = None

    async def get(self) -> WalletStore:
        if self.store is not None:
            return self.store

        self.store = WalletStore()
        path = self.path or DEFAULT_WALLET_FILE
        if not Path(path).exists():
            self.path = Path(path)
            return self.store

        # Try auto-unlock once; prompt for password if it fails
        auto_mk = try_auto_unlock(str(path), key_file=self.key_file)
        if auto_mk is None and not self.password and Wallet._password_prompt:
            self.password = Wallet._password_prompt()

        def _load() -> None:
            assert self.store is not None
            mk = auto_mk
            if mk:
                self.master_key = mk
                self.store.load(str(path), master_key=mk)
                self.path = Path(path)
                return

            # Slow path: unwrap master key from password (~200ms Argon2id, releases GIL)
            if self.password:
                mk = unwrap_master_key(str(path), self.password)
                self.master_key = mk
                self.store.load(str(path), master_key=mk)
                store_key_in_keyring(mk.hex())
                self.path = Path(path)

        await asyncio.to_thread(_load)
        return self.store

    async def save(self) -> None:
        if not self.store or not self.store.dirty:
            return
        if not self.store._file_path:
            return

        def _save() -> None:
            assert self.store is not None
            if self.master_key:
                self.store.save_with_key(self.master_key)
            elif self.password:
                self.store.save(self.password)

        await asyncio.to_thread(_save)

    def configure(self, path: Path | str, password: str) -> None:
        self.path = Path(path)
        self.password = password
        self.store = None

    def reset(self) -> None:
        if self.store:
            self.store.wipe()
        self.store = None
        self.password = None
        self.master_key = None
        self.path = None


_mgr = _StoreManager()


# Public accessors
async def _get_store() -> WalletStore:
    return await _mgr.get()


async def _save_store() -> None:
    await _mgr.save()


type GenericKeyType = (
    str
    | bytes
    | int
    | HDKey
    | WalletKey
    | list[str]
    | list[bytes]
    | list[int]
    | list[HDKey]
    | list[WalletKey]
)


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


def _resolve_single_key(
    key: str | bytes | int | HDKey | WalletKey,
    *,
    password: str = "",
    network: str | None = None,
    encoding: str | None = None,
) -> HDKey | Address:
    """Convert any single key input to HDKey or Address."""
    if isinstance(key, HDKey):
        return key
    if isinstance(key, WalletKey):
        hdk = key.key()
        if hdk is not None:
            return hdk
        if key.wif:
            return HDKey(key.wif, network=network)
        raise WalletError("WalletKey has no key material")
    if isinstance(key, str) and len(key.split()) > 1:
        if not network:
            raise WalletError(
                "Please specify network when using passphrase to create a key"
            )
        return HDKey.from_seed(Mnemonic().to_seed(key, password), network=network)
    try:
        return HDKey(key, password=password, network=network)
    except BKeyError:
        try:
            return Address.parse(str(key), encoding=encoding, network=network)
        except Exception:
            raise WalletError(f"Invalid key or address: {key}")


def _resolve_key_list(
    keys: list[str] | list[bytes] | list[int] | list[HDKey] | list[WalletKey],
    *,
    password: str = "",
    network: str | None = None,
    encoding: str | None = None,
) -> list[HDKey]:
    """Convert a list of any key inputs to list[HDKey].

    Addresses are not valid for multisig — all keys must be HDKeys.
    """
    result: list[HDKey] = []
    for k in keys:
        resolved = _resolve_single_key(
            k, password=password, network=network, encoding=encoding
        )
        if isinstance(resolved, Address):
            raise WalletError(
                "Addresses cannot be used in multisig wallets — provide HDKey or WIF"
            )
        result.append(resolved)
    return result


def _narrow_dict(d: object) -> dict[str, object]:
    """Safely narrow an untyped dict to dict[str, object]."""
    if not isinstance(d, dict):
        return {}
    return {str(k): v for k, v in d.items()}


class KeyType(Enum):
    PAYMENT = 0
    CHANGE = 1
    ANY = None


def normalize_path(path: str) -> str:
    """
    Normalize BIP0044 key path for HD keys. Using single quotes for hardened keys

    >>> normalize_path("m/44h/2p/1'/0/100")
    "m/44'/2'/1'/0/100"

    :param path: BIP0044 key path
    :type path: str

    :return str: Normalized BIP0044 key path with single quotes
    """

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


class Wallet:
    """
    Class to create and manage keys Using the BIP0044 Hierarchical Deterministic wallet definitions, so you can
    use one Masterkey to generate as much child keys as you want in a structured manner.

    You can import keys in many format such as WIF or extended WIF, bytes, hexstring, seeds or private key integer.
    For the Bitcoin network, Litecoin or any other network you define in the settings.

    Easily send and receive transactions. Compose transactions automatically or select unspent outputs.

    Each wallet name must be unique and can contain only one cointype and purpose, but practically unlimited
    accounts and addresses.
    """

    _password_prompt: ClassVar[Callable[[], str] | None] = None

    @classmethod
    def set_password_prompt(cls, callback: Callable[[], str] | None) -> None:
        """Register a UI callback for password prompting."""
        cls._password_prompt = callback

    @classmethod
    def configure(cls, *, key_file: str | None = None) -> None:
        """Set store unlock credentials before any wallet operations."""
        _mgr.key_file = key_file

    @classmethod
    async def ensure_loaded(cls) -> None:
        """Ensure the wallet store is loaded and decrypted."""
        await _get_store()

    @classmethod
    async def list_all(cls, include_cosigners: bool = False) -> list[dict[str, str | int | None]]:
        """List all wallets with metadata."""
        store = await _get_store()
        wallets: list[dict[str, str | int | None]] = []
        for w in store.list_wallets():
            if w.parent_id and not include_cosigners:
                continue
            wallets.append({
                "id": w.id,
                "name": w.name,
                "owner": w.owner,
                "network": w.network_name,
                "purpose": w.purpose,
                "scheme": w.scheme,
                "main_key_id": w.main_key_id,
                "parent_id": w.parent_id,
            })
        return wallets

    @classmethod
    async def exists(cls, ident: str | int) -> bool:
        """Check if a wallet exists by name or ID."""
        store = await _get_store()
        if isinstance(ident, int) or (isinstance(ident, str) and ident.isdigit()):
            return store.get_wallet(wallet_id=int(ident) if isinstance(ident, str) else ident) is not None
        return store.get_wallet(name=str(ident)) is not None

    @classmethod
    async def find_by_address(cls, address: str) -> Wallet | None:
        """Find the wallet that owns an address, or None."""
        store = await _get_store()
        key = store.get_key(address=address)
        if not key:
            return None
        w = store.get_wallet(wallet_id=key.wallet_id)
        if not w:
            return None
        return await cls.open(w.name)

    @classmethod
    async def delete(cls, ident: str | int, *, force: bool = False) -> bool:
        """Delete a wallet and associated keys and transactions."""
        store = await _get_store()
        if isinstance(ident, int) or (isinstance(ident, str) and ident.isdigit()):
            w = store.get_wallet(wallet_id=int(ident) if isinstance(ident, str) else ident)
        else:
            w = store.get_wallet(name=str(ident))
        if not w:
            raise WalletError(f"Wallet '{ident}' not found")
        if not force:
            keys = store.get_keys(w.id)
            if any(k.balance and k.is_private for k in keys):
                raise WalletError(
                    "Wallet still has unspent outputs. Use force=True to delete."
                )
        store.delete_wallet(w.id)
        await _save_store()
        return True

    @classmethod
    async def empty(cls, ident: str | int) -> bool:
        """Remove all generated keys and transactions, keeping the master key."""
        store = await _get_store()
        if isinstance(ident, int) or (isinstance(ident, str) and ident.isdigit()):
            w = store.get_wallet(wallet_id=int(ident) if isinstance(ident, str) else ident)
        else:
            w = store.get_wallet(name=str(ident))
        if not w:
            raise WalletError(f"Wallet '{ident}' not found")
        keys_to_remove = [
            k for k in store.get_keys(w.id) if k.parent_id and k.parent_id != 0
        ]
        for k in keys_to_remove:
            store._remove_key(k.id)
        tx_ids = list(store._txs_by_wallet.get(w.id, []))
        for tid in tx_ids:
            store._remove_transaction(tid)
        await _save_store()
        return True

    @classmethod
    async def _create(
        cls,
        name: str,
        key: HDKey | Address | str,
        owner: str,
        network: str | None,
        account_id: int,
        purpose: int,
        scheme: str,
        parent_id: int | None,
        sort_keys: bool,
        witness_type: str,
        encoding: str,
        multisig: bool,
        sigs_required: int | None,
        cosigner_id: int | None,
        key_path: list[str] | str | None,
        db_uri: str | None,
    ) -> Wallet:
        store = await _get_store()

        if store.wallet_exists(name):
            raise WalletError(f"Wallet with name '{name}' already exists")
        _logger.info(f"Create new wallet '{name}'")

        if not name:
            raise WalletError("Please enter wallet name")

        if isinstance(key_path, str):
            key_path = key_path.split("/")

        key_depth = 1 if not key_path else len(key_path) - 1

        base_path = "m"
        if is_hdkey(key) and hasattr(key, "depth"):
            if key.depth is None:
                key.depth = key_depth
            key_depth_val: int = key.depth if key.depth is not None else 0
            if key_depth_val > 0 and key_path is not None:
                hardened_keys = [x for x in key_path if x[-1:] == "'"]
                if hardened_keys:
                    depth_public_master = key_path.index(hardened_keys[-1])
                    if depth_public_master != key_depth_val:
                        raise WalletError(
                            "Depth of provided public master key %d does not correspond with key path "
                            "%s. Did you provide correct witness_type and multisig attribute?"
                            % (key_depth_val, key_path)
                        )
                if key_path is not None:
                    key_path = ["M"] + key_path[key_depth_val + 1 :]
                base_path = "M"

        if isinstance(key_path, list):
            key_path = "/".join(key_path)

        new_wallet = StoredWallet(
            id=0,
            name=name,
            owner=owner,
            network_name=network or DEFAULT_NETWORK,
            purpose=purpose,
            scheme=scheme,
            sort_keys=sort_keys,
            witness_type=witness_type,
            parent_id=parent_id,
            encoding=encoding,
            multisig=multisig,
            multisig_n_required=sigs_required if sigs_required else 1,
            cosigner_id=cosigner_id if cosigner_id is not None else 0,
            key_path=key_path if isinstance(key_path, str) else "",
        )
        new_wallet_id = store.add_wallet(new_wallet)

        if scheme == "bip32" and multisig and parent_id is None:
            wallet = cls(new_wallet)
            await wallet._sync_from_store()

        elif scheme == "bip32":
            main_key = WalletKey.from_hdkey(
                name,
                new_wallet_id,
                store,
                key=key,
                network=network,
                account_id=account_id,
                purpose=purpose,
                key_type="bip32",
                encoding=encoding,
                witness_type=witness_type,
                multisig=multisig,
                path=base_path,
            )
            new_wallet.main_key_id = main_key.key_id

            wallet = cls(new_wallet)
            await wallet._sync_from_store()

            await wallet.key_for_path(
                [0, 0], account_id=account_id, cosigner_id=cosigner_id
            )
        else:  # scheme == 'single':
            if not key:
                key = HDKey(network=network, depth=key_depth)
            main_key = WalletKey.from_hdkey(
                name,
                new_wallet_id,
                store,
                key=key,
                network=network,
                account_id=account_id,
                purpose=purpose,
                key_type="single",
                encoding=encoding,
                witness_type=witness_type,
                multisig=multisig,
            )
            new_wallet.main_key_id = main_key.key_id
            wallet = cls(new_wallet)
            await wallet._sync_from_store()

        await _save_store()
        return wallet

    @classmethod
    async def from_mnemonic(
        cls,
        name: str,
        mnemonic: str,
        *,
        password: str = "",
        network: str = DEFAULT_NETWORK,
        account_id: int = 0,
        purpose: int = 0,
        witness_type: str = DEFAULT_WITNESS_TYPE,
        encoding: str | None = None,
        key_path: list[str] | str | None = None,
    ) -> Wallet:
        """Create wallet from a BIP39 mnemonic seed phrase.

        :param name: Unique name of this Wallet
        :type name: str
        :param mnemonic: BIP39 mnemonic seed phrase
        :type mnemonic: str
        :param password: Optional passphrase to protect mnemonic
        :type password: str
        :param network: Network name, default is DEFAULT_NETWORK
        :type network: str
        :param account_id: Account ID, default is 0
        :type account_id: int
        :param purpose: BIP43 purpose field
        :type purpose: int
        :param witness_type: Specify witness type
        :type witness_type: str
        :param encoding: Encoding used for address generation
        :type encoding: str
        :param key_path: Key path for wallet
        :type key_path: list, str

        :return Wallet:
        """
        if not encoding:
            encoding = get_encoding_from_witness(witness_type)
        if not key_path:
            ks = [
                k
                for k in WALLET_KEY_STRUCTURES
                if k["witness_type"] == witness_type
                and k["multisig"] is False
                and k["purpose"] is not None
            ]
            if ks:
                if not purpose:
                    ks_purpose = ks[0]["purpose"]
                    purpose = (
                        int(ks_purpose) if isinstance(ks_purpose, (int, str)) else 0
                    )
                if not encoding:
                    encoding = str(ks[0]["encoding"]) if ks[0]["encoding"] else None
                kp_val = ks[0]["key_path"]
                key_path = kp_val if isinstance(kp_val, (list, str)) else None
        if not encoding:
            encoding = get_encoding_from_witness(witness_type)
        seed = Mnemonic().to_seed(mnemonic, password)
        key = HDKey.from_seed(seed, network=network)
        wallet = await cls._create(
            name,
            key=key,
            owner="",
            network=network,
            account_id=account_id,
            purpose=purpose,
            scheme="bip32",
            parent_id=None,
            sort_keys=True,
            witness_type=witness_type,
            encoding=encoding,
            multisig=False,
            sigs_required=1,
            cosigner_id=None,
            key_path=key_path,
            db_uri=None,
        )

        # Derive and store the Sapling spending key + initial receive address
        from fluxwallet.sapling import SHIELDED_AVAILABLE

        if SHIELDED_AVAILABLE:
            import fluxwallet_sapling
            from fluxwallet.encoding import bech32_encode
            from fluxwallet.sapling.keys import SaplingSpendingKey

            sk = SaplingSpendingKey.from_seed(seed)
            fvk_bytes = sk.full_viewing_key().raw_bytes()
            store = await _get_store()

            # Master key — holds spending/viewing material, no address
            sapling_master = StoredKey(
                id=0,
                wallet_id=wallet.wallet_id,
                name=f"{name}_sapling",
                key_type="sapling",
                private=sk.raw_bytes(),
                public=fvk_bytes,
                address="",
                is_private=True,
                network_name=network,
                path="m/32'/19167'/0'",
                depth=3,
                purpose=32,
            )
            master_id = store.add_key(sapling_master)

            # Initial receive address (diversifier 0)
            result = fluxwallet_sapling.sapling_derive_address(fvk_bytes, 0)
            found_div = int.from_bytes(result["diversifier"][:8], "little")
            store.add_key(StoredKey(
                id=0,
                wallet_id=wallet.wallet_id,
                parent_id=master_id,
                name=f"{name}_z0",
                key_type="sapling_address",
                depth=5,
                change=0,
                address_index=found_div,
                address=bech32_encode("za", result["payment_address"]),
                path=f"m/32'/19167'/0'/0/{found_div}",
                network_name=network,
                encoding="bech32",
                purpose=32,
            ))
            await _save_store()

        return wallet

    @classmethod
    async def from_key(
        cls,
        name: str,
        key: HDKey,
        *,
        network: str | None = None,
        account_id: int = 0,
        purpose: int = 0,
        scheme: str = "bip32",
        witness_type: str | None = None,
        encoding: str | None = None,
        key_path: list[str] | str | None = None,
    ) -> Wallet:
        """Create wallet from an existing HDKey.

        :param name: Unique name of this Wallet
        :type name: str
        :param key: HDKey to use for this wallet
        :type key: HDKey
        :param network: Network name, use key's network if not specified
        :type network: str
        :param account_id: Account ID, default is 0
        :type account_id: int
        :param purpose: BIP43 purpose field
        :type purpose: int
        :param scheme: Key structure type, i.e. BIP32 or single
        :type scheme: str
        :param witness_type: Specify witness type
        :type witness_type: str
        :param encoding: Encoding used for address generation
        :type encoding: str
        :param key_path: Key path for wallet
        :type key_path: list, str

        :return Wallet:
        """
        if network is None:
            network = key.network.name if is_network(key.network) else DEFAULT_NETWORK
        if witness_type is None:
            witness_type = key.witness_type or DEFAULT_WITNESS_TYPE
        multisig = False
        if not key_path:
            if scheme == "single":
                key_path = ["m"]
                purpose = 0
            else:
                ks = [
                    k
                    for k in WALLET_KEY_STRUCTURES
                    if k["witness_type"] == witness_type
                    and k["multisig"] == multisig
                    and k["purpose"] is not None
                ]
                if len(ks) > 1:
                    raise WalletError(
                        "Please check definitions in WALLET_KEY_STRUCTURES. Multiple options found for "
                        "witness_type - multisig combination"
                    )
                if ks and not purpose:
                    ks_purpose = ks[0]["purpose"]
                    purpose = (
                        int(ks_purpose) if isinstance(ks_purpose, (int, str)) else 0
                    )
                if ks and not encoding:
                    encoding = str(ks[0]["encoding"]) if ks[0]["encoding"] else None
                kp_val = ks[0]["key_path"]
                key_path = kp_val if isinstance(kp_val, (list, str)) else None
        else:
            if purpose is None:
                purpose = 0
        if not encoding:
            encoding = get_encoding_from_witness(witness_type)
        return await cls._create(
            name,
            key=key,
            owner="",
            network=network,
            account_id=account_id,
            purpose=purpose,
            scheme=scheme,
            parent_id=None,
            sort_keys=True,
            witness_type=witness_type,
            encoding=encoding,
            multisig=False,
            sigs_required=1,
            cosigner_id=None,
            key_path=key_path,
            db_uri=None,
        )

    @classmethod
    async def from_multisig(
        cls,
        name: str,
        keys: list[HDKey],
        sigs_required: int,
        *,
        owner: str = "",
        network: str | None = None,
        account_id: int = 0,
        purpose: int = 0,
        sort_keys: bool = True,
        witness_type: str = DEFAULT_WITNESS_TYPE,
        encoding: str | None = None,
        cosigner_id: int | None = None,
        key_path: list[str] | str | None = None,
    ) -> Wallet:
        """Create multisig wallet from a list of HDKeys.

        :param name: Unique name of this Wallet
        :type name: str
        :param keys: List of HDKeys for multisig cosigners
        :type keys: list[HDKey | Address]
        :param sigs_required: Number of signatures required
        :type sigs_required: int
        :param owner: Wallet owner for your own reference
        :type owner: str
        :param network: Network name, use first key's network if not specified
        :type network: str
        :param account_id: Account ID, default is 0
        :type account_id: int
        :param purpose: BIP43 purpose field
        :type purpose: int
        :param sort_keys: Sort keys according to BIP45 standard
        :type sort_keys: bool
        :param witness_type: Specify witness type
        :type witness_type: str
        :param encoding: Encoding used for address generation
        :type encoding: str
        :param cosigner_id: Cosigner ID
        :type cosigner_id: int
        :param key_path: Key path for multisig wallet
        :type key_path: list, str

        :return Wallet:
        """
        if not keys or len(keys) < 2:
            raise WalletError("Multisig wallet requires at least 2 keys")
        if sigs_required > len(keys):
            raise WalletError(
                "Number of keys required to sign is greater then number of keys provided"
            )
        if len(keys) > 15:
            raise WalletError(
                "Redeemscripts with more then 15 keys are non-standard and could result in "
                "locked up funds"
            )

        # Resolve network from keys if not specified
        if network is None:
            for k in keys:
                if is_hdkey(k) or isinstance(k, Address):
                    network = k.network.name if is_network(k.network) else None
                    if network:
                        break
        if network is None:
            network = DEFAULT_NETWORK

        if not key_path:
            ks = [
                k
                for k in WALLET_KEY_STRUCTURES
                if k["witness_type"] == witness_type
                and k["multisig"] is True
                and k["purpose"] is not None
            ]
            if len(ks) > 1:
                raise WalletError(
                    "Please check definitions in WALLET_KEY_STRUCTURES. Multiple options found for "
                    "witness_type - multisig combination"
                )
            if ks and not purpose:
                ks_purpose = ks[0]["purpose"]
                purpose = int(ks_purpose) if isinstance(ks_purpose, (int, str)) else 0
            if ks and not encoding:
                encoding = str(ks[0]["encoding"]) if ks[0]["encoding"] else None
            kp_val = ks[0]["key_path"]
            key_path = kp_val if isinstance(kp_val, (list, str)) else None
        else:
            if purpose is None:
                purpose = 0
        if not encoding:
            encoding = get_encoding_from_witness(witness_type)

        hdkey_list = list(keys)
        if sort_keys:
            hdkey_list.sort(key=lambda x: x.public_byte)

        cos_prv_lst = [hdkey_list.index(cw) for cw in hdkey_list if cw.is_private]
        if cosigner_id is None:
            if not cos_prv_lst:
                raise WalletError(
                    "This wallet does not contain any private keys, please specify cosigner_id for "
                    "this wallet"
                )
            if len(cos_prv_lst) > 1:
                raise WalletError(
                    "This wallet contains more then 1 private key, please specify "
                    "cosigner_id for this wallet"
                )
            cosigner_id = 0 if not cos_prv_lst else cos_prv_lst[0]

        cos_key = hdkey_list[cosigner_id]
        main_key_path = key_path
        if cos_key.key_type == "single":
            main_key_path = "m"

        # Create the parent multisig wallet (no key material, just the shell)
        hdpm = await cls._create(
            name,
            "",
            owner=owner,
            network=network,
            account_id=account_id,
            purpose=purpose,
            scheme="bip32",
            parent_id=None,
            sort_keys=sort_keys,
            witness_type=witness_type,
            encoding=encoding,
            multisig=True,
            sigs_required=sigs_required,
            cosigner_id=cosigner_id,
            key_path=main_key_path,
            db_uri=None,
        )

        # Create cosigner child wallets
        wlt_cos_id = 0
        for cokey in hdkey_list:
            if hdpm.network.name != cokey.network.name:
                cokey_label = cokey.wif(is_private=False)
                raise WalletError(
                    f"Network for key {cokey_label} ({cokey.network.name}) is different then network specified: {network}/{hdpm.network.name}"
                )
            co_scheme = "bip32"
            wn = name + "-cosigner-%d" % wlt_cos_id
            c_key_path = key_path
            if cokey.key_type == "single":
                co_scheme = "single"
                c_key_path = ["m"]
            w = await cls._create(
                name=wn,
                key=cokey,
                owner=owner,
                network=network,
                account_id=account_id,
                purpose=hdpm.purpose,
                scheme=co_scheme,
                parent_id=hdpm.wallet_id,
                sort_keys=sort_keys,
                witness_type=hdpm.witness_type,
                encoding=encoding,
                multisig=True,
                sigs_required=None,
                cosigner_id=wlt_cos_id,
                key_path=c_key_path,
                db_uri=None,
            )
            hdpm.cosigner.append(w)
            wlt_cos_id += 1
        return hdpm

    @classmethod
    async def create(
        cls,
        name: str,
        keys: GenericKeyType | None = None,
        owner: str = "",
        network: str | None = None,
        account_id: int = 0,
        purpose: int = 0,
        scheme: str = "bip32",
        sort_keys: bool = True,
        password: str = "",
        witness_type: str | None = None,
        encoding: str | None = None,
        multisig: bool | None = None,
        sigs_required: int | None = None,
        cosigner_id: int | None = None,
        key_path: list[str] | str | None = None,
        db_uri: str | None = None,
    ) -> Wallet:
        """Create wallet. Prefer from_mnemonic/from_key/from_multisig for typed APIs.

        This method accepts the union type ``GenericKeyType`` for backwards
        compatibility and dispatches to the appropriate typed classmethod.

        :param name: Unique name of this Wallet
        :type name: str
        :param keys: Masterkey to or list of keys to use for this wallet
        :type keys: str, bytes, int, HDKey, list
        :param owner: Wallet owner for your own reference
        :type owner: str
        :param network: Network name, use default if not specified
        :type network: str
        :param account_id: Account ID, default is 0
        :type account_id: int
        :param purpose: BIP43 purpose field
        :type purpose: int
        :param scheme: Key structure type, i.e. BIP32 or single
        :type scheme: str
        :param sort_keys: Sort keys according to BIP45 standard
        :type sort_keys: bool
        :param password: Password to protect passphrase
        :type password: str
        :param witness_type: Specify witness type
        :type witness_type: str
        :param encoding: Encoding used for address generation
        :type encoding: str
        :param multisig: Multisig wallet
        :type multisig: bool
        :param sigs_required: Number of signatures required
        :type sigs_required: int
        :param cosigner_id: Cosigner ID
        :type cosigner_id: int
        :param key_path: Key path for multisig wallet
        :type key_path: list, str
        :param db_uri: Unused, kept for API compatibility
        :type db_uri: str

        :return Wallet:
        """

        if multisig is None:
            if keys and isinstance(keys, list) and len(keys) > 1:
                multisig = True
            else:
                multisig = False

        if scheme not in ["bip32", "single"]:
            raise WalletError(
                "Only bip32 or single key scheme's are supported at the moment"
            )
        if witness_type not in [None, "legacy", "p2sh-segwit", "segwit"]:
            raise WalletError(
                f"Witness type {witness_type} not supported at the moment"
            )
        if name.isdigit():
            raise WalletError(
                f"Wallet name '{name}' invalid, please include letter characters"
            )

        # --- Multisig path: resolve keys and delegate to from_multisig ---
        if multisig:
            if password:
                raise WalletError("Password protected multisig wallets not supported")
            if scheme != "bip32":
                raise WalletError(
                    f"Multisig wallets should use bip32 scheme not {scheme}"
                )
            if not isinstance(keys, list):
                raise WalletError("Multisig wallets require a list of keys")
            if sigs_required is None:
                sigs_required = len(keys)

            # Resolve each key individually — the list is already validated above
            hdkey_list: list[HDKey] = []
            for k_item in keys:
                if not isinstance(k_item, (str, bytes, int, HDKey, WalletKey)):
                    raise WalletError(f"Invalid key type in list: {type(k_item)}")
                resolved = _resolve_single_key(
                    k_item, password=password, network=network, encoding=encoding
                )
                if isinstance(resolved, Address):
                    raise WalletError(
                        "Addresses cannot be used in multisig wallets — provide HDKey or WIF"
                    )
                hdkey_list.append(resolved)

            # Infer network/witness_type from resolved keys
            for resolved_key in hdkey_list:
                if isinstance(resolved_key, HDKey):
                    if network is None:
                        network = (
                            resolved_key.network.name
                            if is_network(resolved_key.network)
                            else DEFAULT_NETWORK
                        )
                    if witness_type is None:
                        witness_type = resolved_key.witness_type

            return await cls.from_multisig(
                name,
                hdkey_list,
                sigs_required,
                owner=owner,
                network=network,
                account_id=account_id,
                purpose=purpose,
                sort_keys=sort_keys,
                witness_type=witness_type or DEFAULT_WITNESS_TYPE,
                encoding=encoding,
                cosigner_id=cosigner_id,
                key_path=key_path,
            )

        # --- Single key paths ---

        # No keys provided: generate random key
        if keys is None:
            resolved_network = network or DEFAULT_NETWORK
            resolved_wt = witness_type or DEFAULT_WITNESS_TYPE
            if not encoding:
                encoding = get_encoding_from_witness(resolved_wt)
            if not key_path:
                ks = [
                    k
                    for k in WALLET_KEY_STRUCTURES
                    if k["witness_type"] == resolved_wt
                    and k["multisig"] is False
                    and k["purpose"] is not None
                ]
                if ks and not purpose:
                    ks_purpose = ks[0]["purpose"]
                    purpose = (
                        int(ks_purpose) if isinstance(ks_purpose, (int, str)) else 0
                    )
                if ks and not encoding:
                    encoding = str(ks[0]["encoding"]) if ks[0]["encoding"] else None
                kp_val = ks[0]["key_path"]
                key_path = kp_val if isinstance(kp_val, (list, str)) else None
            if not encoding:
                encoding = get_encoding_from_witness(resolved_wt)
            return await cls._create(
                name,
                key=HDKey(network=resolved_network),
                owner=owner,
                network=resolved_network,
                account_id=account_id,
                purpose=purpose,
                scheme=scheme,
                parent_id=None,
                sort_keys=sort_keys,
                witness_type=resolved_wt,
                encoding=encoding,
                multisig=False,
                sigs_required=1,
                cosigner_id=None,
                key_path=key_path,
                db_uri=db_uri,
            )

        # Mnemonic string (multiple words)
        if isinstance(keys, str) and len(keys.split(" ")) > 1:
            if not network:
                raise WalletError(
                    "Please specify network when using passphrase to create a key"
                )
            return await cls.from_mnemonic(
                name,
                keys,
                password=password,
                network=network,
                account_id=account_id,
                purpose=purpose,
                witness_type=witness_type or DEFAULT_WITNESS_TYPE,
                encoding=encoding,
                key_path=key_path,
            )

        # At this point keys is str | bytes | int | HDKey | WalletKey (lists already handled above)
        single_input: str | bytes | int | HDKey | WalletKey
        if isinstance(keys, (str, bytes, int, HDKey, WalletKey)):
            single_input = keys
        else:
            raise WalletError(f"Unexpected key type: {type(keys)}")
        single_key: HDKey | Address = _resolve_single_key(
            single_input, password=password, network=network, encoding=encoding
        )

        if isinstance(single_key, Address):
            # Address-based single key wallet
            resolved_network = network or (
                single_key.network.name
                if is_network(single_key.network)
                else DEFAULT_NETWORK
            )
            resolved_wt = witness_type or DEFAULT_WITNESS_TYPE
            if not encoding:
                encoding = get_encoding_from_witness(resolved_wt)
            return await cls._create(
                name,
                key=single_key,
                owner=owner,
                network=resolved_network,
                account_id=account_id,
                purpose=purpose,
                scheme="single",
                parent_id=None,
                sort_keys=sort_keys,
                witness_type=resolved_wt,
                encoding=encoding,
                multisig=False,
                sigs_required=1,
                cosigner_id=None,
                key_path=key_path or ["m"],
                db_uri=db_uri,
            )

        # single_key is HDKey
        return await cls.from_key(
            name,
            single_key,
            network=network,
            account_id=account_id,
            purpose=purpose,
            scheme=scheme,
            witness_type=witness_type,
            encoding=encoding,
            key_path=key_path,
        )

    @classmethod
    async def open(cls, ident: str | int, db_uri: str | None = None) -> Wallet:
        store = await _get_store()

        if isinstance(ident, str):
            sw = store.get_wallet(name=ident)
        else:
            sw = store.get_wallet(wallet_id=ident)

        if not sw:
            raise WalletError(f"Unable to find wallet: {ident}")

        wallet = Wallet(sw)
        await wallet._sync_from_store()

        return wallet

    @classmethod
    async def list_all(
        cls, include_cosigners: bool = False
    ) -> list[dict[str, str | int | None]]:
        """List all wallets. Returns list of dicts with id, name, owner, network, etc."""
        store = await _get_store()
        wallets: list[dict[str, str | int | None]] = []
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

    @classmethod
    async def delete(
        cls, wallet: str | int, *, force: bool = False
    ) -> bool:
        """Delete wallet and associated keys and transactions."""
        store = await _get_store()

        if isinstance(wallet, int) or (isinstance(wallet, str) and wallet.isdigit()):
            w = store.get_wallet(
                wallet_id=int(wallet) if isinstance(wallet, str) else wallet
            )
        else:
            w = store.get_wallet(name=str(wallet))

        if not w:
            raise WalletError(f"Wallet '{wallet}' not found")

        wallet_id = w.id

        if not force:
            keys = store.get_keys(wallet_id)
            if any(k.balance and k.is_private for k in keys):
                raise WalletError(
                    "Wallet still has unspent outputs. Use 'force=True' to delete this wallet"
                )

        store.delete_wallet(wallet_id)
        await _save_store()

        _logger.info(f"Wallet '{wallet}' deleted")
        return True

    @classmethod
    async def empty(cls, wallet: str | int) -> bool:
        """Remove all generated keys and transactions from wallet, keeping the masterkey."""
        store = await _get_store()

        if isinstance(wallet, int) or (isinstance(wallet, str) and wallet.isdigit()):
            w = store.get_wallet(
                wallet_id=int(wallet) if isinstance(wallet, str) else wallet
            )
        else:
            w = store.get_wallet(name=str(wallet))

        if not w:
            raise WalletError(f"Wallet '{wallet}' not found")

        wallet_id = w.id

        keys_to_remove = [
            k for k in store.get_keys(wallet_id) if k.parent_id and k.parent_id != 0
        ]
        for k in keys_to_remove:
            store._remove_key(k.id)

        tx_ids = list(store._txs_by_wallet.get(wallet_id, []))
        for tid in tx_ids:
            store._remove_transaction(tid)

        await _save_store()
        _logger.info(f"All keys and transactions from wallet '{wallet}' deleted")
        return True

    def __enter__(self) -> Wallet:
        return self

    def __init__(
        self,
        stored_wallet: StoredWallet,
        *,
        main_key: HDKey | None = None,
    ) -> None:
        """
        Open a wallet with given StoredWallet object.

        :param stored_wallet: StoredWallet dataclass
        :type stored_wallet: StoredWallet
        :param main_key: Pass main key object to save time
        :type main_key: HDKey
        """

        self.wallet_id: int = stored_wallet.id

        self._name: str = stored_wallet.name
        self._owner: str = stored_wallet.owner

        self.network: Network = Network(stored_wallet.network_name)

        self.purpose: int = stored_wallet.purpose
        self.scheme: str = stored_wallet.scheme

        self._balance: int | None = None
        self._balances: list[dict[str, str | int]] = []

        self.main_key_id: int | None = stored_wallet.main_key_id

        self.main_key: WalletKey | HDKey | None = main_key

        self._default_account_id: int | None = stored_wallet.default_account_id
        self.multisig_n_required: int = stored_wallet.multisig_n_required

        self.sort_keys: bool = stored_wallet.sort_keys

        self.providers: list[str] | None = None
        self.witness_type: str = stored_wallet.witness_type
        self.encoding: str = stored_wallet.encoding
        self.multisig: bool = stored_wallet.multisig
        self.cosigner_id: int | None = stored_wallet.cosigner_id
        self.ssp_peer_pubkey: str | None = stored_wallet.ssp_peer_pubkey

        self.script_type: str = (
            script_type_default(self.witness_type, self.multisig, locking_script=True)
            or "p2pkh"
        )

        self.key_path: list[str] = (
            [] if not stored_wallet.key_path else stored_wallet.key_path.split("/")
        )
        self.depth_public_master: int = 0
        self.parent_id: int | None = stored_wallet.parent_id

        self.discovered: bool = stored_wallet.discovered

        self.last_scanned_height: int = 0

        self.processed_txids: set[str] | None = None

        self.db_cache_uri: str = ""

    def __repr__(self) -> str:
        return f'<Wallet(name="{self.name}")>'

    def __str__(self) -> str:
        return self.name

    async def _get_account_defaults(
        self,
        network: str | None = None,
        account_id: int | None = None,
        key_id: int | None = None,
    ) -> tuple[str, int, StoredKey | None]:
        """
        Check parameter values for network and account ID, return defaults if not specified.
        """
        if key_id:
            key = await self.key(key_id)
            network = key.network_name
            account_id = key.account_id

        if network is None:
            network = self.network.name

        if account_id is None and network == self.network.name:
            account_id = self.default_account_id

        store = await _get_store()
        matching_keys = store.get_keys(
            wallet_id=self.wallet_id,
            depth=self.depth_public_master,
            network_name=network,
        )
        # Filter by purpose
        matching_keys = [k for k in matching_keys if k.purpose == self.purpose]

        if account_id is not None:
            matching_keys = [k for k in matching_keys if k.account_id == account_id]

        count = len(matching_keys)
        first_key = matching_keys[0] if matching_keys else None

        if count > 1 and "account'" in self.key_path:
            _logger.warning(
                f"No account_id specified and more than one account ({count}) found for this network {network}."
            )

        if account_id is None:
            account_id = first_key.account_id if first_key else 0

        return network, account_id, first_key

    @property
    def default_account_id(self) -> int | None:
        return self._default_account_id

    async def set_default_account_id(self, value: int) -> None:
        self._default_account_id = value
        store = await _get_store()
        sw = store.get_wallet(wallet_id=self.wallet_id)
        if sw:
            sw.default_account_id = value
            store._dirty = True
        await _save_store()

    @property
    def owner(self) -> str:
        return self._owner

    async def set_owner(self, value: str) -> None:
        self._owner = value
        store = await _get_store()
        sw = store.get_wallet(wallet_id=self.wallet_id)
        if sw:
            sw.owner = value
            store._dirty = True
        await _save_store()

    async def set_ssp_peer_pubkey(self, value: str) -> None:
        """Store the SSP peer's BTC identity pubkey for relay auth derivation."""
        self.ssp_peer_pubkey = value
        store = await _get_store()
        sw = store.get_wallet(wallet_id=self.wallet_id)
        if sw:
            sw.ssp_peer_pubkey = value
            store._dirty = True
        await _save_store()

    @property
    def name(self) -> str:
        return self._name

    async def set_name(self, value: str) -> None:
        store = await _get_store()
        old_name = self._name
        store.rename_wallet(self.wallet_id, value)
        self._name = value

        for k in store.keys.values():
            if k.wallet_id != self.wallet_id:
                continue
            if k.key_type == "sapling" and k.name == f"{old_name}_sapling":
                k.name = f"{value}_sapling"
                store._dirty = True
            elif k.key_type == "sapling_address" and k.name.startswith(f"{old_name}_z"):
                suffix = k.name[len(old_name):]
                k.name = f"{value}{suffix}"
                store._dirty = True

        await _save_store()

    async def get_cosigner(self) -> list[Wallet]:
        store = await _get_store()
        child_wallets = [
            w for w in store.list_wallets() if w.parent_id == self.wallet_id
        ]
        child_wallets.sort(key=lambda w: w.name)

        cosigners = []
        for w in child_wallets:
            cosigner = Wallet(w)
            await cosigner._sync_from_store()
            cosigners.append(cosigner)
        return cosigners

    async def sync(self, session: object = None) -> None:
        """Load wallet state including cosigners."""
        await self._sync_from_store()

    async def _sync_from_store(self) -> None:
        """Load wallet state from the store."""
        store = await _get_store()

        if self.main_key_id:
            sk = store.get_key(key_id=self.main_key_id)
            if sk:
                self.main_key = WalletKey(sk)
            else:
                raise WalletError(f"Key with id {self.main_key_id} not found")

        if self._default_account_id is None:
            self._default_account_id = 0
            if self.main_key and is_wallet_key(self.main_key):
                self._default_account_id = self.main_key.account_id

        _logger.info(f"Opening wallet '{self.name}'")

        self._key_objects: dict[int | None, WalletKey | HDKey | None] = {
            self.main_key_id: self.main_key
        }

        if self.main_key and self.main_key.depth > 0:
            self.depth_public_master = self.main_key.depth
            self.key_depth = self.depth_public_master + len(self.key_path) - 1
        else:
            hardened_keys = [x for x in self.key_path if x[-1:] == "'"]
            if hardened_keys:
                self.depth_public_master = self.key_path.index(hardened_keys[-1])
            self.key_depth = len(self.key_path) - 1
        self.last_updated = None

        self.cosigner = await self.get_cosigner()

    async def default_network_set(self, network: str | Network) -> None:
        if not is_network(network):
            network = Network(network)
        self.network = network
        store = await _get_store()
        sw = store.get_wallet(wallet_id=self.wallet_id)
        if sw:
            sw.network_name = network.name
            store._dirty = True
        await _save_store()

    async def import_master_key(
        self, hdkey: HDKey | str, name: str = "Masterkey (imported)"
    ) -> WalletKey:
        """
        Import (another) masterkey in this wallet

        :param hdkey: Private key
        :type hdkey: HDKey, str
        :param name: Key name of masterkey
        :type name: str

        :return HDKey: Main key as HDKey object
        """

        network, account_id, _ = await self._get_account_defaults()
        if not is_hdkey(hdkey):
            hdkey = HDKey(hdkey)
        if not is_wallet_key(self.main_key):
            raise WalletError(
                f"Main wallet key is not an WalletKey instance. Type {type(self.main_key)}"
            )
        if not hdkey.is_private or hdkey.depth != 0:
            raise WalletError(
                "Please supply a valid private BIP32 master key with key depth 0"
            )
        if self.main_key.is_private:
            raise WalletError("Main key is already a private key, cannot import key")
        if (
            self.main_key.depth != 1
            and self.main_key.depth != 3
            and self.main_key.depth != 4
        ) or self.main_key.key_type != "bip32":
            raise WalletError("Current main key is not a valid BIP32 public master key")
        main_key_nw = (
            self.main_key.network.name
            if is_network(self.main_key.network)
            else str(self.main_key.network)
        )
        if not (self.network.name == main_key_nw == hdkey.network.name):
            raise WalletError(
                "Network of Wallet class, main account key and the imported private key must use "
                "the same network"
            )
        if self.main_key.wif != hdkey.public_master().wif():
            raise WalletError(
                "This key does not correspond to current public master key"
            )

        hdkey.key_type = "bip32"
        ks = [
            k
            for k in WALLET_KEY_STRUCTURES
            if k["witness_type"] == self.witness_type
            and k["multisig"] == self.multisig
            and k["purpose"] is not None
        ]
        if len(ks) > 1:
            raise WalletError(
                "Please check definitions in WALLET_KEY_STRUCTURES. Multiple options found for "
                "witness_type - multisig combination"
            )
        kp = ks[0]["key_path"]
        self.key_path = (
            kp if isinstance(kp, list) else kp.split("/") if isinstance(kp, str) else []
        )

        store = await _get_store()
        self.main_key = WalletKey.from_hdkey(
            name,
            self.wallet_id,
            store,
            key=hdkey,
            network=network,
            account_id=account_id,
            purpose=self.purpose,
            key_type="bip32",
            witness_type=self.witness_type,
        )
        self.main_key_id = self.main_key.key_id
        self._key_objects.update({self.main_key_id: self.main_key})

        sw = store.get_wallet(wallet_id=self.wallet_id)
        if sw:
            sw.main_key_id = self.main_key_id
            store._dirty = True

        for key in await self.keys(is_private=False):
            kp = key.path.split("/")
            if kp and kp[0] == "M":
                kp = self.key_path[: self.depth_public_master + 1] + kp[1:]
            kp_expanded: list[str | int] = list(kp)
            await self.key_for_path(kp_expanded, recreate=True)

        await _save_store()
        return self.main_key

    async def import_key(
        self,
        key: HDKey | Address | str | bytes | int,
        account_id: int = 0,
        name: str = "",
        network: str | None = None,
        purpose: int = 44,
        key_type: str | None = None,
    ) -> WalletKey | None:
        """
        Add new single key to wallet.

        :param key: Key to import
        :type key: str, bytes, int, HDKey, Address
        :param account_id: Account ID
        :type account_id: int
        :param name: Specify name for key
        :type name: str
        :param network: Network name
        :type network: str
        :param purpose: BIP definition used, default is BIP44
        :type purpose: int
        :param key_type: Key type of imported key
        :type key_type: str

        :return WalletKey:
        """

        if self.scheme not in ["bip32", "single"]:
            raise WalletError(
                "Keys can only be imported to a BIP32 or single type wallet, create a new wallet "
                "instead"
            )
        if isinstance(key, (HDKey, Address)):
            network = key.network.name
            hdkey = key

            if network not in await self.network_list():
                raise WalletError(f"Network {network} not found in this wallet")
        else:
            if isinstance(key, str) and len(key.split(" ")) > 1:
                if network is None:
                    network = self.network.name

                hdkey = HDKey.from_seed(Mnemonic().to_seed(key), network=network)
            else:
                if network is None:
                    network = check_network_and_key(
                        key, default_network=self.network.name
                    )
                if network not in await self.network_list():
                    raise WalletError(
                        f"Network {network} not available in this wallet, please create an account for this "
                        "network first."
                    )
                hdkey = HDKey(key, network=network, key_type=key_type or "bip32")

        if not self.multisig:
            if (
                self.main_key
                and self.main_key.depth == self.depth_public_master
                and not isinstance(hdkey, Address)
                and hdkey.is_private
                and hdkey.depth == 0
                and self.scheme == "bip32"
            ):
                return await self.import_master_key(hdkey, name)

            if key_type is None:
                if isinstance(hdkey, HDKey):
                    hdkey.key_type = "single"
                key_type = "single"

            store = await _get_store()
            ik_path = "m"
            if key_type == "single":
                # Check if key exists
                existing_keys = store.get_keys(
                    wallet_id=self.wallet_id,
                    account_id=account_id,
                    network_name=network,
                )
                private_to_check = (
                    hdkey.private_byte if isinstance(hdkey, HDKey) else None
                )
                key_exists = any(
                    k.private == private_to_check for k in existing_keys if k.private
                )

                if key_exists:
                    return None

                # Create path for unrelated import keys
                if isinstance(hdkey, HDKey):
                    hdkey.depth = self.key_depth
                all_keys = [
                    k
                    for k in store.keys.values()
                    if k.path and k.path.startswith("import_key_")
                ]
                all_keys.sort(key=lambda k: k.path, reverse=True)

                if all_keys:
                    ik_path = "import_key_" + str(int(all_keys[0].path[-5:]) + 1).zfill(
                        5
                    )
                else:
                    ik_path = "import_key_00001"
                if not name:
                    name = ik_path

            mk = WalletKey.from_hdkey(
                name,
                self.wallet_id,
                store,
                key=hdkey,
                network=network,
                key_type=key_type,
                account_id=account_id,
                purpose=purpose,
                path=ik_path,
                witness_type=self.witness_type,
            )

            await _save_store()

            self._key_objects.update({mk.key_id: mk})
            if is_wallet_key(self.main_key) and mk.key_id == self.main_key.key_id:
                self.main_key = mk
            return mk
        if not is_hdkey(hdkey):
            raise WalletError("Cannot import Address as private key in multisig wallet")
        account_key = hdkey.public_master(
            witness_type=self.witness_type, multisig=True
        ).wif()
        for w in self.cosigner:
            mk_r = w.main_key.key() if is_wallet_key(w.main_key) else None
            if mk_r is not None and mk_r.wif_public() == account_key:
                _logger.debug(
                    f"Import new private cosigner key in this multisig wallet: {account_key}"
                )
                return await w.import_master_key(hdkey)
        raise WalletError(
            "Unknown key: Can only import a private key for a known public key in multisig wallets"
        )

    async def _new_key_multisig(
        self,
        public_keys: list[WalletKey],
        name: str,
        account_id: int,
        change: int,
        cosigner_id: int | None,
        network: str,
        address_index: int,
    ) -> WalletKey:
        if self.sort_keys:
            public_keys.sort(key=lambda pubk: pubk.key_public)
        public_key_list: list[Key | bytes] = [
            pubk.key_public for pubk in public_keys if pubk.key_public is not None
        ]
        public_key_ids = [str(x.key_id) for x in public_keys]

        redeemscript = Script(
            script_types=["multisig"],
            keys=public_key_list,
            sigs_required=self.multisig_n_required,
        ).serialize()
        script_type = "p2sh"
        address = Address(
            redeemscript,
            encoding=self.encoding,
            script_type=script_type,
            network=network,
        )

        store = await _get_store()
        existing_key = store.get_key(address=address.address)
        if existing_key and existing_key.wallet_id == self.wallet_id:
            return await self.key(existing_key.id)

        path = ""
        if _mgr.store:
            for pubk in public_keys:
                sw = _mgr.store.get_wallet(wallet_id=pubk.wallet_id)
                if sw and sw.cosigner_id == self.cosigner_id:
                    path = pubk.path
                    break
        cos_id = self.cosigner_id if self.cosigner_id is not None else 0
        cos_main = self.cosigner[cos_id].main_key
        cos_depth = cos_main.depth if is_wallet_key(cos_main) else 0
        depth = cos_depth + len(path.split("/")) - 1
        if not name:
            name = "Multisig Key " + "/".join(public_key_ids)

        multisig_key = StoredKey(
            id=0,
            wallet_id=self.wallet_id,
            name=name[:80],
            purpose=self.purpose,
            account_id=account_id,
            depth=depth,
            change=change,
            address_index=address_index,
            parent_id=0,
            is_private=False,
            path=path,
            public=address.hash_bytes,
            wif=f"multisig-{address}",
            address=address.address,
            cosigner_id=cosigner_id,
            key_type="multisig",
            network_name=network,
            redeem_script=redeemscript,
            multisig_children=[
                (int(child_id), public_key_ids.index(child_id))
                for child_id in public_key_ids
            ],
        )
        store.add_key(multisig_key)

        wallet_key = WalletKey(multisig_key)
        self._key_objects[multisig_key.id] = wallet_key

        await _save_store()
        return wallet_key

    async def new_key(
        self,
        name: str = "",
        account_id: int | None = None,
        change: int = 0,
        cosigner_id: int | None = None,
        network: str | None = None,
    ) -> WalletKey:
        """
        Create a new HD Key derived from this wallet's masterkey.

        :param name: Key name
        :type name: str
        :param account_id: Account ID
        :type account_id: int
        :param change: Change (1) or payments (0). Default is 0
        :type change: int
        :param cosigner_id: Cosigner ID for key path
        :type cosigner_id: int
        :param network: Network name
        :type network: str

        :return WalletKey:
        """

        if self.scheme == "single":
            if not is_wallet_key(self.main_key):
                raise WalletError("Main key not available")
            return self.main_key

        network, account_id, _ = await self._get_account_defaults(network, account_id)
        if network != self.network.name and "coin_type'" not in self.key_path:
            raise WalletError("Multiple networks not supported by wallet key structure")
        if self.multisig:
            if not self.multisig_n_required:
                raise WalletError("Multisig_n_required not set, cannot create new key")
            if cosigner_id is None:
                if self.cosigner_id is None:
                    raise WalletError(
                        "Missing Cosigner ID value, cannot create new key"
                    )
                cosigner_id = self.cosigner_id

        address_index = 0
        if (
            self.multisig
            and cosigner_id is not None
            and (
                len(self.cosigner) > cosigner_id
                and self.cosigner[cosigner_id].key_path == "m"
                or self.cosigner[cosigner_id].key_path == ["m"]
            )
        ):
            req_path: list[str | int] = []
        else:
            store = await _get_store()
            matching_keys = store.get_keys(
                wallet_id=self.wallet_id,
                network_name=network,
                account_id=account_id,
                change=change,
                depth=self.key_depth,
            )
            matching_keys = [
                k
                for k in matching_keys
                if k.purpose == self.purpose
                and (k.cosigner_id or 0) == (cosigner_id or 0)
            ]
            matching_keys.sort(key=lambda k: k.address_index, reverse=True)
            prevkey = matching_keys[0] if matching_keys else None

            if prevkey:
                address_index = prevkey.address_index + 1

            req_path_ints: list[str | int] = [change, address_index]
            req_path = req_path_ints

        result = await self.key_for_path(
            req_path,
            name=name,
            account_id=account_id,
            network=network,
            cosigner_id=cosigner_id,
            address_index=address_index,
        )
        if result is None:
            raise WalletError("Failed to create new key")
        return result

    async def new_key_change(
        self, name: str = "", account_id: int | None = None, network: str | None = None
    ) -> WalletKey:
        """Create new change key. Calls :func:`new_key` with change=1."""
        return await self.new_key(
            name=name, account_id=account_id, network=network, change=1
        )

    async def new_sapling_key(self, change: int = 0, name: str = "") -> StoredKey:
        """Create a new diversified Sapling z-address (receive or change)."""
        import fluxwallet_sapling
        from fluxwallet.encoding import bech32_encode

        store = await _get_store()
        masters = store.get_keys(wallet_id=self.wallet_id, key_type="sapling")
        if not masters:
            raise WalletError("No Sapling master key. Recreate wallet from mnemonic.")
        master = masters[0]
        if master.public is None:
            raise WalletError("Sapling master key has no viewing key")

        # Find highest diversifier for this change value
        existing = store.get_keys(
            wallet_id=self.wallet_id, key_type="sapling_address", change=change
        )
        existing.sort(key=lambda k: k.address_index, reverse=True)
        next_index = (existing[0].address_index + 1) if existing else 0

        # Derive via Rust (finds next valid diversifier >= next_index)
        result = fluxwallet_sapling.sapling_derive_address(master.public, next_index)
        addr_bytes: bytes = result["payment_address"]
        found_div = int.from_bytes(result["diversifier"][:8], "little")

        all_sapling_addrs = store.get_keys(
            wallet_id=self.wallet_id, key_type="sapling_address"
        )

        addr_key = StoredKey(
            id=0,
            wallet_id=self.wallet_id,
            parent_id=master.id,
            name=name or f"{self.name}_z{len(all_sapling_addrs)}",
            key_type="sapling_address",
            depth=5,
            change=change,
            address_index=found_div,
            address=bech32_encode("za", addr_bytes),
            path=f"m/32'/19167'/0'/{change}/{found_div}",
            network_name=self.network.name,
            encoding="bech32",
            purpose=32,
        )
        store.add_key(addr_key)
        await _save_store()
        return addr_key

    async def new_sapling_key_change(self, name: str = "") -> StoredKey:
        """Create a new Sapling change z-address."""
        return await self.new_sapling_key(change=1, name=name)

    async def scan_key(
        self,
        key: int | WalletKey,
        update_confirmations: bool = True,
        independent: bool = True,
    ) -> set[str]:
        """Scan for new transactions for specified wallet key."""

        if isinstance(key, int):
            key = await self.key(key)

        if key.network_name in AUTH_ONLY_NETWORKS or not network_defined(
            key.network_name
        ):
            return set()

        txs_found = 0
        txids_found = set()

        while True:
            new_txids = await self.transactions_update(
                key_id=key.key_id, update_confirmations=update_confirmations
            )
            new_tx_count = len(new_txids)

            _logger.info(
                "Scanned key %d, %s Found %d new transactions"
                % (key.key_id, key.address, new_tx_count)
            )

            txs_found += new_tx_count
            txids_found.update(new_txids)

            if new_tx_count < MAX_TRANSACTIONS:
                break

        if independent:
            await self.update_input_output_key_ids(tx_ids=list(new_txids))
            await self._balance_update(key_id=key.key_id)

        return txids_found

    async def scan(
        self,
        scan_gap_limit: int = 5,
        account_id: int | None = None,
        key_type: KeyType = KeyType.ANY,
        rescan_used: bool = False,
        network: str | None = None,
        keys_ignore: list[int] | None = None,
        blockcount: int | None = None,
    ) -> set[str]:

        if not keys_ignore:
            keys_ignore = []

        background_tasks = []

        network, account_id, _ = await self._get_account_defaults(network, account_id)

        if network != "flux":
            return set()
        if self.scheme != "bip32" and self.scheme != "multisig" and scan_gap_limit < 2:
            raise WalletError(
                "The wallet scan() method is only available for BIP32 wallets"
            )

        srv = Service(
            network=network,
            providers=self.providers,
            cache_uri=self.db_cache_uri,
        )

        if blockcount:
            await srv.store_blockcount(blockcount)
        else:
            blockcount = await srv.blockcount()

        _logger.info(
            "Current height: %d, last scanned height: %d",
            blockcount,
            self.last_scanned_height,
        )
        if not rescan_used and not blockcount > self.last_scanned_height:
            return set()

        self.last_scanned_height = blockcount

        store = await _get_store()
        txs = store.get_transactions(
            wallet_id=self.wallet_id,
            network_name=network,
        )
        self.processed_txids = {
            t.txid.hex() if isinstance(t.txid, bytes) else str(t.txid) for t in txs
        }

        unconfirmed_txids = [t.txid for t in txs if t.confirmations == 0]

        if not self.discovered:
            self.discovered = True
            sw = store.get_wallet(wallet_id=self.wallet_id)
            if sw:
                sw.discovered = True
                store._dirty = True
            await _save_store()

        if self.processed_txids:
            background_tasks.append(
                asyncio.create_task(self.transactions_update_confirmations())
            )

        if unconfirmed_txids:
            background_tasks.append(
                asyncio.create_task(
                    self.transactions_update_by_txids(unconfirmed_txids)
                )
            )

        if key_type == KeyType.ANY:
            key_types = [KeyType.PAYMENT, KeyType.CHANGE]
        else:
            key_types = [key_type]

        counter = 0
        new_transactions = set()

        first_loop = True
        while True:
            force = True
            if first_loop:
                first_loop = False
                force = False

            if self.scheme == "single":
                all_addr_keys = await self.keys_addresses()
                keys_to_scan = [
                    await self.key(k.id)
                    for k in all_addr_keys[counter : counter + scan_gap_limit]
                ]
                counter += scan_gap_limit
            else:
                keys_to_scan = []
                for k_type in key_types:
                    keys_to_scan.extend(
                        await self.get_keys(
                            account_id,
                            network,
                            number_of_keys=scan_gap_limit,
                            key_type=k_type,
                            force_create=force,
                        )
                    )

            scan_tasks = []

            for key in keys_to_scan:
                if key.key_id in keys_ignore:
                    continue

                keys_ignore.append(key.key_id)

                scan_tasks.append(
                    asyncio.create_task(
                        self.scan_key(
                            key, update_confirmations=False, independent=False
                        )
                    )
                )

            raw_results = await asyncio.gather(*scan_tasks, return_exceptions=True)

            results: list[set[str]] = []
            for r in raw_results:
                if isinstance(r, BaseException):
                    _logger.warning("scan_key failed: %s", r)
                else:
                    results.append(r)

            if not any(results):
                break

            merged = set.union(*results)
            new_transactions.update(merged)

        await self.update_input_output_key_ids(account_id, network)
        await self._balance_update(account_id, network)
        await asyncio.gather(*background_tasks, return_exceptions=True)

        return new_transactions

    async def scan_existing(
        self,
        scan_gap_limit: int = 5,
        account_id: int | None = None,
        change: bool | None = None,
        rescan_used: bool = False,
        network: str | None = None,
        keys_ignore: list[int] | None = None,
        blockcount: int | None = None,
    ) -> set[str]:
        """Scan existing keys for new transactions."""

        if network != "flux":
            return set()

        if not keys_ignore:
            keys_ignore = []

        background_tasks = []

        network, account_id, _ = await self._get_account_defaults(network, account_id)
        if self.scheme != "bip32" and self.scheme != "multisig" and scan_gap_limit < 2:
            raise WalletError(
                "The wallet scan() method is only available for BIP32 wallets"
            )

        srv = Service(
            network=network,
            providers=self.providers,
            cache_uri=self.db_cache_uri,
        )

        if blockcount:
            await srv.store_blockcount(blockcount)
        else:
            blockcount = await srv.blockcount()

        _logger.info(
            "Current height: %d, last scanned height: %d",
            blockcount,
            self.last_scanned_height,
        )
        if not rescan_used and not blockcount > self.last_scanned_height:
            return set()

        self.last_scanned_height = blockcount

        background_tasks.append(
            asyncio.create_task(self.transactions_update_confirmations())
        )

        if rescan_used:
            for key in await self.keys_addresses(
                account_id=account_id, change=change, network=network, used=True
            ):
                _logger.debug("Rescanning used key %s", key)
                background_tasks.append(
                    asyncio.create_task(
                        self.scan_key(key.id, update_confirmations=False)
                    )
                )

        store = await _get_store()
        txs = store.get_transactions(
            wallet_id=self.wallet_id,
            network_name=network,
        )
        unconfirmed_txids = [t.txid for t in txs if t.confirmations == 0]

        if unconfirmed_txids:
            background_tasks.append(
                asyncio.create_task(
                    self.transactions_update_by_txids(unconfirmed_txids)
                )
            )

        change_range = [0, 1] if change is None else [change]

        _logger.debug("Change range: %s", change_range)

        counter = 0
        new_transactions = set()

        while True:
            if self.scheme == "single":
                all_addr_keys2 = await self.keys_addresses()
                keys_to_scan = [
                    await self.key(k.id)
                    for k in all_addr_keys2[counter : counter + scan_gap_limit]
                ]
                counter += scan_gap_limit
            else:
                keys_to_scan = []
                for change_type in change_range:
                    keys_to_scan.extend(
                        await self.get_keys(
                            account_id,
                            network,
                            number_of_keys=scan_gap_limit,
                            key_type=KeyType(change_type)
                            if isinstance(change_type, int)
                            else KeyType.PAYMENT,
                        )
                    )

            scan_tasks = []

            for key in keys_to_scan:
                if key.key_id in keys_ignore:
                    continue

                keys_ignore.append(key.key_id)

                scan_tasks.append(
                    asyncio.create_task(self.scan_key(key, update_confirmations=False))
                )

            results: list[set[str]] = await asyncio.gather(*scan_tasks)

            if not any(results):
                break

            merged2 = set.union(*results)
            new_transactions.update(merged2)

        await asyncio.gather(*background_tasks)

        return new_transactions

    async def _get_unused_keys(
        self,
        account_id: int | None = None,
        network: str | None = None,
        cosigner_id: int | None = None,
        number_of_keys: int = 1,
        key_type: KeyType = KeyType.PAYMENT,
        force_create: bool = False,
    ) -> list[WalletKey]:
        """Get unused wallet keys for account / network."""
        keys = []

        network, account_id, _ = await self._get_account_defaults(network, account_id)

        if cosigner_id is None:
            cosigner_id = self.cosigner_id
        elif cosigner_id > len(self.cosigner):
            raise WalletError(
                "Cosigner ID (%d) can not be greater then number of cosigners for this wallet (%d)"
                % (cosigner_id, len(self.cosigner))
            )

        if force_create:
            for _ in range(number_of_keys):
                keys.append(
                    await self.new_key(
                        account_id=account_id,
                        change=key_type.value if key_type.value is not None else 0,
                        cosigner_id=cosigner_id,
                        network=network,
                    )
                )
            return keys

        db_key_type = "multisig" if self.multisig else "bip32"

        store = await _get_store()
        all_keys = store.get_keys(
            wallet_id=self.wallet_id,
            account_id=account_id,
            network_name=network,
            change=key_type.value,
            depth=self.key_depth,
        )
        typed_keys = [
            k
            for k in all_keys
            if k.cosigner_id == cosigner_id and k.key_type == db_key_type
        ]

        # Find last used key id
        used_keys = [k for k in typed_keys if k.used]
        used_keys.sort(key=lambda k: k.id, reverse=True)
        last_used_key_id = used_keys[0].id if used_keys else 0

        # Find free keys after the last used one
        free_keys = [k for k in typed_keys if not k.used and k.id > last_used_key_id]
        free_keys.sort(key=lambda k: k.id, reverse=True)

        if self.scheme == "single" and len(free_keys):
            number_of_keys = (
                len(free_keys) if number_of_keys > len(free_keys) else number_of_keys
            )

        for _ in range(number_of_keys):
            if free_keys:
                dk = free_keys.pop()
                nk = await self.key(dk.id)
            else:
                nk = await self.new_key(
                    account_id=account_id,
                    change=key_type.value if key_type.value is not None else 0,
                    cosigner_id=cosigner_id,
                    network=network,
                )
            keys.append(nk)
        return keys

    async def get_key(
        self,
        account_id: int | None = None,
        network: str | None = None,
        cosigner_id: int | None = None,
        key_type: KeyType = KeyType.PAYMENT,
    ) -> WalletKey:
        """Get an unused key or create a new one."""
        keys = await self._get_unused_keys(
            account_id, network, cosigner_id, key_type=key_type
        )
        return keys[0]

    async def get_keys(
        self,
        account_id: int | None = None,
        network: str | None = None,
        cosigner_id: int | None = None,
        number_of_keys: int = 1,
        key_type: KeyType = KeyType.PAYMENT,
        force_create: bool = False,
    ) -> list[WalletKey]:
        """Get a list of unused keys or create new ones."""
        if self.scheme == "single":
            raise WalletError(
                "Single wallet has only one (master)key. Use get_key() or main_key() method"
            )
        return await self._get_unused_keys(
            account_id,
            network,
            cosigner_id,
            number_of_keys,
            key_type=key_type,
            force_create=force_create,
        )

    async def get_key_change(
        self, account_id: int | None = None, network: str | None = None
    ) -> WalletKey:
        """Get unused change key."""
        keys = await self._get_unused_keys(
            account_id=account_id, network=network, key_type=KeyType.CHANGE
        )
        return keys[0]

    async def get_keys_change(
        self,
        account_id: int | None = None,
        network: str | None = None,
        number_of_keys: int = 1,
    ) -> list[WalletKey]:
        """Get unused change keys."""
        return await self._get_unused_keys(
            account_id=account_id,
            network=network,
            key_type=KeyType.CHANGE,
            number_of_keys=number_of_keys,
        )

    async def new_account(
        self, name: str = "", account_id: int | None = None, network: str | None = None
    ) -> WalletKey | None:
        """
        Create a new account with a child key for payments and 1 for change.

        :param name: Account Name
        :type name: str
        :param account_id: Account ID. Default is last accounts ID + 1
        :type account_id: int
        :param network: Network name
        :type network: str

        :return WalletKey:
        """

        if self.scheme != "bip32":
            raise WalletError(
                "We can only create new accounts for a wallet with a BIP32 key scheme"
            )
        if self.main_key and (
            self.main_key.depth != 0 or self.main_key.is_private is False
        ):
            raise WalletError(
                "A master private key of depth 0 is needed to create new accounts (depth: %d)"
                % self.main_key.depth
            )
        if "account'" not in self.key_path:
            raise WalletError(
                f"Accounts are not supported for this wallet. Account not found in key path {self.key_path}"
            )
        if network is None:
            network = self.network.name
        elif network != self.network.name and "coin_type'" not in self.key_path:
            raise WalletError("Multiple networks not supported by wallet key structure")

        duplicate_cointypes = [
            Network(x).name
            for x in await self.network_list()
            if Network(x).name != network
            and Network(x).bip44_cointype == Network(network).bip44_cointype
        ]
        if duplicate_cointypes:
            raise WalletError(
                f"Can not create new account for network {network} with same BIP44 cointype: {duplicate_cointypes}"
            )

        if account_id is None:
            account_id = 0
            store = await _get_store()
            matching = store.get_keys(
                wallet_id=self.wallet_id,
                network_name=network,
            )
            matching = [k for k in matching if k.purpose == self.purpose]
            matching.sort(key=lambda k: k.account_id, reverse=True)
            if matching:
                account_id = matching[0].account_id + 1

        if await self.keys(
            account_id=account_id, depth=self.depth_public_master, network=network
        ):
            raise WalletError(
                "Account with ID %d already exists for this wallet" % account_id
            )

        acckey = await self.key_for_path(
            [],
            level_offset=self.depth_public_master - self.key_depth,
            account_id=account_id,
            name=name,
            network=network,
        )
        await self.key_for_path([0, 0], network=network, account_id=account_id)
        await self.key_for_path([1, 0], network=network, account_id=account_id)
        return acckey

    async def path_expand(
        self,
        path: list[str | int] | str,
        level_offset: int | None = None,
        account_id: int | None = None,
        cosigner_id: int = 0,
        address_index: int | None = None,
        change: int = 0,
        network: str = DEFAULT_NETWORK,
    ) -> list[str]:
        """
        Create key path. Specify part of key path to expand to key path used in this wallet.

        :param path: Part of path
        :type path: list, str
        :param level_offset: Just create part of path
        :type level_offset: int
        :param account_id: Account ID
        :type account_id: int
        :param cosigner_id: ID of cosigner
        :type cosigner_id: int
        :param address_index: Index of key
        :type address_index: int
        :param change: Change key = 1 or normal = 0
        :type change: int
        :param network: Network name
        :type network: str

        :return list:
        """
        network, account_id, _ = await self._get_account_defaults(network, account_id)
        return path_expand(
            path,
            self.key_path,
            level_offset,
            account_id=account_id,
            cosigner_id=cosigner_id,
            address_index=address_index if address_index is not None else 0,
            change=change,
            purpose=self.purpose,
            witness_type=self.witness_type,
            network=network,
        )

    async def key_for_path(
        self,
        path: list[str | int] | str,
        level_offset: int | None = None,
        name: str | None = None,
        account_id: int | None = None,
        cosigner_id: int | None = None,
        address_index: int = 0,
        change: int = 0,
        network: str | None = None,
        recreate: bool = False,
    ) -> WalletKey | None:
        """
        Return key for specified path. Derive all wallet keys in path if they don't already exist.

        :param path: Part of key path, i.e. [0, 0] for [change=0, address_index=0]
        :type path: list, str
        :param level_offset: Create part of path
        :type level_offset: int
        :param name: Specify key name for latest/highest key in structure
        :type name: str
        :param account_id: Account ID
        :type account_id: int
        :param cosigner_id: ID of cosigner
        :type cosigner_id: int
        :param address_index: Index of key
        :type address_index: int
        :param change: Change key = 1 or normal = 0
        :type change: int
        :param network: Network name
        :type network: str
        :param recreate: Recreate key even if already found
        :type recreate: bool

        :return WalletKey:
        """

        network, account_id, _ = await self._get_account_defaults(network, account_id)
        cosigner_id = cosigner_id if cosigner_id is not None else self.cosigner_id

        level_offset_key = level_offset
        if level_offset and self.main_key and level_offset > 0:
            level_offset_key = level_offset - self.main_key.depth

        key_path = self.key_path
        if (
            self.multisig
            and cosigner_id is not None
            and len(self.cosigner) > cosigner_id
        ):
            key_path = self.cosigner[cosigner_id].key_path

        fullpath = path_expand(
            path,
            key_path,
            level_offset_key,
            account_id=account_id,
            cosigner_id=cosigner_id if cosigner_id is not None else 0,
            purpose=self.purpose,
            address_index=address_index,
            change=change,
            witness_type=self.witness_type,
            network=network,
        )

        if self.multisig and self.cosigner:
            public_keys = []
            for wlt in self.cosigner:
                if wlt.scheme == "single":
                    wk = wlt.main_key
                else:
                    wk = await wlt.key_for_path(
                        path,
                        level_offset=level_offset,
                        account_id=account_id,
                        name=name,
                        cosigner_id=cosigner_id,
                        network=network,
                        recreate=recreate,
                    )
                public_keys.append(wk)

            return await self._new_key_multisig(
                public_keys,
                name or "",
                account_id,
                change,
                cosigner_id,
                network,
                address_index,
            )

        # Check for closest ancestor in wallet
        wpath = fullpath
        if self.main_key and self.main_key.depth and fullpath and fullpath[0] != "M":
            wpath = ["M"] + fullpath[self.main_key.depth + 1 :]

        store = await _get_store()
        dbkey = None
        while wpath and not dbkey:
            normalized = normalize_path("/".join(wpath))
            all_keys = store.get_keys(wallet_id=self.wallet_id)
            candidates = [k for k in all_keys if k.path == normalized]
            if recreate:
                candidates = [k for k in candidates if k.is_private]
            dbkey = candidates[0] if candidates else None
            wpath = wpath[:-1]

        if not dbkey:
            _logger.warning("No master or public master key found in this wallet")
            return None
        topkey = await self.key(dbkey.id)

        # Key already found, return it
        if dbkey and dbkey.path == normalize_path("/".join(fullpath)) and not recreate:
            return topkey
        nk = None
        parent_id = topkey.key_id
        ck_result = topkey.key()
        if ck_result is None:
            raise WalletError("Cannot derive child keys from non-HDKey")
        ck: HDKey = ck_result
        newpath = topkey.path
        n_items = len(str(dbkey.path).split("/"))
        for lvl in fullpath[n_items:]:
            ck = ck.subkey_for_path(lvl, network=network)
            newpath += "/" + lvl
            if not account_id:
                account_id = (
                    0
                    if "account'" not in self.key_path
                    or self.key_path.index("account'") >= len(fullpath)
                    else int(fullpath[self.key_path.index("account'")][:-1])
                )
            change = (
                0
                if "change" not in self.key_path
                or self.key_path.index("change") >= len(fullpath)
                else int(fullpath[self.key_path.index("change")])
            )
            if name and len(fullpath) == len(newpath.split("/")):
                key_name = name
            else:
                key_name = "{} {}".format(
                    self.key_path[len(newpath.split("/")) - 1],
                    lvl,
                )
                key_name = key_name.replace("'", "").replace("_", " ")

            nk = WalletKey.from_hdkey(
                key_name,
                self.wallet_id,
                store,
                key=ck,
                account_id=account_id,
                change=change,
                purpose=self.purpose,
                key_type=self.scheme,
                path=newpath,
                parent_id=parent_id,
                encoding=self.encoding,
                witness_type=self.witness_type,
                cosigner_id=cosigner_id,
                network=network,
            )
            self._key_objects.update({nk.key_id: nk})
            parent_id = nk.key_id
        await _save_store()
        return nk

    async def keys(
        self,
        account_id: int | None = None,
        name: str | None = None,
        key_id: int | None = None,
        change: int | None = None,
        depth: int | None = None,
        used: bool | None = None,
        is_private: bool | None = None,
        has_balance: bool | None = None,
        is_active: bool | None = None,
        network: str | None = None,
        include_private: bool | None = False,
        as_dict: bool = False,
        eager_load_network: bool = False,
    ) -> list[StoredKey]:
        """
        Search for keys in store.

        :param account_id: Search for account ID
        :type account_id: int
        :param name: Search for Name
        :type name: str
        :param key_id: Search for Key ID
        :type key_id: int
        :param change: Search for Change
        :type change: int
        :param depth: Only include keys with this depth
        :type depth: int
        :param used: Only return used or unused keys
        :type used: bool
        :param is_private: Only return private keys
        :type is_private: bool
        :param has_balance: Only include keys with/without a balance
        :type has_balance: bool
        :param is_active: Only include active keys (balance or unused)
        :type is_active: bool
        :param network: Network name filter
        :type network: str
        :param include_private: Include private key information in dictionary
        :type include_private: bool
        :param as_dict: Return keys as dictionary objects
        :type as_dict: bool

        :return list of StoredKey:
        """
        store = await _get_store()

        # Start with all keys for this wallet
        all_keys = store.get_keys(
            wallet_id=self.wallet_id,
            account_id=account_id,
            network_name=network,
            change=change,
            depth=depth,
            used=used,
            is_private=is_private,
        )

        # Apply additional filters
        result = []
        for k in all_keys:
            if name is not None and k.name != name:
                continue
            if key_id is not None and k.id != key_id:
                continue
            if has_balance is True and is_active is True:
                raise WalletError(
                    "Cannot use has_balance and is_active parameter together"
                )
            if has_balance is not None:
                if has_balance and k.balance == 0:
                    continue
                if not has_balance and k.balance != 0:
                    continue
            if is_active and k.balance == 0 and k.used:
                continue
            # Filter by depth range for bip32 with account/change filters
            if account_id is not None and self.scheme == "bip32" and depth is None:
                if k.depth < 3:
                    continue
            if change is not None and self.scheme == "bip32" and depth is None:
                if k.depth <= self.key_depth - 1:
                    continue
            result.append(k)

        # Sort by depth then id
        result.sort(key=lambda k: (k.depth, k.id))

        if as_dict:
            keys2 = []
            private_fields = []
            if not include_private:
                private_fields += ["private", "wif"]
            for key in result:
                kd = {
                    "id": key.id,
                    "wallet_id": key.wallet_id,
                    "parent_id": key.parent_id,
                    "name": key.name,
                    "account_id": key.account_id,
                    "depth": key.depth,
                    "change": key.change,
                    "address_index": key.address_index,
                    "address": key.address,
                    "encoding": key.encoding,
                    "purpose": key.purpose,
                    "is_private": key.is_private,
                    "path": key.path,
                    "key_type": key.key_type,
                    "network_name": key.network_name,
                    "balance": key.balance,
                    "used": key.used,
                    "compressed": key.compressed,
                    "cosigner_id": key.cosigner_id,
                }
                if include_private:
                    kd["private"] = key.private
                    kd["wif"] = key.wif
                if "public" not in private_fields:
                    kd["public"] = key.public
                keys2.append(kd)
            return keys2

        return result

    async def keys_networks(
        self, used: bool | None = None, as_dict: bool = False
    ) -> list[StoredKey]:
        """Get keys of defined networks for this wallet."""
        if self.scheme != "bip32":
            raise WalletError(
                "The 'keys_network' method can only be used with BIP32 type wallets"
            )
        try:
            depth = self.key_path.index("coin_type'")
        except ValueError:
            return []
        if self.multisig and self.cosigner:
            _logger.warning(
                "No network keys available for multisig wallet, use networks() method for list of networks"
            )

        return await self.keys(
            depth=depth, used=used, as_dict=as_dict, eager_load_network=True
        )

    async def keys_accounts(
        self,
        account_id: int | None = None,
        network: str = DEFAULT_NETWORK,
        as_dict: bool = False,
    ) -> list[StoredKey]:
        """Get account key(s) for current wallet."""
        return await self.keys(
            account_id, depth=self.depth_public_master, network=network, as_dict=as_dict
        )

    async def keys_addresses(
        self,
        account_id: int | None = None,
        used: bool | None = None,
        is_active: bool | None = None,
        change: int | None = None,
        network: str | None = None,
        depth: int | None = None,
        as_dict: bool = False,
    ) -> list[StoredKey]:
        """Get address keys of specified account_id for current wallet."""
        if depth is None:
            depth = self.key_depth
        return await self.keys(
            account_id,
            depth=depth,
            used=used,
            change=change,
            is_active=is_active,
            network=network,
            as_dict=as_dict,
        )

    async def keys_address_payment(
        self,
        account_id: int | None = None,
        used: bool | None = None,
        network: str | None = None,
        as_dict: bool = False,
    ) -> list[StoredKey]:
        """Get payment addresses (change=0)."""
        return await self.keys(
            account_id,
            depth=self.key_depth,
            change=0,
            used=used,
            network=network,
            as_dict=as_dict,
        )

    async def keys_address_change(
        self,
        account_id: int | None = None,
        used: bool | None = None,
        network: str | None = None,
        as_dict: bool = False,
    ) -> list[StoredKey]:
        """Get change addresses (change=1)."""
        return await self.keys(
            account_id,
            depth=self.key_depth,
            change=1,
            used=used,
            network=network,
            as_dict=as_dict,
        )

    async def addresslist(
        self,
        account_id: int | None = None,
        used: bool | None = None,
        network: str | None = None,
        change: int | None = None,
        depth: int | None = None,
        key_id: int | None = None,
    ) -> list[str]:
        """Get list of addresses defined in current wallet."""
        addresslist = []
        if depth is None:
            depth = self.key_depth
        elif depth == -1:
            depth = None
        for key in await self.keys(
            account_id=account_id,
            depth=depth,
            used=used,
            network=network,
            change=change,
            key_id=key_id,
            is_active=False,
        ):
            if key.network_name in AUTH_ONLY_NETWORKS:
                continue
            if key.key_type in ("sapling", "sapling_address"):
                continue
            addresslist.append(key.address)
        return addresslist

    async def key(self, term: int | str | StoredKey) -> WalletKey:
        """
        Return single key with given ID or name as WalletKey object.

        :param term: Search term can be key ID, key address, key WIF or key name
        :type term: int, str

        :return WalletKey: Single key as object
        """

        store = await _get_store()
        sk = None

        if isinstance(term, StoredKey):
            sk = term

        if not sk:
            if isinstance(term, int):
                sk = store.get_key(key_id=term)

            if not sk:
                sk = store.get_key(address=str(term))

            if not sk:
                sk = store.get_key(wif=str(term))

            if not sk:
                # Search by name within this wallet
                all_keys = store.get_keys(wallet_id=self.wallet_id)
                for k in all_keys:
                    if k.name == str(term):
                        sk = k
                        break

        if sk:
            if sk.id in self._key_objects:
                cached = self._key_objects[sk.id]
                if is_wallet_key(cached):
                    return cached
            wallet_key = WalletKey(sk)
            self._key_objects.update({sk.id: wallet_key})
            return wallet_key
        raise BKeyError(f"Key '{term}' not found")

    async def account(self, account_id: int) -> WalletKey:
        """
        Returns wallet key of specific BIP44 account.

        :param account_id: ID of account
        :type account_id: int

        :return WalletKey:
        """

        if "account'" not in self.key_path:
            raise WalletError(
                f"Accounts are not supported for this wallet. Account not found in key path {self.key_path}"
            )
        store = await _get_store()
        matching = store.get_keys(
            wallet_id=self.wallet_id,
            account_id=account_id,
            network_name=self.network.name,
            depth=3,
        )
        matching = [k for k in matching if k.purpose == self.purpose]
        if not matching:
            raise WalletError(
                "Account with ID %d not found in this wallet" % account_id
            )
        return await self.key(matching[0].id)

    async def accounts(self, network: str = DEFAULT_NETWORK) -> list[int]:
        """Get list of accounts for this wallet."""
        if self.multisig and self.cosigner:
            if self.cosigner_id is None:
                raise WalletError(
                    "Missing Cosigner ID value for this wallet, cannot fetch account ID"
                )
            accounts = [
                wk.account_id
                for wk in await self.cosigner[self.cosigner_id].keys_accounts(
                    network=network
                )
            ]
        else:
            accounts = [
                wk.account_id for wk in await self.keys_accounts(network=network)
            ]
        if not accounts:
            accounts = [self.default_account_id]
        return list(dict.fromkeys(accounts))

    @overload
    async def networks(self, as_dict: Literal[True]) -> list[dict[str, object]]: ...
    @overload
    async def networks(self, as_dict: Literal[False] = ...) -> list[Network]: ...
    async def networks(
        self, as_dict: bool = False
    ) -> list[Network] | list[dict[str, object]]:
        """Get list of networks used by this wallet."""
        nw_list = [self.network]
        if self.multisig and self.cosigner:
            store = await _get_store()
            all_keys = store.get_keys(
                wallet_id=self.wallet_id,
                depth=self.key_depth,
            )
            nw_names = {k.network_name for k in all_keys}
            for nw_name in nw_names:
                if nw_name in AUTH_ONLY_NETWORKS:
                    continue
                if network_defined(nw_name):
                    nw_list.append(Network(nw_name))
        elif (
            self.main_key is not None
            and hasattr(self.main_key, "key_type")
            and self.main_key.key_type != "single"
        ):
            wks = await self.keys_networks()
            for wk in wks:
                if wk.network_name in AUTH_ONLY_NETWORKS:
                    continue
                if network_defined(wk.network_name):
                    nw_list.append(Network(wk.network_name))

        networks = []
        nw_list = list(dict.fromkeys(nw_list))
        for nw in nw_list:
            if as_dict:
                nw = nw.__dict__
            networks.append(nw)

        return networks

    async def network_list(self, field: str = "name") -> list[str]:
        """Returns flat list of currently used networks."""
        return [getattr(x, field) for x in await self.networks()]

    async def balance_update_from_serviceprovider(
        self, account_id: int | None = None, network: str | None = None
    ) -> int:
        """Update balance from service provider."""
        network, account_id, _ = await self._get_account_defaults(network, account_id)
        balance = await Service(
            network=network, providers=self.providers, cache_uri=self.db_cache_uri
        ).getbalance(await self.addresslist(account_id=account_id, network=network))
        if balance:
            new_balance = {
                "account_id": account_id,
                "network": network,
                "balance": balance,
            }
            old_balance_item = [
                bi
                for bi in self._balances
                if bi["network"] == network and bi["account_id"] == account_id
            ]
            if old_balance_item:
                item_n = self._balances.index(old_balance_item[0])
                self._balances[item_n] = new_balance
            else:
                self._balances.append(new_balance)
        return balance

    @overload
    async def balance(
        self,
        account_id: int | None = None,
        network: str | None = None,
        *,
        as_string: Literal[True],
    ) -> str: ...
    @overload
    async def balance(
        self,
        account_id: int | None = None,
        network: str | None = None,
        as_string: Literal[False] = ...,
    ) -> int: ...
    async def balance(
        self,
        account_id: int | None = None,
        network: str | None = None,
        as_string: bool = False,
    ) -> int | str:
        """Get total of unspent outputs."""
        await self._balance_update(account_id, network)
        network, account_id, _ = await self._get_account_defaults(network, account_id)

        balance = 0
        b_res = [
            b["balance"]
            for b in self._balances
            if b["account_id"] == account_id and b["network"] == network
        ]
        if len(b_res):
            balance = int(b_res[0])
        if as_string:
            return Value.from_satoshi(balance, network=network).format_unit()
        return balance

    async def _balance_update(
        self,
        account_id: int | None = None,
        network: str | None = None,
        key_id: int | None = None,
        min_confirms: int = 0,
    ) -> list[dict[str, str | int]]:
        """Update balance from UTXO's in store."""
        store = await _get_store()

        # Get all transactions for this wallet
        txs = store.get_transactions(
            wallet_id=self.wallet_id,
            account_id=account_id,
            network_name=network,
            min_confirmations=min_confirms if min_confirms else None,
        )

        # Compute per-key balances from unspent outputs
        key_values = []
        for tx in txs:
            if min_confirms and tx.confirmations < min_confirms:
                continue
            for out in tx.outputs:
                if out.spent:
                    continue
                if out.key_id is None:
                    continue
                if key_id is not None and out.key_id != key_id:
                    continue
                k = store.get_key(key_id=out.key_id)
                if k:
                    key_values.append(
                        {
                            "id": out.key_id,
                            "network": tx.network_name,
                            "account_id": tx.account_id,
                            "balance": out.value,
                        }
                    )

        grouper = itemgetter("id", "network", "account_id")
        key_balance_list = []
        for key, grp in groupby(sorted(key_values, key=grouper), grouper):
            nw_acc_dict = dict(zip(["id", "network", "account_id"], key, strict=False))
            nw_acc_dict["balance"] = sum(item["balance"] for item in grp)
            key_balance_list.append(nw_acc_dict)

        grouper = itemgetter("network", "account_id")
        balance_list = []
        for key, grp in groupby(sorted(key_balance_list, key=grouper), grouper):
            nw_acc_dict = dict(zip(["network", "account_id"], key, strict=False))
            nw_acc_dict["balance"] = sum(item["balance"] for item in grp)
            balance_list.append(nw_acc_dict)

        # Add keys with no UTXO's with 0 balance
        utxo_key_ids = {kv["id"] for kv in key_values}
        for skey in await self.keys(
            account_id=account_id, network=network, key_id=key_id
        ):
            if skey.id not in utxo_key_ids:
                key_balance_list.append(
                    {
                        "id": skey.id,
                        "network": network,
                        "account_id": skey.account_id,
                        "balance": 0,
                    }
                )

        if not key_id:
            for bl in balance_list:
                bl_item = [
                    b
                    for b in self._balances
                    if b["network"] == bl["network"]
                    and b["account_id"] == bl["account_id"]
                ]
                if not bl_item:
                    self._balances.append(bl)
                    continue
                lx = self._balances.index(bl_item[0])
                self._balances[lx].update(bl)

        self._balance = sum(
            [b["balance"] for b in balance_list if b["network"] == self.network.name]
        )

        # Update key balances in store
        for kb in key_balance_list:
            if kb["id"] in self._key_objects:
                obj = self._key_objects[kb["id"]]
                if is_wallet_key(obj):
                    obj._balance = int(kb["balance"])
            sk = store.get_key(key_id=kb["id"])
            if sk:
                sk.balance = kb["balance"]
                store._dirty = True

        await _save_store()

        _logger.info("Got balance for %d key(s)" % len(key_balance_list))
        return self._balances

    async def utxos_update(
        self,
        account_id: int | None = None,
        used: bool | None = None,
        networks: list[str] | str | None = None,
        key_id: int | None = None,
        depth: int | None = None,
        change: int | None = None,
        update_balance: bool = True,
        max_utxos: int = MAX_TRANSACTIONS,
    ) -> int:
        """Sync UTXO state from the network. The network is the source of truth."""
        _, account_id, _ = await self._get_account_defaults("", account_id, key_id)

        store = await _get_store()
        if key_id:
            single_key = store.get_key(key_id=key_id)
            if not single_key:
                raise WalletError(f"Key with id {key_id} not found")
            networks = [single_key.network_name]
            account_id = single_key.account_id

        if networks is None:
            networks = await self.network_list()
        elif not isinstance(networks, list):
            networks = [networks]

        count_new = 0
        for network in networks:
            if account_id is None and not self.multisig:
                accounts = await self.accounts(network=network)
            else:
                accounts = [account_id]

            for acct_id in accounts:
                d = depth if depth is not None else self.key_depth
                addresslist = await self.addresslist(
                    account_id=acct_id,
                    used=used,
                    network=network,
                    key_id=key_id,
                    change=change,
                    depth=d,
                )

                srv = Service(
                    network=network,
                    providers=self.providers,
                    cache_uri=self.db_cache_uri,
                )
                network_utxos = await srv.getutxos_multi(
                    addresslist, limit=max_utxos,
                )
                if network_utxos is False:
                    raise WalletError(
                        "No response from any service provider. "
                        f"Errors: {srv.errors}"
                    )

                self.last_updated = datetime.now()

                # Build lookup from network response
                network_set: set[tuple[bytes, int]] = set()
                network_lookup: dict[tuple[bytes, int], ProviderUtxo] = {}
                for u in network_utxos:
                    utxo_key = (bytes.fromhex(u.txid), u.output_n)
                    network_set.add(utxo_key)
                    network_lookup[utxo_key] = u

                # Reconcile stored outputs against network
                matched: set[tuple[bytes, int]] = set()
                stored_txs = store.get_transactions(
                    wallet_id=self.wallet_id,
                    account_id=acct_id,
                    network_name=network,
                )

                for tx in stored_txs:
                    for out in tx.outputs:
                        if out.key_id is None:
                            continue
                        utxo_key = (tx.txid, out.output_n)
                        if utxo_key in network_set:
                            out.spent = False
                            net_u = network_lookup[utxo_key]
                            tx.confirmations = net_u.confirmations
                            tx.status = "confirmed" if tx.confirmations else "unconfirmed"
                            store._dirty = True
                            matched.add(utxo_key)
                        elif not out.spent:
                            out.spent = True
                            store._dirty = True

                # Create stubs for network UTXOs not yet in store
                default_script_type = (
                    script_type_default(
                        self.witness_type,
                        multisig=self.multisig,
                        locking_script=True,
                    )
                    or "p2pkh"
                )

                for utxo_key in network_set - matched:
                    u = network_lookup[utxo_key]
                    skey = store.get_key(address=u.address)
                    if not skey or skey.wallet_id != self.wallet_id:
                        continue

                    skey.used = True
                    status = "confirmed" if u.confirmations else "unconfirmed"

                    tx_record = store.get_transaction(
                        txid=utxo_key[0], wallet_id=self.wallet_id,
                    )
                    if tx_record is None:
                        tx_record = StoredTransaction(
                            id=0,
                            wallet_id=self.wallet_id,
                            txid=utxo_key[0],
                            version=4 if network == "flux" else 1,
                            status=status,
                            is_complete=False,
                            block_height=u.block_height,
                            account_id=acct_id,
                            confirmations=u.confirmations,
                            network_name=network,
                        )
                        store.add_transaction(tx_record)

                    tx_record.outputs.append(StoredTxOutput(
                        output_n=u.output_n,
                        value=u.value,
                        key_id=skey.id,
                        address=u.address,
                        script=bytes.fromhex(u.script) if u.script else b"",
                        script_type=default_script_type,
                        spent=False,
                    ))
                    store._dirty = True
                    count_new += 1

                _logger.info(
                    f"UTXO sync: {len(network_set)} from network, "
                    f"{len(matched)} matched, {count_new} new"
                )

                if update_balance:
                    await self._balance_update(
                        account_id=acct_id,
                        network=network,
                        key_id=key_id,
                        min_confirms=0,
                    )

        await _save_store()
        return count_new

    async def utxos(
        self,
        account_id: int | None = None,
        network: str | None = None,
        min_confirms: int = 0,
        key_id: int | list[int] | None = None,
    ) -> list[Utxo]:
        """Get UTXO's from store."""
        first_key_id: int | None = (
            key_id
            if isinstance(key_id, int)
            else (key_id[0] if isinstance(key_id, list) and key_id else None)
        )
        network, account_id, _ = await self._get_account_defaults(
            network, account_id, first_key_id
        )

        store = await _get_store()
        txs = store.get_transactions(
            wallet_id=self.wallet_id,
            account_id=account_id,
            network_name=network,
            min_confirmations=min_confirms if min_confirms else None,
        )

        res = []
        for tx in txs:
            if min_confirms and tx.confirmations < min_confirms:
                continue
            for out in tx.outputs:
                if out.spent:
                    continue
                if out.key_id is None:
                    continue
                if (
                    isinstance(key_id, int)
                    and out.key_id != key_id
                    or isinstance(key_id, list)
                    and out.key_id not in key_id
                ):
                    continue

                k = store.get_key(key_id=out.key_id)
                if not k:
                    continue

                res.append(Utxo(
                    key_id=out.key_id,
                    output_n=out.output_n,
                    value=out.value,
                    spent=out.spent,
                    script=out.script,
                    script_type=out.script_type,
                    address=k.address,
                    confirmations=int(tx.confirmations),
                    txid=tx.txid.hex(),
                    network_name=tx.network_name,
                    transaction_id=tx.id,
                ))

        res.sort(key=lambda x: x.confirmations, reverse=True)
        return res

    async def utxo_add(
        self,
        address: str,
        value: int,
        txid: str | bytes | int,
        output_n: int,
        confirmations: int = 1,
        script: str = "",
    ) -> None:
        """Add a single UTXO to the wallet store without affecting existing UTXOs."""
        if isinstance(txid, bytes):
            txid_bytes = txid
        elif isinstance(txid, int):
            txid_bytes = bytes.fromhex(format(txid, "064x"))
        else:
            txid_bytes = bytes.fromhex(txid)

        store = await _get_store()
        skey = store.get_key(address=address)
        if not skey or skey.wallet_id != self.wallet_id:
            raise WalletError(f"Key with address {address} not found in this wallet")

        skey.used = True
        status = "confirmed" if confirmations else "unconfirmed"

        tx_record = store.get_transaction(txid=txid_bytes, wallet_id=self.wallet_id)
        if tx_record is None:
            tx_record = StoredTransaction(
                id=0,
                wallet_id=self.wallet_id,
                txid=txid_bytes,
                version=4,
                status=status,
                is_complete=False,
                confirmations=confirmations,
                network_name=self.network.name,
                account_id=skey.account_id,
            )
            store.add_transaction(tx_record)

        script_type = (
            script_type_default(
                self.witness_type, multisig=self.multisig, locking_script=True,
            )
            or "p2pkh"
        )
        tx_record.outputs.append(StoredTxOutput(
            output_n=output_n,
            value=value,
            key_id=skey.id,
            address=address,
            script=bytes.fromhex(script) if script else b"",
            script_type=script_type,
            spent=False,
        ))
        store._dirty = True
        await _save_store()

    async def utxo_last(self, address: str) -> str:
        """Get transaction ID for latest utxo for given address."""
        store = await _get_store()
        txs = store.get_transactions(wallet_id=self.wallet_id)

        best = None
        for tx in txs:
            for out in tx.outputs:
                if out.spent:
                    continue
                k = store.get_key(key_id=out.key_id) if out.key_id else None
                if k and k.address == address:
                    if best is None or tx.confirmations < best[1]:
                        best = (tx.txid.hex(), tx.confirmations)

        return "" if best is None else best[0]

    async def transactions_update_confirmations(self) -> None:
        """Update number of confirmations and status for transactions in store."""
        network = self.network.name

        srv = Service(
            network=network,
            providers=self.providers,
            cache_uri=self.db_cache_uri,
        )
        blockcount = await srv.blockcount()
        store = await _get_store()
        txs = store.get_transactions(
            wallet_id=self.wallet_id,
            network_name=network,
        )

        for tx in txs:
            if tx.block_height and tx.block_height > 0:
                tx.confirmations = blockcount - tx.block_height
                store._dirty = True

        await _save_store()

    async def transactions_update_by_txids(self, txids: list[bytes] | bytes) -> None:
        """Update transactions with provided transaction IDs."""
        if not isinstance(txids, list):
            txids = [txids]

        srv = Service(
            network=self.network.name,
            providers=self.providers,
            cache_uri=self.db_cache_uri,
        )
        txids_hexstrings = [to_hexstring(x) for x in txids]
        txs = await srv.get_transactions(txids_hexstrings)

        utxo_set = set()
        for t in txs:
            wt = await WalletTransaction.create(self, t)
            await wt.store()

            utxos = [(ti.prev_txid.hex(), ti.output_n_int) for ti in wt.tx.inputs]
            utxo_set.update(utxos)

        store = await _get_store()
        for utxo in list(utxo_set):
            tx = store.get_transaction(txid=bytes.fromhex(utxo[0]))
            if tx:
                for out in tx.outputs:
                    if out.output_n == utxo[1] and not out.spent:
                        out.spent = True
                        store._dirty = True

        await _save_store()

    async def create_and_store_wallet_tx(
        self, tx: TransactionMixin, addresslist: list[str]
    ) -> set[tuple[str, int]]:
        wt = WalletTransaction(self, tx, addresslist=addresslist)
        await wt.store()

        return {(ti.prev_txid.hex(), ti.output_n_int) for ti in wt.tx.inputs}

    async def update_input_output_key_ids(
        self,
        account_id: int | None = None,
        network: str | None = None,
        *,
        tx_ids: list[int] | None = None,
    ) -> None:
        store = await _get_store()

        if tx_ids:
            txs = [
                store.transactions[tid] for tid in tx_ids if tid in store.transactions
            ]
        else:
            txs = store.get_transactions(
                wallet_id=self.wallet_id,
                account_id=account_id,
                network_name=network,
            )

        for tx in txs:
            for inp in tx.inputs:
                k = store.get_key(address=inp.address)
                if k and k.wallet_id == self.wallet_id:
                    inp.key_id = k.id
                    k.used = True
                    store._dirty = True

            for out in tx.outputs:
                k = store.get_key(address=out.address)
                if k and k.wallet_id == self.wallet_id:
                    out.key_id = k.id
                    k.used = True
                    store._dirty = True

        await _save_store()

    async def store_transactions(
        self, txs: list[WalletTransaction]
    ) -> tuple[set[tuple[str, int]], set[int]]:
        utxo_set = set()
        tx_ids = set()

        store = await _get_store()

        for wt in txs:
            version = 4 if wt.tx.network.name == "flux" else 1

            # Check if already exists
            existing = store.get_transaction(
                txid=bytes.fromhex(wt.tx.txid),
                wallet_id=self.wallet_id,
            )
            if existing:
                continue

            new_tx = StoredTransaction(
                id=0,
                wallet_id=self.wallet_id,
                version=version,
                txid=bytes.fromhex(wt.tx.txid),
                block_height=wt.tx.block_height,
                size=wt.tx.size or 0,
                confirmations=wt.tx.confirmations or 0,
                date=wt.tx.date if wt.tx.date else datetime.now(),
                fee=wt.tx.fee or 0,
                status=wt.status,
                input_total=wt.tx.input_total,
                output_total=wt.tx.output_total,
                network_name=wt.tx.network.name,
                raw=wt.tx.rawtx,
                verified=wt.tx.verified,
                account_id=wt.account_id,
                coinbase=wt.tx.coinbase,
                expiry_height=wt.tx.expiry_height,
            )

            for ti in wt.tx.inputs:
                witnesses = int_to_varbyteint(len(ti.witnesses)) + b"".join(
                    [bytes(varstr(w)) for w in ti.witnesses]
                )

                new_tx.inputs.append(
                    StoredTxInput(
                        index_n=ti.index_n,
                        output_n=ti.output_n_int,
                        key_id=None,
                        value=ti.value,
                        prev_txid=ti.prev_txid,
                        double_spend=ti.double_spend,
                        script=ti.unlocking_script,
                        script_type=ti.script_type or "",
                        witness_type=ti.witness_type or "",
                        sequence=ti.sequence,
                        address=ti.address,
                        witnesses=witnesses,
                    )
                )

            for to in wt.tx.outputs:
                new_tx.outputs.append(
                    StoredTxOutput(
                        output_n=to.output_n,
                        key_id=None,
                        address=to.address,
                        value=to.value,
                        spent=to.spent,
                        script=to.lock_script,
                        script_type=to.script_type or "",
                    )
                )

            txidn = store.add_transaction(new_tx)
            tx_ids.add(txidn)

            for ti in wt.tx.inputs:
                utxo_set.add((ti.prev_txid.hex(), ti.output_n_int))

        await _save_store()
        return (utxo_set, tx_ids)

    async def transactions_update(
        self,
        account_id: int | None = None,
        used: bool | None = None,
        network: str | None = None,
        key_id: int | None = None,
        depth: int | None = None,
        change: int | None = None,
        limit: int = MAX_TRANSACTIONS,
        update_confirmations: bool = True,
    ) -> set[int]:
        """Update wallet transactions from service providers."""

        network, account_id, _ = await self._get_account_defaults(
            network, account_id, key_id
        )

        if depth is None:
            depth = self.key_depth

        if update_confirmations:
            await self.transactions_update_confirmations()

        srv = Service(
            network=network,
            providers=self.providers,
            cache_uri=self.db_cache_uri,
        )

        addresslist = await self.addresslist(
            account_id=account_id,
            used=used,
            network=network,
            key_id=key_id,
            change=change,
            depth=depth,
        )

        self.last_updated = datetime.now()

        new_txids = set()

        store = await _get_store()

        for address in addresslist:
            tx_count = 0

            last_tx_index = int(await self.transaction_last(address, by_index=True))
            tx_generator = srv.get_transactions_by_address(
                address,
                limit=limit,
                after_tx_index=last_tx_index,
            )

            utxo_set = set()

            async for txs in tx_generator:
                tx_count += len(txs)

                wallet_txs = []
                for tx in txs:
                    if self.processed_txids is None:
                        self.processed_txids = set()
                    if tx.txid not in self.processed_txids:
                        self.processed_txids.add(tx.txid)

                        if is_transaction_mixin(tx):
                            wallet_txs.append(
                                WalletTransaction(self, tx, addresslist=addresslist)
                            )

                utxos, tx_ids = await self.store_transactions(wallet_txs)
                utxo_set.update(utxos)
                new_txids.update(tx_ids)

            for utxo in utxo_set:
                existing_tx = store.get_transaction(
                    txid=bytes.fromhex(utxo[0]), wallet_id=self.wallet_id
                )
                if existing_tx:
                    for out in existing_tx.outputs:
                        if out.output_n == utxo[1] and not out.spent:
                            out.spent = True
                            store._dirty = True

            if tx_count:
                sk = store.get_key(address=address)
                if sk and sk.wallet_id == self.wallet_id:
                    sk.latest_tx_index = tx_count + last_tx_index
                    store._dirty = True

            await _save_store()

        return new_txids

    @overload
    async def transaction_last(self, address: str, by_index: Literal[True]) -> int: ...
    @overload
    async def transaction_last(
        self, address: str, by_index: Literal[False] = ...
    ) -> str: ...
    async def transaction_last(self, address: str, by_index: bool = False) -> str | int:
        """Get transaction ID or index for latest transaction for given address."""
        store = await _get_store()
        sk = store.get_key(address=address)
        if not sk or sk.wallet_id != self.wallet_id:
            return 0 if by_index else ""

        if by_index:
            return sk.latest_tx_index if sk.latest_tx_index else 0
        return "" if not sk.latest_txid else sk.latest_txid.hex()

    @overload
    async def transactions(
        self,
        account_id: int | None = None,
        network: str | None = None,
        include_new: bool = False,
        key_id: int | None = None,
        *,
        as_dict: Literal[True],
    ) -> list[dict[str, object]]: ...
    @overload
    async def transactions(
        self,
        account_id: int | None = None,
        network: str | None = None,
        include_new: bool = False,
        key_id: int | None = None,
        *,
        as_dict: Literal[False] = ...,
    ) -> list[WalletTransaction[FluxTransaction]]: ...
    async def transactions(
        self,
        account_id: int | None = None,
        network: str | None = None,
        include_new: bool = False,
        key_id: int | None = None,
        as_dict: bool = False,
    ) -> list[WalletTransaction[FluxTransaction]] | list[dict[str, object]]:
        """Get all known transactions for this wallet."""

        network, account_id, _ = await self._get_account_defaults(
            network, account_id, key_id
        )

        store = await _get_store()
        all_txs = store.get_transactions(
            wallet_id=self.wallet_id,
            account_id=account_id,
            network_name=network,
        )

        if not include_new:
            all_txs = [t for t in all_txs if t.status in ("confirmed", "unconfirmed")]

        # Build combined list of inputs and outputs that belong to wallet keys
        txs = []
        for tx in all_txs:
            for inp in tx.inputs:
                if inp.key_id is None:
                    continue
                k = store.get_key(key_id=inp.key_id)
                if not k or k.wallet_id != self.wallet_id:
                    continue
                if key_id is not None and inp.key_id != key_id:
                    continue
                txs.append(("input", inp, tx))

            for out in tx.outputs:
                if out.key_id is None:
                    continue
                k = store.get_key(key_id=out.key_id)
                if not k or k.wallet_id != self.wallet_id:
                    continue
                if key_id is not None and out.key_id != key_id:
                    continue
                txs.append(("output", out, tx))

        # Sort by confirmations (ascending = most confirmed first when reversed),
        # then by tx.id descending, then by txid
        txs.sort(
            key=lambda k: (k[2].confirmations, pow(10, 20) - k[2].id, k[2].txid),
            reverse=True,
        )

        res = []
        txids = []
        for kind, item, tx in txs:
            txid = tx.txid.hex()
            if as_dict:
                if kind == "input":
                    u = {
                        "index_n": item.index_n,
                        "key_id": item.key_id,
                        "address": item.address,
                        "value": -item.value,
                        "prev_txid": item.prev_txid,
                        "output_n": item.output_n,
                        "script": item.script,
                        "script_type": item.script_type,
                        "is_output": True,
                        "block_height": tx.block_height,
                        "date": tx.date,
                    }
                else:
                    u = {
                        "key_id": item.key_id,
                        "address": item.address,
                        "value": item.value,
                        "output_n": item.output_n,
                        "script": item.script,
                        "script_type": item.script_type,
                        "spent": item.spent,
                        "is_output": False,
                        "block_height": tx.block_height,
                        "date": tx.date,
                    }
                u["confirmations"] = (
                    None if tx.confirmations is None else int(tx.confirmations)
                )
                u["txid"] = txid
                u["network_name"] = tx.network_name
                u["status"] = tx.status
                u["transaction_id"] = tx.id
            else:
                if txid in txids:
                    continue
                txids.append(txid)
                u = await self.transaction(txid)
            res.append(u)

        return res

    async def transactions_full(
        self,
        network: str | None = None,
        include_new: bool = False,
        limit: int = 0,
        offset: int = 0,
    ) -> list[WalletTransaction]:
        """Get all transactions of this wallet as WalletTransaction objects."""
        network, _, _ = await self._get_account_defaults(network)
        addresslist = await self.addresslist()

        store = await _get_store()
        all_txs = store.get_transactions(
            wallet_id=self.wallet_id,
            network_name=network,
        )

        if not include_new:
            all_txs = [t for t in all_txs if t.status in ("confirmed", "unconfirmed")]

        # Sort by date descending
        all_txs.sort(key=lambda t: t.date if t.date else datetime.min, reverse=True)

        if offset:
            all_txs = all_txs[offset:]
        if limit:
            all_txs = all_txs[:limit]

        sem = asyncio.Semaphore(5)

        async def _fetch(txid_hex: str) -> WalletTransaction | None:
            async with sem:
                return await self.transaction(txid_hex, addresslist)

        tasks = [_fetch(tx.txid.hex()) for tx in all_txs]
        results = await asyncio.gather(*tasks)
        return [t for t in results if t is not None]

    async def transactions_export(
        self,
        account_id: int | None = None,
        network: str | None = None,
        include_new: bool = False,
        key_id: int | None = None,
        skip_change: bool = True,
    ) -> list[tuple[object, ...]]:
        """Export wallet transactions as list of tuples."""
        txs_tuples = []
        cumulative_value = 0
        for t in await self.transactions(account_id, network, include_new, key_id):
            if not isinstance(t, WalletTransaction):
                continue
            te = await t.export(skip_change=skip_change)

            if t.outgoing_tx:
                tx_obj = t.tx
                tx_fee = tx_obj.fee if isinstance(tx_obj, TransactionMixin) else 0
                cumulative_value -= tx_fee or 0

            for tei in te:
                addr_list_in = tei[3] if isinstance(tei[3], list) else [tei[3]]
                addr_list_out = tei[4] if isinstance(tei[4], list) else [tei[4]]
                cumulative_value += tei[5]
                txs_tuples.append(
                    (
                        tei[0],
                        tei[1],
                        tei[2],
                        addr_list_in,
                        addr_list_out,
                        tei[5],
                        cumulative_value,
                        tei[6],
                    )
                )
        return txs_tuples

    async def transaction(
        self, txid: str, addresslist: list[str] | None = None
    ) -> WalletTransaction | None:
        """Get WalletTransaction object for given transaction ID."""
        return await WalletTransaction.from_txid(self, txid, addresslist)

    async def transaction_spent(self, txid: str, output_n: int | bytes) -> str | None:
        """Check if transaction output is spent, return spending txid."""
        txid_bytes = to_bytes(txid)

        if isinstance(output_n, bytes):
            output_n = int.from_bytes(output_n, "big")

        store = await _get_store()
        txs = store.get_transactions(wallet_id=self.wallet_id)
        for tx in txs:
            for inp in tx.inputs:
                if inp.prev_txid == txid_bytes and inp.output_n == output_n:
                    return tx.txid.hex()
        return None

    async def _objects_by_key_id(
        self, key_id: int
    ) -> tuple[list[HDKey | Key | bytes | str], StoredKey]:
        store = await _get_store()
        key = store.get_key(key_id=key_id)

        if not key:
            raise WalletError(f"Key '{key_id}' not found in this wallet")
        inp_keys: list[HDKey | Key | bytes | str] = []
        if key.key_type == "multisig":
            for child_id, _child_order in key.multisig_children:
                child_key = store.get_key(key_id=child_id)
                if child_key and child_key.wif:
                    inp_keys.append(
                        HDKey.from_wif(child_key.wif, network=child_key.network_name)
                    )
        elif key.key_type in ["bip32", "single"]:
            if not key.wif:
                raise WalletError("WIF of key is empty cannot create HDKey")
            inp_keys = [HDKey.from_wif(key.wif, network=key.network_name)]
        else:
            raise WalletError(f"Input key type {key.key_type} not supported")
        return inp_keys, key

    async def select_inputs(
        self,
        amount: int,
        variance: int | None = None,
        input_key_id: int | list[int] | None = None,
        account_id: int | None = None,
        network: str | None = None,
        min_confirms: int = 1,
        max_utxos: int | None = None,
        return_input_obj: bool = True,
        skip_dust_amounts: bool = True,
    ) -> list[Input] | list[StoredTxOutput]:
        """Select available UTXO's which can be used as inputs for a transaction."""

        network, account_id, _ = await self._get_account_defaults(network, account_id)
        dust_amount = Network(network).dust_amount

        if variance is None:
            variance = dust_amount

        store = await _get_store()
        txs = store.get_transactions(
            wallet_id=self.wallet_id,
            account_id=account_id,
            network_name=network,
            min_confirmations=min_confirms,
        )

        utxos = []
        for tx in txs:
            for out in tx.outputs:
                if out.spent:
                    continue
                if out.key_id is None:
                    continue
                k = store.get_key(key_id=out.key_id)
                if not k or not k.public or k.public == b"":
                    continue
                if input_key_id and (
                    isinstance(input_key_id, int)
                    and k.id != input_key_id
                    or isinstance(input_key_id, list)
                    and k.id not in input_key_id
                ):
                    continue
                if skip_dust_amounts and out.value <= dust_amount:
                    continue
                utxos.append((tx, out, k))

        # Sort by confirmations descending
        utxos.sort(key=lambda x: x[0].confirmations, reverse=True)

        if not utxos:
            raise WalletError(
                "Create transaction: No unspent transaction outputs found or no key available for UTXO's"
            )

        # Try to find one utxo with exact amount
        selected_utxos = []
        for tx, out, k in utxos:
            if amount <= out.value <= amount + variance:
                selected_utxos = [(tx, out, k)]
                break

        if not selected_utxos:
            # Try to find one utxo with higher amount
            higher = [(tx, out, k) for tx, out, k in utxos if out.value >= amount]
            if higher:
                higher.sort(key=lambda x: x[1].value)
                selected_utxos = [higher[0]]
            elif max_utxos and max_utxos <= 1:
                _logger.info(
                    "No single UTXO found with requested amount, use higher 'max_utxo' setting to use "
                    "multiple UTXO's"
                )
                return []

        # Otherwise compose of 2 or more lesser outputs
        if not selected_utxos:
            lessers = [(tx, out, k) for tx, out, k in utxos if out.value < amount]
            lessers.sort(key=lambda x: x[1].value, reverse=True)

            total_amount = 0
            selected_utxos = []
            for item in lessers[:max_utxos]:
                if total_amount < amount:
                    selected_utxos.append(item)
                    total_amount += item[1].value
            if total_amount < amount:
                return []

        if not return_input_obj:
            return [out for _, out, _ in selected_utxos]
        inputs = []
        for tx, utxo_out, _utxo_key in selected_utxos:
            inp_keys, key = await self._objects_by_key_id(utxo_out.key_id)
            multisig = not len(inp_keys) < 2
            script_type = get_unlocking_script_type(
                utxo_out.script_type, multisig=multisig
            )
            inputs.append(
                Input(
                    tx.txid,
                    utxo_out.output_n,
                    keys=inp_keys,
                    script_type=script_type,
                    sigs_required=self.multisig_n_required,
                    sort=self.sort_keys,
                    address=key.address,
                    compressed=key.compressed,
                    value=utxo_out.value,
                    network=key.network_name,
                )
            )
        return inputs

    async def transaction_create(
        self,
        output_arr: list[Output]
        | list[tuple[str, int]]
        | list[tuple[str | Address | HDKey | WalletKey, int]],
        input_arr: list[Input] | list[tuple[str, int, int, int]] | None = None,
        input_key_id: int | list[int] | None = None,
        account_id: int | None = None,
        network: str | None = None,
        fee: int | str | None = None,
        min_confirms: int = 1,
        max_utxos: int | None = None,
        locktime: int = 0,
        number_of_change_outputs: int = 1,
        random_output_order: bool = True,
        message: str = "",
    ) -> WalletTransaction:
        """Create new transaction with specified outputs."""

        if not isinstance(output_arr, list):
            raise WalletError(
                "Output array must be a list of tuples with address and amount. "
                "Use 'send_to' method to send to one address"
            )
        if not network and output_arr:
            if isinstance(output_arr[0], Output):
                network = output_arr[0].network.name
            elif isinstance(output_arr[0][1], str):
                network = Value(output_arr[0][1]).network.name
        network, account_id, _ = await self._get_account_defaults(network, account_id)

        if input_arr and max_utxos and len(input_arr) > max_utxos:
            raise WalletError(
                "Input array contains %d UTXO's but max_utxos=%d parameter specified"
                % (len(input_arr), max_utxos)
            )

        srv = Service(
            network=network,
            providers=self.providers,
            cache_uri=self.db_cache_uri,
        )
        expiry_height = await srv.blockcount() + 21

        amount_total_output = 0

        tx = FluxTransaction(
            network=network,
            locktime=locktime,
            expiry_height=expiry_height,
        )

        for o in output_arr:
            if isinstance(o, Output):
                tx.outputs.append(o)
                amount_total_output += o.value
            else:
                value = value_to_satoshi(o[1], network=tx.network)
                amount_total_output += value
                addr = o[0]
                if isinstance(addr, WalletKey):
                    addr = addr.address
                tx.add_output(
                    value, str(addr) if not isinstance(addr, Address) else addr
                )

        tx.fee_per_kb = None
        if isinstance(fee, int):
            fee_estimate = fee
        else:
            n_blocks = 3
            priority = ""
            if isinstance(fee, str):
                priority = fee
            tx.fee_per_kb = await srv.estimatefee(blocks=n_blocks, priority=priority)
            if not input_arr:
                fee_estimate = (
                    tx.estimate_size(number_of_change_outputs=number_of_change_outputs)
                    * tx.fee_per_kb
                ) // 1000
            else:
                fee_estimate = 0
            if isinstance(fee, str):
                fee = fee_estimate

        # Add inputs
        sequence = 0xFFFFFFFF
        if 0 < tx.locktime < 0xFFFFFFFF:
            sequence = 0xFFFFFFFE
        amount_total_input = 0

        if input_arr is None:
            selected_raw = await self.select_inputs(
                amount_total_output + fee_estimate,
                tx.network.dust_amount,
                input_key_id,
                account_id,
                network,
                min_confirms,
                max_utxos,
                False,
            )

            if not selected_raw:
                raise WalletError("Not enough unspent transaction outputs found")
            selected_utxos: list[StoredTxOutput] = [
                u for u in selected_raw if isinstance(u, StoredTxOutput)
            ]

            store = await _get_store()
            for utxo in selected_utxos:
                amount_total_input += utxo.value
                if utxo.key_id is None:
                    raise WalletError("UTXO has no key_id")
                inp_keys, key = await self._objects_by_key_id(utxo.key_id)
                multisig = (
                    not (isinstance(inp_keys, list) and len(inp_keys) < 2)
                )

                # Need to find parent tx to get txid
                parent_tx = None
                for _tid, stx in store.transactions.items():
                    for out in stx.outputs:
                        if out is utxo:
                            parent_tx = stx
                            break
                    if parent_tx:
                        break

                if not parent_tx:
                    raise WalletError("Cannot find parent transaction for UTXO")

                unlock_script_type = get_unlocking_script_type(
                    utxo.script_type or "", self.witness_type, multisig=multisig
                )

                tx.add_input(
                    parent_tx.txid,
                    utxo.output_n,
                    keys=inp_keys,
                    script_type=unlock_script_type,
                    sigs_required=self.multisig_n_required,
                    sort=self.sort_keys,
                    compressed=key.compressed,
                    value=utxo.value,
                    address=key.address,
                    sequence=sequence,
                    key_path=key.path,
                    witness_type=self.witness_type,
                )
        else:
            for inp in input_arr:
                locktime_cltv = None
                locktime_csv = None
                unlocking_script_unsigned = None
                unlocking_script_type = ""
                if isinstance(inp, Input):
                    prev_txid = inp.prev_txid
                    output_n = inp.output_n
                    key_id = None
                    value = inp.value
                    signatures: list[Signature | bytes | str] | None = (
                        list(inp.signatures) if inp.signatures else None
                    )
                    unlocking_script = inp.unlocking_script
                    unlocking_script_unsigned = inp.unlocking_script_unsigned
                    unlocking_script_type = inp.script_type
                    address = inp.address
                    sequence = inp.sequence
                    locktime_cltv = inp.locktime_cltv
                    locktime_csv = inp.locktime_csv
                else:
                    prev_txid = inp[0]
                    output_n = inp[1]
                    key_id = None if len(inp) <= 2 else inp[2]
                    value = 0 if len(inp) <= 3 else inp[3]
                    signatures = None if len(inp) <= 4 else inp[4]
                    unlocking_script = b"" if len(inp) <= 5 else inp[5]
                    address = "" if len(inp) <= 6 else inp[6]
                # Get key_ids, value from store if not specified
                if not (key_id and value):
                    if not isinstance(output_n, int):
                        output_n = int.from_bytes(output_n, "big")

                    store = await _get_store()
                    inp_utxo = None
                    inp_utxo_tx = store.get_transaction(
                        txid=to_bytes(prev_txid), wallet_id=self.wallet_id
                    )
                    if inp_utxo_tx:
                        for out in inp_utxo_tx.outputs:
                            if out.output_n == output_n:
                                inp_utxo = out
                                break

                    if inp_utxo:
                        key_id = inp_utxo.key_id
                        value = inp_utxo.value
                        utxo_key = store.get_key(key_id=key_id) if key_id else None
                        address = utxo_key.address if utxo_key else ""
                        unlocking_script_type = get_unlocking_script_type(
                            inp_utxo.script_type, multisig=self.multisig
                        )
                    else:
                        _logger.info(
                            f"UTXO {to_hexstring(prev_txid)} not found in this wallet. Please update UTXO's if this is not an "
                            "offline wallet"
                        )
                        sk = store.get_key(address=address)
                        if sk and sk.wallet_id == self.wallet_id:
                            key_id = sk.id
                        else:
                            key_id = None

                        if not key_id:
                            raise WalletError(
                                f"UTXO {to_hexstring(prev_txid)} and key with address {address} not found in this wallet"
                            )
                        if not value:
                            raise WalletError(
                                f"Input value is zero for address {address}. Import or update UTXO's first "
                                "or import transaction as dictionary"
                            )

                amount_total_input += value
                if key_id is None:
                    raise WalletError("Cannot find key for input UTXO")
                inp_keys, key = await self._objects_by_key_id(key_id)

                tx.add_input(
                    prev_txid,
                    output_n,
                    keys=inp_keys,
                    script_type=unlocking_script_type,
                    sigs_required=self.multisig_n_required,
                    sort=self.sort_keys,
                    compressed=key.compressed,
                    value=value,
                    signatures=signatures,
                    unlocking_script=unlocking_script,
                    address=address,
                    unlocking_script_unsigned=unlocking_script_unsigned,
                    sequence=sequence,
                    locktime_cltv=locktime_cltv,
                    locktime_csv=locktime_csv,
                    witness_type=self.witness_type,
                    key_path=key.path,
                )
        # Calculate fees
        tx.fee = fee
        fee_per_output = None
        tx.size = tx.estimate_size(number_of_change_outputs=number_of_change_outputs)
        if fee is None:
            if not input_arr:
                if not tx.fee_per_kb:
                    tx.fee_per_kb = await srv.estimatefee()
                if tx.fee_per_kb < tx.network.fee_min:
                    tx.fee_per_kb = tx.network.fee_min
                tx.fee = (tx.size * tx.fee_per_kb) // 1000
                fee_per_output = (50 * tx.fee_per_kb) // 1000
            else:
                if amount_total_output and amount_total_input:
                    fee = False
                else:
                    tx.fee = 0

        if fee is False:
            tx.change = 0
            tx.fee = int(amount_total_input - amount_total_output)
        else:
            tx.change = int(amount_total_input - (amount_total_output + (tx.fee or 0)))

        if (
            fee_per_output and tx.change < fee_per_output
        ) or tx.change <= tx.network.dust_amount:
            tx.fee = (tx.fee or 0) + tx.change
            tx.change = 0
        if tx.change < 0:
            raise WalletError(
                "Total amount of outputs is greater then total amount of inputs"
            )
        if (
            amount_total_input
            and tx.fee is not None
            and tx.fee > amount_total_input // 2
        ):
            raise WalletError(
                "Fee (%d) exceeds 50%% of total inputs (%d). "
                "This is likely an error." % (tx.fee, amount_total_input)
            )
        if tx.change:
            min_output_value = tx.network.dust_amount * 2 + tx.network.fee_min * 4
            if tx.fee and tx.size:
                if not tx.fee_per_kb:
                    tx.fee_per_kb = ((tx.fee or 0) * 1000) // (tx.vsize or 1)
                min_output_value = (
                    tx.fee_per_kb + tx.network.fee_min * 4 + tx.network.dust_amount
                )

            if number_of_change_outputs == 0:
                if (
                    tx.change < amount_total_output / 10
                    or tx.change < min_output_value * 8
                ):
                    number_of_change_outputs = 1
                elif tx.change / 10 > amount_total_output:
                    number_of_change_outputs = secrets.SystemRandom().randint(2, 5)
                else:
                    number_of_change_outputs = secrets.SystemRandom().randint(1, 3)
                    if number_of_change_outputs == 3:
                        number_of_change_outputs = secrets.SystemRandom().randint(3, 4)
                tx.size = tx.estimate_size(
                    number_of_change_outputs=number_of_change_outputs
                )

            average_change = tx.change // number_of_change_outputs
            if number_of_change_outputs > 1 and average_change < min_output_value:
                raise WalletError(
                    "Not enough funds to create multiple change outputs. Try less change outputs "
                    "or lower fees"
                )

            if self.scheme == "single":
                change_keys = [
                    await self.get_key(
                        account_id=account_id, network=network, key_type=KeyType.CHANGE
                    )
                ]
            else:
                change_keys = await self.get_keys(
                    account_id=account_id,
                    network=network,
                    key_type=KeyType.CHANGE,
                    number_of_keys=number_of_change_outputs,
                )

            if number_of_change_outputs > 1:
                rand_prop = tx.change - number_of_change_outputs * min_output_value
                raw = [
                    secrets.SystemRandom().random()
                    for _ in range(number_of_change_outputs)
                ]
                total = sum(raw)
                proportions = [r / total for r in raw]
                change_amounts = [
                    int(p * rand_prop + min_output_value) for p in proportions
                ]
                diffs = tx.change - sum(change_amounts)
                for idx, co in enumerate(change_amounts):
                    if co - diffs > min_output_value:
                        change_amounts[idx] += change_amounts.index(co) + diffs
                        break
            else:
                change_amounts = [tx.change]

            for idx, ck in enumerate(change_keys):
                on = tx.add_output(
                    change_amounts[idx], ck.address, encoding=self.encoding
                )
                tx.outputs[on].key_id = ck.key_id

        if random_output_order:
            tx.shuffle()

        if message:
            lock_script = b"j" + varstr(bytes(message, encoding="utf-8"))
            tx.add_output(0, lock_script=lock_script)

        tx.input_total = sum([i.value for i in tx.inputs])
        tx.output_total = sum([o.value for o in tx.outputs])
        if tx.input_total != (tx.fee or 0) + tx.output_total:
            raise WalletError(
                "Sum of inputs values is not equal to sum of outputs values plus fees"
            )

        tx.txid = tx.signature_hash()[::-1].hex()
        if not tx.fee_per_kb:
            tx.fee_per_kb = ((tx.fee or 0) * 1000) // (tx.vsize or 1)
        if tx.fee_per_kb < tx.network.fee_min:
            raise WalletError(
                "Fee per kB of %d is lower then minimal network fee of %d"
                % (tx.fee_per_kb, tx.network.fee_min)
            )
        if tx.fee_per_kb > tx.network.fee_max:
            raise WalletError(
                "Fee per kB of %d is higher then maximum network fee of %d"
                % (tx.fee_per_kb, tx.network.fee_max)
            )

        return await WalletTransaction.create(self, tx, account_id=account_id)


    async def transaction_import(
        self, t: TransactionMixin | dict[str, object]
    ) -> WalletTransaction:
        """Import a Transaction into this wallet."""
        if isinstance(t, TransactionMixin):
            rt = await self.transaction_create(
                t.outputs,
                t.inputs,
                fee=t.fee,
                network=t.network.name,
                random_output_order=False,
            )

            rt.tx.block_height = t.block_height
            rt.tx.confirmations = t.confirmations
            rt.tx.witness_type = t.witness_type
            rt.tx.date = t.date
            rt.tx.txid = t.txid
            rt.tx.txhash = t.txhash
            rt.tx.locktime = t.locktime
            rt.tx.version = t.version
            rt.tx.version_int = t.version_int
            rt.tx.block_hash = t.block_hash
            rt.tx.rawtx = t.rawtx
            rt.tx.coinbase = t.coinbase
            rt.tx.flag = t.flag
            rt.tx.size = t.size
            if not t.size:
                rt.tx.size = len(t.raw())
            rt.tx.vsize = t.vsize
            if not t.vsize:
                rt.tx.vsize = rt.tx.size
            rt.tx.fee_per_kb = int(((rt.tx.fee or 0) / float(rt.tx.vsize or 1)) * 1000)
        elif isinstance(t, dict):
            td: dict[str, object] = t
            input_arr = []
            t_inputs = td["inputs"]
            if not isinstance(t_inputs, list):
                raise WalletError("Invalid transaction dict: inputs must be a list")
            for i_raw in t_inputs:
                if not isinstance(i_raw, dict):
                    continue
                i_inp = _narrow_dict(i_raw)
                sigs_raw = i_inp["signatures"]
                if not isinstance(sigs_raw, list):
                    raise WalletError("Invalid input dict: signatures must be a list")
                signatures = [bytes.fromhex(str(sig)) for sig in sigs_raw]
                script = i_inp.get("script", b"")
                address = i_inp.get("address", "")
                i_value = i_inp["value"]
                input_arr.append(
                    (
                        i_inp["prev_txid"],
                        i_inp["output_n"],
                        None,
                        int(i_value) if isinstance(i_value, (int, str)) else 0,
                        signatures,
                        script,
                        address,
                    )
                )
            output_arr = []
            t_outputs = td["outputs"]
            if not isinstance(t_outputs, list):
                raise WalletError("Invalid transaction dict: outputs must be a list")
            for o in t_outputs:
                if not isinstance(o, dict):
                    continue
                o_dict: dict[str, object] = _narrow_dict(o)
                o_value = o_dict["value"]
                output_arr.append(
                    (
                        o_dict["address"],
                        int(o_value) if isinstance(o_value, (int, str)) else 0,
                    )
                )
            td_fee = td.get("fee")
            td_network = td.get("network")
            rt = await self.transaction_create(
                output_arr,
                input_arr,
                fee=int(td_fee) if isinstance(td_fee, (int, str)) else None,
                network=str(td_network) if td_network else None,
                random_output_order=False,
            )
            rt.tx.block_height = td.get("block_height")
            td_confirmations = td.get("confirmations", 0)
            rt.tx.confirmations = (
                int(td_confirmations) if isinstance(td_confirmations, (int, str)) else 0
            )
            td_witness = td.get("witness_type", "legacy")
            rt.tx.witness_type = str(td_witness) if td_witness else "legacy"
            rt.tx.date = td.get("date")
            td_txid = td.get("txid", "")
            rt.tx.txid = str(td_txid) if td_txid else ""
            td_txhash = td.get("txhash", "")
            rt.tx.txhash = str(td_txhash) if td_txhash else ""
            td_locktime = td.get("locktime", 0)
            rt.tx.locktime = (
                int(td_locktime) if isinstance(td_locktime, (int, str)) else 0
            )
            t_version = td.get("version", 4)
            rt.tx.version = (
                int(t_version).to_bytes(4, "big")
                if isinstance(t_version, int)
                else t_version
            )
            rt.tx.version_int = int(t_version) if isinstance(t_version, int) else 4
            td_block_hash = td.get("block_hash")
            rt.tx.block_hash = str(td_block_hash) if td_block_hash else None
            rt.tx.rawtx = td.get("raw", b"")
            rt.tx.coinbase = bool(td.get("coinbase", False))
            td_flag = td.get("flag")
            rt.tx.flag = str(td_flag) if td_flag else None
            td_size = td.get("size", 0)
            rt.tx.size = (
                int(td_size) if isinstance(td_size, (int, str)) and td_size else None
            )
            if not rt.tx.size:
                rt.tx.size = len(rt.tx.raw())
            td_vsize = td.get("vsize", 0)
            rt.tx.vsize = (
                int(td_vsize) if isinstance(td_vsize, (int, str)) and td_vsize else None
            )
            if not rt.tx.vsize:
                rt.tx.vsize = rt.tx.size
            rt.tx.fee_per_kb = int(((rt.tx.fee or 0) / float(rt.tx.vsize or 1)) * 1000)
        else:
            raise WalletError("Import transaction must be of type Transaction or dict")
        rt.tx.verify()
        return rt

    async def send(
        self,
        output_arr: list[tuple[str, int]]
        | list[tuple[str | Address | HDKey | WalletKey, int]],
        input_arr: list[tuple[str, int, int, int]] | list[Input] | None = None,
        input_key_id: int | list[int] | None = None,
        account_id: int | None = None,
        network: str | None = None,
        fee: int | None = None,
        min_confirms: int = 1,
        priv_keys: HDKey | list[HDKey] | list[HDKey | str] | None = None,
        max_utxos: int | None = None,
        locktime: int = 0,
        offline: bool = True,
        number_of_change_outputs: int = 1,
        message: str = "",
    ) -> WalletTransaction:
        """Create a new transaction with specified outputs and push it to the network."""

        if input_arr and max_utxos and len(input_arr) > max_utxos:
            raise WalletError(
                "Input array contains %d UTXO's but max_utxos=%d parameter specified"
                % (len(input_arr), max_utxos)
            )

        transaction = await self.transaction_create(
            output_arr,
            input_arr,
            input_key_id,
            account_id,
            network,
            fee,
            min_confirms,
            max_utxos,
            locktime,
            number_of_change_outputs,
        )
        transaction.sign(priv_keys)
        if fee is None and transaction.tx.fee_per_kb and transaction.tx.change:
            fee_exact = transaction.tx.calculate_fee()
            if (
                fee_exact != self.network.fee_min
                and fee_exact != self.network.fee_max
                and fee_exact
                and abs(
                    (float(transaction.tx.fee or 0) - float(fee_exact))
                    / float(fee_exact)
                )
                > 0.10
            ):
                _logger.info(
                    "Transaction fee not correctly estimated (est.: %d, real: %d). "
                    "Recreate transaction with correct fee"
                    % (transaction.tx.fee, fee_exact)
                )
                transaction = await self.transaction_create(
                    output_arr,
                    input_arr,
                    input_key_id,
                    account_id,
                    network,
                    fee_exact,
                    min_confirms,
                    max_utxos,
                    locktime,
                    number_of_change_outputs,
                    message=message,
                )
                transaction.sign(priv_keys)

        transaction.tx.rawtx = transaction.tx.raw()
        transaction.tx.size = len(transaction.tx.rawtx)
        transaction.tx.calc_weight_units()
        transaction.tx.fee_per_kb = int(
            float(transaction.tx.fee or 0) / float(transaction.tx.vsize or 1) * 1000
        )
        transaction.tx.txid = transaction.tx.signature_hash()[::-1].hex()
        await transaction.send(offline)

        return transaction

    async def send_to(
        self,
        to_address: str | Address | HDKey | WalletKey,
        amount: int,
        input_key_id: int | list[int] | None = None,
        account_id: int | None = None,
        network: str | None = None,
        fee: int | None = None,
        min_confirms: int = 1,
        priv_keys: HDKey | list[HDKey] | list[HDKey | str] | None = None,
        locktime: int = 0,
        offline: bool = True,
        number_of_change_outputs: int = 1,
        message: str = "",
    ) -> WalletTransaction:
        """Create transaction and send it. Wrapper for wallet :func:`send` method."""

        outputs = [(to_address, amount)]

        return await self.send(
            outputs,
            input_key_id=input_key_id,
            account_id=account_id,
            network=network,
            fee=fee,
            min_confirms=min_confirms,
            priv_keys=priv_keys,
            locktime=locktime,
            offline=offline,
            number_of_change_outputs=number_of_change_outputs,
            message=message,
        )

    async def sweep(
        self,
        to_address: str | list[tuple[str, int]],
        account_id: int | None = None,
        input_key_id: int | list[int] | None = None,
        network: str | None = None,
        max_utxos: int = 999,
        min_confirms: int = 1,
        fee_per_kb: int | None = None,
        fee: int | str | None = None,
        locktime: int = 0,
        offline: bool = True,
    ) -> WalletTransaction:
        """Sweep all unspent transaction outputs and send them to one or more output addresses."""

        network, account_id, _ = await self._get_account_defaults(network, account_id)

        utxos = await self.utxos(
            account_id=account_id,
            network=network,
            min_confirms=min_confirms,
            key_id=input_key_id,
        )
        utxos = utxos[0:max_utxos]
        input_arr = []
        total_amount = 0
        if not utxos:
            raise WalletError("Cannot sweep wallet, no UTXO's found")
        for utxo in utxos:
            if utxo.value <= self.network.dust_amount:
                continue
            input_arr.append(
                (utxo.txid, utxo.output_n, utxo.key_id, utxo.value)
            )
            total_amount += utxo.value
        srv = Service(
            network=network,
            providers=self.providers,
            cache_uri=self.db_cache_uri,
        )

        if isinstance(fee, str):
            n_outputs = 1 if not isinstance(to_address, list) else len(to_address)
            fee_per_kb = await srv.estimatefee(priority=fee)
            tr_size = (
                125
                + (len(input_arr) * (77 + self.multisig_n_required * 72))
                + n_outputs * 30
            )
            fee = 100 + (tr_size * fee_per_kb) // 1000

        if not fee:
            if fee_per_kb is None:
                fee_per_kb = await srv.estimatefee()
            tr_size = 125 + (len(input_arr) * 125)
            fee = (tr_size * fee_per_kb) // 1000
        if total_amount - fee <= self.network.dust_amount:
            raise WalletError(
                "Amount to send is smaller then dust amount: %s" % (total_amount - fee)
            )

        if isinstance(to_address, str):
            to_list = [(to_address, total_amount - fee)]
        else:
            to_list = []
            for o in to_address:
                if o[1] == 0:
                    o_amount = total_amount - sum([x[1] for x in to_list]) - fee
                    if o_amount > 0:
                        to_list.append((o[0], o_amount))
                else:
                    to_list.append(o)

        if sum(x[1] for x in to_list) + fee != total_amount:
            raise WalletError(
                "Total amount of outputs does not match total input amount. If you specify a list of "
                "outputs, use amount value = 0 to indicate a change/rest output"
            )

        return await self.send(
            to_list,
            input_arr,
            network=network,
            fee=fee,
            min_confirms=min_confirms,
            locktime=locktime,
            offline=offline,
        )

    def wif(self, is_private: bool = False, account_id: int = 0) -> str | None:
        """Return Wallet Import Format string for master key.

        For multisig wallets, use :meth:`wif_multisig` instead.
        """
        if is_private and self.main_key:
            if is_wallet_key(self.main_key):
                return self.main_key.wif
            return None
        # For non-multisig, use main_key directly
        if is_wallet_key(self.main_key):
            k = self.main_key.key()
            if k is not None:
                return k.wif(
                    is_private=is_private,
                    witness_type=self.witness_type,
                    multisig=self.multisig,
                )
        return None

    def wif_multisig(self, is_private: bool = False) -> list[str]:
        """Return WIF strings for all cosigners of a multisig wallet."""
        wiflist: list[str] = []
        for cs in self.cosigner:
            w = cs.wif(is_private=is_private)
            if w is not None:
                wiflist.append(w)
        return wiflist

    async def public_master(
        self,
        account_id: int | None = None,
        name: str | None = None,
        as_private: bool = False,
        network: str | None = None,
    ) -> WalletKey | list[WalletKey]:
        """Return public master key(s) for this wallet."""
        if (
            self.main_key
            and is_wallet_key(self.main_key)
            and self.main_key.key_type == "single"
        ):
            return self.main_key
        if not self.cosigner:
            depth = -self.key_depth + self.depth_public_master
            key = await self.key_for_path(
                [],
                depth,
                name=name,
                account_id=account_id,
                network=network,
                cosigner_id=self.cosigner_id,
            )
            if key is None:
                raise WalletError("Cannot derive public master key")
            return key
        pm_list = []
        for cs in self.cosigner:
            pm_list.append(
                await cs.public_master(account_id, name, as_private, network)
            )
        return pm_list

    async def transaction_load(
        self, txid: str | None = None, filename: str | None = None
    ) -> WalletTransaction:
        """Load transaction object from file."""
        if not filename and not txid:
            raise WalletError("Please supply filename or txid")
        if not filename and txid:
            p = Path(FW_DATA_DIR, f"{txid}.tx")
        else:
            if filename is None:
                raise WalletError("Please supply filename or txid")
            p = Path(filename)
            if not p.parent or str(p.parent) == ".":
                p = Path(FW_DATA_DIR, filename)
        with p.open("rb") as f:
            data = msgpack.unpack(f, raw=False)
        t = FluxTransaction.from_dict(data)
        return await self.transaction_import(t)

    async def sapling_spending_key(self) -> SaplingSpendingKey:
        """Load the Sapling spending key for this wallet."""
        from fluxwallet.sapling.keys import SaplingSpendingKey

        store = await _get_store()
        for k in store.keys.values():
            if k.key_type == "sapling" and k.wallet_id == self.wallet_id:
                if k.private is None:
                    raise WalletError(
                        f"Sapling key for '{self.name}' has no private key"
                    )
                if not k.public:
                    raise WalletError(
                        f"Sapling key for '{self.name}' has no viewing key"
                    )
                return SaplingSpendingKey(k.private, k.public)
        raise WalletError(
            f"No Sapling key found for wallet '{self.name}'. "
            "Recreate the wallet from its mnemonic to enable shielded support."
        )

    async def z_address(self, change: int = 0) -> str:
        """Get the latest Sapling z-address for this wallet."""
        store = await _get_store()
        addrs = store.get_keys(
            wallet_id=self.wallet_id, key_type="sapling_address", change=change,
        )
        if not addrs:
            raise WalletError(f"No z-address for wallet '{self.name}'")
        addrs.sort(key=lambda k: k.address_index, reverse=True)
        return addrs[0].address

    async def open_shielded(self, explorer_url: str | None = None) -> ShieldedWallet:
        """Create a ShieldedWallet backed by this wallet's Sapling key."""
        from fluxwallet.sapling.wallet import ShieldedWallet

        if explorer_url is None:
            explorer_url = provider_url_for_capability("shielded")

        if self.multisig:
            raise WalletError(
                "Shielded transactions not supported for multisig wallets."
            )
        sk = await self.sapling_spending_key()
        store = await _get_store()
        sw = store.get_wallet(name=self.name)
        if sw is None:
            raise WalletError(f"Wallet '{self.name}' not found in store")
        return ShieldedWallet(sk, explorer_url, self.wallet_id, store, sw, save_callback=_save_store)

    async def transparent_inputs_for_shielding(
        self, amount: int, fee: int,
    ) -> list[dict[str, bytes | int]]:
        """Select UTXOs and return transparent inputs for a shielding transaction."""
        store = await _get_store()
        utxo_list = await self.utxos()
        total_needed = amount + fee
        inputs: list[dict[str, bytes | int]] = []
        gathered = 0
        for utxo in utxo_list:
            if gathered >= total_needed:
                break
            k = store.get_key(key_id=utxo.key_id)
            if k is None or k.private is None:
                continue
            addr_hash = addr_base58_to_pubkeyhash(k.address)
            inputs.append({
                "txid": bytes.fromhex(utxo.txid),
                "vout": utxo.output_n,
                "address_hash": addr_hash,
                "value": utxo.value,
                "secret_key": k.private,
            })
            gathered += utxo.value
        if gathered < total_needed:
            raise WalletError(
                f"Insufficient transparent balance: need {total_needed}, have {gathered}"
            )
        return inputs

    async def info(self, detail: int = 3) -> None:
        """Prints wallet information to standard output."""

        print("=== WALLET ===")
        print(f" ID                             {self.wallet_id}")
        print(f" Name                           {self.name}")
        print(f" Owner                          {self.owner}")
        print(f" Scheme                         {self.scheme}")
        print(f" Multisig                       {self.multisig}")
        if self.multisig:
            print(
                " Multisig Wallet IDs            {}".format(str([w.wallet_id for w in self.cosigner]).strip("[]"))
            )
            print(f" Cosigner ID                    {self.cosigner_id}")
        print(f" Witness type                   {self.witness_type}")
        print(f" Main network                   {self.network.name}")
        print(f" Latest update                  {self.last_updated}")

        if self.multisig:
            print("\n= Multisig Public Master Keys =")
            for cs in self.cosigner:
                print(
                    "%5s %3s %-70s %-6s %-8s %s"
                    % (
                        cs.cosigner_id,
                        cs.main_key.key_id if is_wallet_key(cs.main_key) else "",
                        cs.wif(is_private=False),
                        cs.scheme,
                        "main"
                        if is_wallet_key(cs.main_key) and cs.main_key.is_private
                        else "cosigner",
                        "*" if cs.cosigner_id == self.cosigner_id else "",
                    )
                )

            print(
                "For main keys a private master key is available in this wallet to sign transactions. "
                "* cosigner key for this wallet"
            )

        if detail and self.main_key:
            print("\n= Wallet Master Key =")
            print(f" ID                             {self.main_key_id}")
            print(f" Private                        {self.main_key.is_private}")
            print(f" Depth                          {self.main_key.depth}")

        balances = await self._balance_update()
        if detail > 1:
            for nw in await self.networks():
                if not is_network(nw):
                    continue
                print(f"\n- NETWORK: {nw.name} -")
                print("- - Keys")
                if detail < 4:
                    ds = [self.key_depth]
                elif detail < 5:
                    if self.purpose == 45:
                        ds = [0, self.key_depth]
                    else:
                        ds = [0, self.depth_public_master, self.key_depth]
                else:
                    ds = range(8)
                for d in ds:
                    is_active = True
                    if detail > 3:
                        is_active = False
                    for key in await self.keys(
                        depth=d, network=nw.name, is_active=is_active
                    ):
                        print(
                            "%5s %-28s %-45s %-25s %25s"
                            % (
                                key.id,
                                key.path,
                                key.address,
                                key.name,
                                Value.from_satoshi(key.balance, network=nw).format_unit(
                                    currency_repr="symbol"
                                ),
                            )
                        )

                if detail > 2:
                    include_new = False
                    if detail > 3:
                        include_new = True
                    accounts = await self.accounts(network=nw.name)
                    if not accounts:
                        accounts = [0]
                    for account_id in accounts:
                        txs = await self.transactions(
                            include_new=include_new,
                            account_id=account_id,
                            network=nw.name,
                            as_dict=True,
                        )
                        print(
                            "\n- - Transactions Account %d (%d)"
                            % (account_id, len(txs))
                        )
                        for tx in txs:
                            if not isinstance(tx, dict):
                                continue
                            txd: dict[str, object] = tx
                            spent = " "
                            address = txd["address"]
                            if not txd["address"]:
                                address = "nulldata"
                            elif "spent" in txd and txd["spent"] is False:
                                spent = "U"
                            status = ""
                            if txd["status"] not in ["confirmed", "unconfirmed"]:
                                status = txd["status"]
                            tx_value = txd["value"]
                            print(
                                "%64s %43s %8d %21s %s %s"
                                % (
                                    txd["txid"],
                                    address,
                                    txd["confirmations"],
                                    Value.from_satoshi(
                                        int(tx_value)
                                        if isinstance(tx_value, (int, str))
                                        else 0,
                                        network=nw,
                                    ).format_unit(currency_repr="symbol"),
                                    spent,
                                    status,
                                )
                            )

        print("\n= Balance Totals (includes unconfirmed) =")
        for na_balance in balances:
            print(
                "%-20s %-20s %20s"
                % (
                    na_balance["network"],
                    "(Account {})".format(na_balance["account_id"]),
                    Value.from_satoshi(
                        int(na_balance["balance"]), network=str(na_balance["network"])
                    ).format_unit(currency_repr="symbol"),
                )
            )
        print("\n")

    async def as_dict(self, include_private: bool = False) -> dict[str, object]:
        """Return wallet information in dictionary format."""
        if include_private:
            _logger.warning(
                "Exporting wallet with private keys — handle output securely"
            )

        keys = []
        transactions = []
        for netw in await self.networks():
            if not is_network(netw):
                continue
            for key in await self.keys(
                network=netw.name, include_private=include_private, as_dict=True
            ):
                keys.append(key)

            if self.multisig:
                for t in await self.transactions(
                    include_new=True, account_id=0, network=netw.name, as_dict=True
                ):
                    if isinstance(t, dict):
                        transactions.append(t)
            else:
                accounts = await self.accounts(network=netw.name)
                if not accounts:
                    accounts = [0]
                for account_id in accounts:
                    for t in await self.transactions(
                        include_new=True,
                        account_id=account_id,
                        network=netw.name,
                        as_dict=True,
                    ):
                        if isinstance(t, dict):
                            transactions.append(t)

        return {
            "wallet_id": self.wallet_id,
            "name": self.name,
            "owner": self._owner,
            "scheme": self.scheme,
            "witness_type": self.witness_type,
            "main_network": self.network.name,
            "main_balance": await self.balance(),
            "main_balance_str": await self.balance(as_string=True),
            "balances": self._balances,
            "default_account_id": self.default_account_id,
            "multisig_n_required": self.multisig_n_required,
            "cosigner_wallet_ids": [w.wallet_id for w in self.cosigner],
            "cosigner_public_masters": [w.wif(is_private=False) for w in self.cosigner],
            "sort_keys": self.sort_keys,
            "main_key_id": self.main_key_id,
            "encoding": self.encoding,
            "keys": keys,
            "transactions": transactions,
        }

    def as_json(self, include_private: bool = False) -> str:
        """Get current key as json formatted string."""
        import json

        adict = self.as_dict(include_private=include_private)
        return json.dumps(adict, indent=4, default=str)
