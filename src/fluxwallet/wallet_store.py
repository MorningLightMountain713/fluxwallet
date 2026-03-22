"""
In-memory wallet data store with encrypted flat-file persistence.

Replaces SQLAlchemy ORM — all wallet data lives in memory as dataclasses,
serialized to an encrypted msgpack file on disk.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone

from fluxwallet.secure_mem import SecureBuffer, secure_wipe, wipe_all_buffers
from fluxwallet.wallet_file import load_wallet, save_wallet


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class StoredKey:
    id: int
    wallet_id: int
    parent_id: int | None = None
    name: str = ""
    account_id: int = 0
    depth: int = 0
    change: int = 0
    address_index: int = 0
    public: bytes | None = None
    private: bytes | None = None
    wif: str | None = None
    compressed: bool = True
    key_type: str = "bip32"
    address: str = ""
    cosigner_id: int | None = None
    encoding: str = "base58"
    purpose: int = 44
    is_private: bool = False
    path: str = ""
    network_name: str = ""
    balance: int = 0
    used: bool = False
    latest_txid: bytes | None = None
    latest_tx_index: int | None = None
    redeem_script: bytes | None = None
    multisig_children: list[tuple[int, int]] = field(default_factory=list)


@dataclass
class StoredTxInput:
    index_n: int
    key_id: int | None = None
    address: str = ""
    witnesses: bytes | None = None
    witness_type: str = "legacy"
    prev_txid: bytes | None = None
    output_n: int = 0
    script: bytes | None = None
    script_type: str = "sig_pubkey"
    sequence: int = 0
    value: int = 0
    double_spend: bool = False


@dataclass
class StoredTxOutput:
    output_n: int
    key_id: int | None = None
    address: str = ""
    script: bytes | None = None
    script_type: str = "p2pkh"
    value: int = 0
    spent: bool = False
    spending_txid: bytes | None = None
    spending_index_n: int | None = None
    locked_until: datetime | None = None


@dataclass
class StoredTransaction:
    id: int
    wallet_id: int
    txid: bytes = b""
    account_id: int = 0
    witness_type: str = "legacy"
    version: int = 1
    locktime: int = 0
    date: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    coinbase: bool = False
    expiry_height: int = 0
    confirmations: int = 0
    block_height: int | None = None
    size: int = 0
    fee: int = 0
    status: str = "new"
    is_complete: bool = True
    input_total: int = 0
    output_total: int = 0
    network_name: str = ""
    raw: bytes | None = None
    verified: bool = False
    inputs: list[StoredTxInput] = field(default_factory=list)
    outputs: list[StoredTxOutput] = field(default_factory=list)


@dataclass
class StoredWallet:
    id: int
    name: str
    owner: str = ""
    network_name: str = ""
    purpose: int = 44
    scheme: str = "bip32"
    witness_type: str = "legacy"
    encoding: str = "base58"
    main_key_id: int | None = None
    multisig_n_required: int = 1
    sort_keys: bool = False
    parent_id: int | None = None
    cosigner_id: int | None = None
    key_path: str = ""
    default_account_id: int | None = None
    discovered: bool = False
    ssp_peer_pubkey: str = ""
    multisig: bool = False


@dataclass
class StoredConfig:
    version: str = ""
    installation_date: str = ""


# Name validation
_NAME_RE: re.Pattern[str] = re.compile(r"^[\w\-. ]{1,80}$")


def _validate_wallet_name(name: str) -> None:
    if not name or not _NAME_RE.match(name):
        raise ValueError(
            f"Invalid wallet name '{name}'. "
            "Must be 1-80 characters: letters, digits, hyphens, underscores, dots, spaces."
        )


# ---------------------------------------------------------------------------
# Serialization helpers
# ---------------------------------------------------------------------------


def _key_to_dict(k: StoredKey) -> dict[str, int | str | bytes | bool | list[tuple[int, int]] | None]:
    return {
        "id": k.id, "wallet_id": k.wallet_id, "parent_id": k.parent_id,
        "name": k.name, "account_id": k.account_id, "depth": k.depth,
        "change": k.change, "address_index": k.address_index,
        "public": k.public, "private": k.private, "wif": k.wif,
        "compressed": k.compressed, "key_type": k.key_type, "address": k.address,
        "cosigner_id": k.cosigner_id, "encoding": k.encoding, "purpose": k.purpose,
        "is_private": k.is_private, "path": k.path, "network_name": k.network_name,
        "balance": k.balance, "used": k.used, "latest_txid": k.latest_txid,
        "latest_tx_index": k.latest_tx_index, "redeem_script": k.redeem_script,
        "multisig_children": k.multisig_children,
    }


def _key_from_dict(d: dict[str, int | str | bytes | bool | list[tuple[int, int]] | None]) -> StoredKey:
    fields: dict[str, int | str | bytes | bool | list[tuple[int, int]] | None] = {
        k: v for k, v in d.items() if k in StoredKey.__dataclass_fields__
    }
    if "multisig_children" in fields and fields["multisig_children"]:
        fields["multisig_children"] = [tuple(x) for x in fields["multisig_children"]]
    return StoredKey(**fields)


def _tx_input_to_dict(i: StoredTxInput) -> dict[str, int | str | bytes | bool | None]:
    return {
        "index_n": i.index_n, "key_id": i.key_id, "address": i.address,
        "witnesses": i.witnesses, "witness_type": i.witness_type,
        "prev_txid": i.prev_txid, "output_n": i.output_n, "script": i.script,
        "script_type": i.script_type, "sequence": i.sequence, "value": i.value,
        "double_spend": i.double_spend,
    }


def _tx_input_from_dict(d: dict[str, int | str | bytes | bool | None]) -> StoredTxInput:
    return StoredTxInput(**{k: v for k, v in d.items() if k in StoredTxInput.__dataclass_fields__})


def _tx_output_to_dict(o: StoredTxOutput) -> dict[str, int | str | bytes | bool | None]:
    d: dict[str, int | str | bytes | bool | None] = {
        "output_n": o.output_n, "key_id": o.key_id, "address": o.address,
        "script": o.script, "script_type": o.script_type, "value": o.value,
        "spent": o.spent, "spending_txid": o.spending_txid,
        "spending_index_n": o.spending_index_n,
    }
    if o.locked_until:
        d["locked_until"] = o.locked_until.isoformat()
    return d


def _tx_output_from_dict(d: dict[str, int | str | bytes | bool | None]) -> StoredTxOutput:
    d2: dict[str, int | str | bytes | bool | datetime | None] = {
        k: v for k, v in d.items() if k in StoredTxOutput.__dataclass_fields__
    }
    if isinstance(d2.get("locked_until"), str):
        d2["locked_until"] = datetime.fromisoformat(d2["locked_until"])
    return StoredTxOutput(**d2)


def _tx_to_dict(t: StoredTransaction) -> dict[str, int | str | bytes | bool | list[dict[str, int | str | bytes | bool | None]] | None]:
    d: dict[str, int | str | bytes | bool | list[dict[str, int | str | bytes | bool | None]] | None] = {
        "id": t.id, "wallet_id": t.wallet_id, "txid": t.txid,
        "account_id": t.account_id, "witness_type": t.witness_type,
        "version": t.version, "locktime": t.locktime,
        "date": t.date.isoformat() if t.date else None,
        "coinbase": t.coinbase, "expiry_height": t.expiry_height,
        "confirmations": t.confirmations, "block_height": t.block_height,
        "size": t.size, "fee": t.fee, "status": t.status,
        "is_complete": t.is_complete, "input_total": t.input_total,
        "output_total": t.output_total, "network_name": t.network_name,
        "raw": t.raw, "verified": t.verified,
        "inputs": [_tx_input_to_dict(i) for i in t.inputs],
        "outputs": [_tx_output_to_dict(o) for o in t.outputs],
    }
    return d


def _tx_from_dict(d: dict[str, int | str | bytes | bool | list[dict[str, int | str | bytes | bool | None]] | None]) -> StoredTransaction:
    inputs: list[StoredTxInput] = [_tx_input_from_dict(i) for i in d.get("inputs", [])]
    outputs: list[StoredTxOutput] = [_tx_output_from_dict(o) for o in d.get("outputs", [])]
    fields: dict[str, int | str | bytes | bool | datetime | None] = {
        k: v for k, v in d.items()
        if k in StoredTransaction.__dataclass_fields__ and k not in ("inputs", "outputs")
    }
    if isinstance(fields.get("date"), str):
        fields["date"] = datetime.fromisoformat(fields["date"])
    return StoredTransaction(**fields, inputs=inputs, outputs=outputs)


def _wallet_to_dict(w: StoredWallet) -> dict[str, int | str | bool | None]:
    return {
        "id": w.id, "name": w.name, "owner": w.owner,
        "network_name": w.network_name, "purpose": w.purpose, "scheme": w.scheme,
        "witness_type": w.witness_type, "encoding": w.encoding,
        "main_key_id": w.main_key_id, "multisig_n_required": w.multisig_n_required,
        "sort_keys": w.sort_keys, "parent_id": w.parent_id,
        "cosigner_id": w.cosigner_id, "key_path": w.key_path,
        "default_account_id": w.default_account_id, "discovered": w.discovered,
        "ssp_peer_pubkey": w.ssp_peer_pubkey, "multisig": w.multisig,
    }


def _wallet_from_dict(d: dict[str, int | str | bool | None]) -> StoredWallet:
    return StoredWallet(**{k: v for k, v in d.items() if k in StoredWallet.__dataclass_fields__})


# ---------------------------------------------------------------------------
# WalletStore
# ---------------------------------------------------------------------------


class WalletStore:
    """In-memory store for all wallet data, backed by an encrypted flat file."""

    def __init__(self) -> None:
        self.wallets: dict[int, StoredWallet] = {}
        self.keys: dict[int, StoredKey] = {}
        self.transactions: dict[int, StoredTransaction] = {}
        self.config: StoredConfig = StoredConfig()

        self._next_wallet_id: int = 1
        self._next_key_id: int = 1
        self._next_tx_id: int = 1

        self._wallets_by_name: dict[str, int] = {}
        self._keys_by_address: dict[str, int] = {}
        self._keys_by_wallet: dict[int, list[int]] = {}
        self._keys_by_wif: dict[str, int] = {}
        self._txs_by_wallet: dict[int, list[int]] = {}
        self._txs_by_txid: dict[bytes, list[int]] = {}

        self._dirty: bool = False
        self._file_path: str | None = None

    # -- Persistence ---------------------------------------------------------

    def load(self, path: str, password: str | bytearray | None = None, master_key: bytes | None = None) -> None:
        data: dict[str, str | list[dict[str, int | str | bytes | bool | None]]] = load_wallet(
            path, password=password, master_key=master_key
        )
        self._file_path = path
        self.config = StoredConfig(
            version=data.get("version", ""),
            installation_date=data.get("installation_date", ""),
        )
        self.wallets = {w["id"]: _wallet_from_dict(w) for w in data.get("wallets", [])}
        self.keys = {k["id"]: _key_from_dict(k) for k in data.get("keys", [])}
        self.transactions = {t["id"]: _tx_from_dict(t) for t in data.get("transactions", [])}

        self._next_wallet_id = max((w.id for w in self.wallets.values()), default=0) + 1
        self._next_key_id = max((k.id for k in self.keys.values()), default=0) + 1
        self._next_tx_id = max((t.id for t in self.transactions.values()), default=0) + 1

        self._rebuild_indexes()
        self._dirty = False

    def _to_dict(self) -> dict[str, str | list[dict[str, int | str | bytes | bool | list[dict[str, int | str | bytes | bool | None]] | None]]]:
        return {
            "version": self.config.version,
            "installation_date": self.config.installation_date,
            "wallets": [_wallet_to_dict(w) for w in self.wallets.values()],
            "keys": [_key_to_dict(k) for k in self.keys.values()],
            "transactions": [_tx_to_dict(t) for t in self.transactions.values()],
        }

    def save(self, password: str | bytearray, path: str | None = None) -> bytes:
        """Save and return the master key (for keychain storage)."""
        path = path or self._file_path
        if not path:
            raise RuntimeError("No file path set — call load() first or pass path")
        mk: bytes = save_wallet(path, self._to_dict(), password=password)
        self._file_path = path
        self._dirty = False
        return mk

    def save_with_key(self, master_key: bytes, path: str | None = None) -> None:
        path = path or self._file_path
        if not path:
            raise RuntimeError("No file path set — call load() first or pass path")
        save_wallet(path, self._to_dict(), master_key=master_key)
        self._file_path = path
        self._dirty = False

    def _rebuild_indexes(self) -> None:
        self._wallets_by_name.clear()
        self._keys_by_address.clear()
        self._keys_by_wallet.clear()
        self._keys_by_wif.clear()
        self._txs_by_wallet.clear()
        self._txs_by_txid.clear()

        for w in self.wallets.values():
            self._wallets_by_name[w.name] = w.id

        for k in self.keys.values():
            if k.address:
                self._keys_by_address[k.address] = k.id
            self._keys_by_wallet.setdefault(k.wallet_id, []).append(k.id)
            if k.wif:
                self._keys_by_wif[k.wif] = k.id

        for t in self.transactions.values():
            self._txs_by_wallet.setdefault(t.wallet_id, []).append(t.id)
            self._txs_by_txid.setdefault(t.txid, []).append(t.id)

    # -- Wallet CRUD ---------------------------------------------------------

    def add_wallet(self, wallet: StoredWallet) -> int:
        _validate_wallet_name(wallet.name)
        if wallet.name in self._wallets_by_name:
            raise ValueError(f"Wallet '{wallet.name}' already exists")

        wallet.id = self._next_wallet_id
        self._next_wallet_id += 1
        self.wallets[wallet.id] = wallet
        self._wallets_by_name[wallet.name] = wallet.id
        self._dirty = True
        return wallet.id

    def get_wallet(self, name: str | None = None, wallet_id: int | None = None) -> StoredWallet | None:
        if wallet_id is not None:
            return self.wallets.get(wallet_id)
        if name is not None:
            wid: int | None = self._wallets_by_name.get(name)
            return self.wallets.get(wid) if wid is not None else None
        return None

    def wallet_exists(self, name: str) -> bool:
        return name in self._wallets_by_name

    def list_wallets(self) -> list[StoredWallet]:
        return list(self.wallets.values())

    def delete_wallet(self, wallet_id: int) -> None:
        wallet: StoredWallet | None = self.wallets.get(wallet_id)
        if not wallet:
            return

        key_ids: list[int] = list(self._keys_by_wallet.get(wallet_id, []))
        for kid in key_ids:
            self._remove_key(kid)

        tx_ids: list[int] = list(self._txs_by_wallet.get(wallet_id, []))
        for tid in tx_ids:
            self._remove_transaction(tid)

        child_ids: list[int] = [w.id for w in self.wallets.values() if w.parent_id == wallet_id]
        for cid in child_ids:
            self.delete_wallet(cid)

        self._wallets_by_name.pop(wallet.name, None)
        self.wallets.pop(wallet_id, None)
        self._dirty = True

    def rename_wallet(self, wallet_id: int, new_name: str) -> None:
        _validate_wallet_name(new_name)
        wallet: StoredWallet | None = self.wallets.get(wallet_id)
        if not wallet:
            raise ValueError(f"Wallet {wallet_id} not found")
        if new_name in self._wallets_by_name and self._wallets_by_name[new_name] != wallet_id:
            raise ValueError(f"Wallet '{new_name}' already exists")

        self._wallets_by_name.pop(wallet.name, None)
        wallet.name = new_name
        self._wallets_by_name[new_name] = wallet_id
        self._dirty = True

    # -- Key CRUD ------------------------------------------------------------

    def add_key(self, key: StoredKey) -> int:
        key.id = self._next_key_id
        self._next_key_id += 1
        self.keys[key.id] = key
        if key.address:
            self._keys_by_address[key.address] = key.id
        self._keys_by_wallet.setdefault(key.wallet_id, []).append(key.id)
        if key.wif:
            self._keys_by_wif[key.wif] = key.id
        self._dirty = True
        return key.id

    def get_key(
        self,
        key_id: int | None = None,
        address: str | None = None,
        wif: str | None = None,
    ) -> StoredKey | None:
        if key_id is not None:
            return self.keys.get(key_id)
        if address is not None:
            kid: int | None = self._keys_by_address.get(address)
            return self.keys.get(kid) if kid is not None else None
        if wif is not None:
            kid = self._keys_by_wif.get(wif)
            return self.keys.get(kid) if kid is not None else None
        return None

    def get_keys(
        self,
        wallet_id: int,
        account_id: int | None = None,
        network_name: str | None = None,
        key_type: str | None = None,
        change: int | None = None,
        depth: int | None = None,
        used: bool | None = None,
        is_private: bool | None = None,
        has_balance: bool = False,
    ) -> list[StoredKey]:
        key_ids: list[int] = self._keys_by_wallet.get(wallet_id, [])
        result: list[StoredKey] = []
        for kid in key_ids:
            k: StoredKey = self.keys[kid]
            if account_id is not None and k.account_id != account_id:
                continue
            if network_name is not None and k.network_name != network_name:
                continue
            if key_type is not None and k.key_type != key_type:
                continue
            if change is not None and k.change != change:
                continue
            if depth is not None and k.depth != depth:
                continue
            if used is not None and k.used != used:
                continue
            if is_private is not None and k.is_private != is_private:
                continue
            if has_balance and k.balance <= 0:
                continue
            result.append(k)
        return result

    def get_unused_keys(
        self, wallet_id: int, change: int = 0, account_id: int = 0, depth: int | None = None
    ) -> list[StoredKey]:
        return [
            k for k in self.get_keys(wallet_id, account_id=account_id, change=change, used=False)
            if depth is None or k.depth == depth
        ]

    def _remove_key(self, key_id: int) -> None:
        key: StoredKey | None = self.keys.pop(key_id, None)
        if not key:
            return
        if key.address:
            self._keys_by_address.pop(key.address, None)
        if key.wif:
            self._keys_by_wif.pop(key.wif, None)
        wallet_keys: list[int] = self._keys_by_wallet.get(key.wallet_id, [])
        if key_id in wallet_keys:
            wallet_keys.remove(key_id)
        self._dirty = True

    # -- Transaction CRUD ----------------------------------------------------

    def add_transaction(self, tx: StoredTransaction) -> int:
        tx.id = self._next_tx_id
        self._next_tx_id += 1
        self.transactions[tx.id] = tx
        self._txs_by_wallet.setdefault(tx.wallet_id, []).append(tx.id)
        self._txs_by_txid.setdefault(tx.txid, []).append(tx.id)
        self._dirty = True
        return tx.id

    def get_transaction(
        self, tx_id: int | None = None, txid: bytes | None = None, wallet_id: int | None = None
    ) -> StoredTransaction | None:
        if tx_id is not None:
            return self.transactions.get(tx_id)
        if txid is not None:
            candidates: list[int] = self._txs_by_txid.get(txid, [])
            for tid in candidates:
                tx: StoredTransaction = self.transactions[tid]
                if wallet_id is None or tx.wallet_id == wallet_id:
                    return tx
        return None

    def get_transactions(
        self,
        wallet_id: int,
        account_id: int | None = None,
        status: str | None = None,
        min_confirmations: int | None = None,
        network_name: str | None = None,
    ) -> list[StoredTransaction]:
        tx_ids: list[int] = self._txs_by_wallet.get(wallet_id, [])
        result: list[StoredTransaction] = []
        for tid in tx_ids:
            t: StoredTransaction = self.transactions[tid]
            if account_id is not None and t.account_id != account_id:
                continue
            if status is not None and t.status != status:
                continue
            if min_confirmations is not None and t.confirmations < min_confirmations:
                continue
            if network_name is not None and t.network_name != network_name:
                continue
            result.append(t)
        return result

    def _remove_transaction(self, tx_id: int) -> None:
        tx: StoredTransaction | None = self.transactions.pop(tx_id, None)
        if not tx:
            return
        wallet_txs: list[int] = self._txs_by_wallet.get(tx.wallet_id, [])
        if tx_id in wallet_txs:
            wallet_txs.remove(tx_id)
        txid_list: list[int] = self._txs_by_txid.get(tx.txid, [])
        if tx_id in txid_list:
            txid_list.remove(tx_id)
        self._dirty = True

    # -- UTXO selection ------------------------------------------------------

    def get_utxos(
        self,
        wallet_id: int,
        min_confirmations: int = 1,
        key_id: int | None = None,
    ) -> list[tuple[StoredTransaction, StoredTxOutput]]:
        """Get all unspent outputs for a wallet."""
        now: datetime = datetime.now(timezone.utc)
        result: list[tuple[StoredTransaction, StoredTxOutput]] = []
        for tx in self.get_transactions(wallet_id, min_confirmations=min_confirmations):
            for out in tx.outputs:
                if out.spent:
                    continue
                if out.key_id is None:
                    continue
                if key_id is not None and out.key_id != key_id:
                    continue
                if out.locked_until and out.locked_until > now:
                    continue
                result.append((tx, out))
        return result

    def select_utxos(
        self,
        wallet_id: int,
        amount: int,
        dust_amount: int = 1000,
        min_confirmations: int = 1,
        max_utxos: int = 50,
        key_id: int | None = None,
    ) -> list[tuple[StoredTransaction, StoredTxOutput]]:
        """Select UTXOs to cover amount. Randomized to prevent chain analysis fingerprinting."""
        utxos: list[tuple[StoredTransaction, StoredTxOutput]] = self.get_utxos(
            wallet_id, min_confirmations=min_confirmations, key_id=key_id
        )

        utxos = [(tx, out) for tx, out in utxos if out.value > dust_amount]

        rng: secrets.SystemRandom = secrets.SystemRandom()
        rng.shuffle(utxos)

        for tx, out in utxos:
            if amount <= out.value <= amount + dust_amount:
                return [(tx, out)]

        singles: list[tuple[StoredTransaction, StoredTxOutput]] = [
            (tx, out) for tx, out in utxos if out.value >= amount
        ]
        if singles:
            singles.sort(key=lambda x: x[1].value)
            return [singles[0]]

        selected: list[tuple[StoredTransaction, StoredTxOutput]] = []
        total: int = 0
        for tx, out in utxos:
            selected.append((tx, out))
            total += out.value
            if total >= amount:
                break
            if len(selected) >= max_utxos:
                break

        return selected

    def lock_utxos(self, utxos: list[tuple[StoredTransaction, StoredTxOutput]], minutes: int = 5) -> None:
        """Mark UTXOs as locked to prevent double-selection in concurrent sends."""
        from datetime import timedelta
        lock_until: datetime = datetime.now(timezone.utc) + timedelta(minutes=minutes)
        for _, out in utxos:
            out.locked_until = lock_until
        self._dirty = True

    def mark_output_spent(
        self, tx_id: int, output_n: int, spending_txid: bytes, spending_index_n: int
    ) -> None:
        tx: StoredTransaction | None = self.transactions.get(tx_id)
        if not tx:
            return
        for out in tx.outputs:
            if out.output_n == output_n:
                out.spent = True
                out.spending_txid = spending_txid
                out.spending_index_n = spending_index_n
                self._dirty = True
                return

    # -- Cleanup -------------------------------------------------------------

    def wipe(self) -> None:
        """Zero all sensitive data in memory."""
        for k in self.keys.values():
            if isinstance(k.private, bytearray):
                secure_wipe(k.private)
            k.private = None
            k.wif = None
        self.keys.clear()
        self.wallets.clear()
        self.transactions.clear()
        self._rebuild_indexes()

    @property
    def dirty(self) -> bool:
        return self._dirty
