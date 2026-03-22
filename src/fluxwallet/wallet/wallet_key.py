import logging

from fluxwallet.config import DEFAULT_NETWORK, DEFAULT_WITNESS_TYPE
from fluxwallet.keys import Address, HDKey
from fluxwallet.main import get_encoding_from_witness, script_type_default
from fluxwallet.networks import Network
from fluxwallet.values import Value
from fluxwallet.wallet.errors import WalletError
from fluxwallet.wallet_store import StoredKey, WalletStore

_logger = logging.getLogger(__name__)


class WalletKey:
    """
    Wraps an HDKey with persistent wallet metadata (StoredKey).

    All WalletKeys are stored via WalletStore.
    """

    @staticmethod
    def from_stored_key(
        stored_key: StoredKey, *, hdkey: HDKey | None = None
    ) -> "WalletKey":
        return WalletKey(stored_key, hdkey)

    @staticmethod
    def from_hdkey(
        name: str,
        wallet_id: int,
        store: WalletStore,
        *,
        key: HDKey | Address | str | bytes | None = None,
        account_id: int = 0,
        network: str | None = None,
        change: int = 0,
        purpose: int = 44,
        parent_id: int = 0,
        path: str = "m",
        key_type: str | None = None,
        encoding: str | None = None,
        witness_type: str | None = DEFAULT_WITNESS_TYPE,
        multisig: bool = False,
        cosigner_id: int | None = None,
    ) -> "WalletKey":
        """
        Create WalletKey from an HDKey object or raw key material.

        Normally called by the Wallet class, not directly.

        :return WalletKey:
        """
        key_is_address = False
        if isinstance(key, HDKey):
            hd_key = key
            if network is None:
                network = hd_key.network.name
            elif network != hd_key.network.name:
                raise WalletError(
                    "Specified network and key network should be the same"
                )
        elif isinstance(key, Address):
            hd_key = key
            key_is_address = True
            if network is None:
                network = hd_key.network.name
            elif network != hd_key.network.name:
                raise WalletError(
                    "Specified network and key network should be the same"
                )
        else:
            if network is None:
                network = DEFAULT_NETWORK
            hd_key = HDKey(import_key=key, network=network)

        if not encoding and witness_type:
            encoding = get_encoding_from_witness(witness_type)

        script_type = script_type_default(witness_type, multisig)

        if not key_is_address:
            # Check for existing key by WIF (private)
            wif_private = hd_key.wif(
                witness_type=witness_type, multisig=multisig, is_private=True
            )
            existing = store.get_key(wif=wif_private)
            if existing and existing.wallet_id == wallet_id:
                _logger.warning(
                    "Key already exists in this wallet. Key ID: %d" % existing.id
                )
                return WalletKey(existing, hd_key)

            if key_type != "single" and hd_key.depth != len(path.split("/")) - 1:
                if path == "m" and hd_key.depth > 1:
                    path = "M"

            address = hd_key.address(encoding=encoding, script_type=script_type)

            # Check for existing key by public key, public WIF, or address
            wif_public = hd_key.wif(
                witness_type=witness_type, multisig=multisig, is_private=False
            )
            existing_by_addr = store.get_key(address=address)
            existing_by_wif = store.get_key(wif=wif_public)

            # Also scan by public key bytes
            existing_by_pub = None
            for k in store.get_keys(wallet_id):
                if k.public and k.public == hd_key.public_byte:
                    existing_by_pub = k
                    break

            stored_key = existing_by_addr or existing_by_wif or existing_by_pub
            if stored_key and stored_key.wallet_id == wallet_id:
                # Upgrade existing public-only key with private data
                stored_key.wif = wif_private
                stored_key.is_private = True
                stored_key.private = hd_key.private_byte
                stored_key.public = hd_key.public_byte
                stored_key.path = path
                store._dirty = True
                return WalletKey(stored_key, hd_key)

            new_key = StoredKey(
                id=0,  # assigned by store.add_key()
                wallet_id=wallet_id,
                name=name[:80],
                public=hd_key.public_byte,
                private=hd_key.private_byte,
                purpose=purpose,
                account_id=account_id,
                depth=hd_key.depth,
                change=change,
                address_index=hd_key.child_index,
                wif=wif_private,
                address=address,
                parent_id=parent_id,
                compressed=hd_key.compressed,
                is_private=hd_key.is_private,
                path=path,
                key_type=key_type,
                network_name=network,
                encoding=encoding,
                cosigner_id=cosigner_id,
            )
        else:
            # Address-only key
            existing = store.get_key(address=hd_key.address)
            if existing and existing.wallet_id == wallet_id:
                _logger.warning(
                    "Key with ID %s already exists" % existing.id
                )
                return WalletKey(existing, hd_key)

            new_key = StoredKey(
                id=0,
                wallet_id=wallet_id,
                name=name[:80],
                purpose=purpose,
                account_id=account_id,
                depth=hd_key.depth,
                change=change,
                address=hd_key.address(),
                parent_id=parent_id,
                compressed=hd_key.compressed,
                is_private=False,
                path=path,
                key_type=key_type,
                network_name=network,
                encoding=encoding,
                cosigner_id=cosigner_id,
            )

        store.add_key(new_key)
        return WalletKey(new_key, hd_key)

    def __init__(self, stored_key: StoredKey, hdkey: HDKey | None = None):
        self._stored_key = stored_key
        self.hdkey = hdkey

        if hdkey and isinstance(hdkey, HDKey):
            if self._stored_key.public and self._stored_key.public != hdkey.public_byte:
                raise ValueError("Public key mismatch between store and HDKey")
            if self._stored_key.private and self._stored_key.private != hdkey.private_byte:
                raise ValueError("Private key mismatch between store and HDKey")

        self.key_id = self._stored_key.id
        self._name = self._stored_key.name
        self.wallet_id = self._stored_key.wallet_id
        self.key_public = self._stored_key.public or None
        self.key_private = self._stored_key.private or None
        self.account_id = self._stored_key.account_id
        self.change = self._stored_key.change
        self.address_index = self._stored_key.address_index
        self.wif = self._stored_key.wif
        self.address = self._stored_key.address
        self._balance = self._stored_key.balance
        self.purpose = self._stored_key.purpose
        self.parent_id = self._stored_key.parent_id
        self.is_private = self._stored_key.is_private
        self.path = self._stored_key.path
        self.network_name = self._stored_key.network_name
        self.network = Network(self.network_name) if self.network_name else None
        self.depth = self._stored_key.depth
        self.key_type = self._stored_key.key_type
        self.compressed = self._stored_key.compressed
        self.encoding = self._stored_key.encoding
        self.cosigner_id = self._stored_key.cosigner_id
        self.used = self._stored_key.used

    def __repr__(self):
        return "<WalletKey(key_id=%d, name=%s, address=%s, path=%s)>" % (
            self.key_id,
            self.name,
            self.address,
            self.path,
        )

    @property
    def name(self):
        return self._name

    @property
    def stored_key(self) -> StoredKey:
        """Access the underlying StoredKey dataclass."""
        return self._stored_key

    def key(self) -> HDKey:
        """Get HDKey object for current WalletKey."""
        self.hdkey = None
        if self.key_type == "multisig":
            self.hdkey = []
            for child_key_id, _order in self._stored_key.multisig_children:
                # Caller must ensure the store is accessible if child keys are needed
                # For now, build from stored WIF on the child StoredKey
                pass
        if self.hdkey is None and self.wif:
            self.hdkey = HDKey.from_wif(
                self.wif, network=self.network_name, compressed=self.compressed
            )
        return self.hdkey

    def key_from_store(self, store: WalletStore) -> HDKey:
        """Get HDKey, resolving multisig children from the store."""
        self.hdkey = None
        if self.key_type == "multisig":
            self.hdkey = []
            for child_key_id, _order in self._stored_key.multisig_children:
                child = store.get_key(key_id=child_key_id)
                if child and child.wif:
                    self.hdkey.append(
                        HDKey.from_wif(
                            child.wif,
                            network=child.network_name,
                            compressed=self.compressed,
                        )
                    )
        if self.hdkey is None and self.wif:
            self.hdkey = HDKey.from_wif(
                self.wif, network=self.network_name, compressed=self.compressed
            )
        return self.hdkey

    def balance(self, as_string=False):
        """
        Get total value of unspent outputs.

        :param as_string: Return a string in currency format
        :type as_string: bool
        :return float, str: Key balance
        """
        if as_string:
            return Value.from_satoshi(self._balance, network=self.network).str_unit()
        else:
            return self._balance

    def public(self):
        """Return current key as public WalletKey with private info removed."""
        pub_key = self
        pub_key.is_private = False
        pub_key.key_private = None

        if self.key():
            pub_key.wif = self.key().wif()
        if self.hdkey:
            self.hdkey = pub_key.hdkey.public()

        self._stored_key = None
        return pub_key

    def as_dict(self, include_private=False):
        """Return current key information as dictionary."""
        kdict = {
            "id": self.key_id,
            "key_type": self.key_type,
            "network": self.network.name if self.network else "",
            "is_private": self.is_private,
            "name": self.name,
            "key_public": "" if not self.key_public else self.key_public.hex(),
            "account_id": self.account_id,
            "parent_id": self.parent_id,
            "depth": self.depth,
            "change": self.change,
            "address_index": self.address_index,
            "address": self.address,
            "encoding": self.encoding,
            "path": self.path,
            "balance": self.balance(),
            "balance_str": self.balance(as_string=True),
        }
        if include_private:
            kdict.update(
                {
                    "key_private": self.key_private.hex(),
                    "wif": self.wif,
                }
            )
        return kdict
