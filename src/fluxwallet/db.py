from __future__ import annotations

# -*- coding: utf-8 -*-
#
#    fluxwallet - Python Cryptocurrency Library
#    DataBase - SqlAlchemy database definitions
#    © 2016 - 2022 October - 1200 Web Development <http://1200wd.com/>
#
#    This program is free software: you can redistribute it and/or modify
#    it under the terms of the GNU Affero General Public License as
#    published by the Free Software Foundation, either version 3 of the
#    License, or (at your option) any later version.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU Affero General Public License for more details.
#
#    You should have received a copy of the GNU Affero General Public License
#    along with this program.  If not, see <http://www.gnu.org/licenses/>.
#
import hashlib
import os
import secrets
import stat
import sys
import threading
import time
from pathlib import Path

import argon2.low_level
from cryptography.exceptions import InvalidTag
from urllib.parse import urlparse

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    Sequence,
    String,
    TypeDecorator,
    UniqueConstraint,
    select,
    update,
)
from sqlalchemy.event import listen
from sqlalchemy.ext.asyncio import (
    AsyncAttrs,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.ext.asyncio.engine import AsyncEngine

# from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    WriteOnlyMapped,
    mapped_column,
    relationship,
)

from fluxwallet.encoding import aes_decrypt, aes_encrypt
from fluxwallet.config.config import DEFAULT_DATABASE, FLUXWALLET_VERSION

import logging
from datetime import datetime, timezone

_logger = logging.getLogger(__name__)


# @compiles(LargeBinary, "mysql")
# def compile_largebinary_mysql(type_, compiler, **kwargs):
#     length = type_.length
#     element = "BLOB" if not length else "VARBINARY(%d)" % length
#     return element

# import hashlib
# hashlib.sha256(bytes(pwd, 'utf8')).digest() (was hexdigest)
#             key = bytes().fromhex(DB_FIELD_ENCRYPTION_KEY)


class DbError(Exception):
    """
    Handle Db class Exceptions

    """

    def __init__(self, msg=""):
        self.msg = msg
        _logger.error(msg)

    def __str__(self):
        return self.msg


class DbDecryptionError(DbError):
    pass


# ---------------------------------------------------------------------------
# Keyring helpers — OS-level secret storage for the derived encryption key
# ---------------------------------------------------------------------------

_KEYRING_SERVICE = "fluxwallet"
_KEYRING_ACCOUNT = "encryption_key"


def store_key_in_keyring(key_hex: str) -> bool:
    """Store derived encryption key in OS keychain (macOS/Windows/Linux)."""
    try:
        import keyring

        keyring.set_password(_KEYRING_SERVICE, _KEYRING_ACCOUNT, key_hex)
        return True
    except Exception:
        return False


def load_key_from_keyring() -> str | None:
    """Load derived encryption key from OS keychain."""
    try:
        import keyring

        return keyring.get_password(_KEYRING_SERVICE, _KEYRING_ACCOUNT)
    except Exception:
        return None


def delete_key_from_keyring() -> bool:
    """Remove encryption key from OS keychain."""
    try:
        import keyring

        keyring.delete_password(_KEYRING_SERVICE, _KEYRING_ACCOUNT)
        return True
    except Exception:
        return False


def load_key_from_file(key_file: str | Path) -> str | None:
    """Load derived encryption key from a file.

    The file must contain only the hex-encoded key (64 chars) and have
    owner-only permissions (chmod 600). Rejects files readable by
    group or others.

    :param key_file: Path to the key file
    :returns: Hex-encoded key or None
    """
    path = Path(key_file)
    if not path.is_file():
        _logger.warning("Key file %s does not exist", key_file)
        return None

    # Enforce owner-only permissions on non-Windows systems
    if os.name != "nt":
        mode = path.stat().st_mode
        if mode & (stat.S_IRGRP | stat.S_IWGRP | stat.S_IROTH | stat.S_IWOTH):
            _logger.error(
                "Key file %s has insecure permissions %o. Run: chmod 600 %s",
                key_file, mode & 0o777, key_file,
            )
            return None

    return path.read_text().strip() or None


def load_key_from_stdin() -> str | None:
    """Read derived encryption key from stdin (piped input only).

    Only reads if stdin is not a TTY (i.e. data is being piped in).
    Usage: cat /path/to/keyfile | fluxwallet wallet list
    """
    if sys.stdin.isatty():
        return None
    key = sys.stdin.readline().strip()
    return key or None


class _EncryptionState:
    """Thread-safe encryption state for TypeDecorators.

    Module-level singleton so aiosqlite's worker thread can read the key.
    Guarded by db_uri to prevent cross-database misuse.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._key: bytes | None = None
        self._enabled: bool = False
        self._db_uri: str | None = None

    @property
    def key(self) -> bytes | None:
        return self._key

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def db_uri(self) -> str | None:
        return self._db_uri

    def activate(self, key: bytes, db_uri: str) -> None:
        with self._lock:
            if self._db_uri and self._db_uri != db_uri:
                raise RuntimeError(
                    f"Encryption already active for {self._db_uri}, "
                    f"cannot activate for {db_uri}"
                )
            self._key = key
            self._enabled = True
            self._db_uri = db_uri

    def enable(self, db_uri: str) -> None:
        with self._lock:
            self._enabled = True
            self._db_uri = db_uri

    def reset(self) -> None:
        with self._lock:
            self._key = None
            self._enabled = False
            self._db_uri = None


_encryption = _EncryptionState()


class EncryptedBinary(TypeDecorator):
    """
    FieldType for encrypted Binary storage using AES-GCM encryption.
    """

    impl = LargeBinary
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None or _encryption.key is None or not _encryption.enabled:
            return value
        return aes_encrypt(value, _encryption.key)

    def process_result_value(self, value, dialect):
        if value is None or _encryption.key is None or not _encryption.enabled:
            return value

        try:
            response = aes_decrypt(value, _encryption.key)
        except (ValueError, InvalidTag):
            raise DbDecryptionError() from None

        return response


class EncryptedString(TypeDecorator):
    """
    FieldType for encrypted String storage using AES-GCM encryption.
    Stores encrypted bytes as hex in a String column.
    """

    impl = String
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None or _encryption.key is None or not _encryption.enabled:
            return value
        if not isinstance(value, bytes):
            value = bytes(value, "utf8")
        return aes_encrypt(value, _encryption.key).hex()

    def process_result_value(self, value, dialect):
        if value is None or _encryption.key is None or not _encryption.enabled:
            return value

        try:
            encrypted_bytes = bytes.fromhex(value)
            response = aes_decrypt(encrypted_bytes, _encryption.key).decode("utf8")
        except (ValueError, InvalidTag):
            raise DbDecryptionError() from None

        return response


class Db:
    """
    fluxwallet Database object. Uses a shared engine per URI to avoid
    creating redundant connection pools.
    """

    # Shared state: one engine + sessionmaker per database URI
    _engines: dict[str, AsyncEngine] = {}
    _sessionmakers: dict[str, async_sessionmaker] = {}
    _initialized: set[str] = set()

    @classmethod
    async def start(
        cls,
        db_uri: str | None = None,
        key_file: str | Path | None = None,
    ):
        self = Db(db_uri)
        uri = self.db_uri
        if uri not in Db._initialized:
            async with self.engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

            await self._import_config_data()
            if self.encrypted:
                await self.try_auto_unlock(key_file=key_file)
            Db._initialized.add(uri)

        return self

    async def __aenter__(self) -> AsyncSession:
        uri = self.db_uri
        if uri not in Db._initialized:
            async with self.engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)

            await self._import_config_data()
            Db._initialized.add(uri)

        self._session = self._sessionmaker()

        return self._session

    async def __aexit__(self, exception_type, exception_value, exception_traceback):
        await self._session.close()

    async def close(self) -> None:
        """Dispose the engine and close all connections for this URI."""
        uri = self.db_uri
        if uri in Db._engines:
            await Db._engines[uri].dispose()
            del Db._engines[uri]
            del Db._sessionmakers[uri]
            Db._initialized.discard(uri)

    @classmethod
    async def close_all(cls) -> None:
        """Dispose all cached engines. Use during shutdown or test teardown."""
        for engine in cls._engines.values():
            await engine.dispose()
        cls._engines.clear()
        cls._sessionmakers.clear()
        cls._initialized.clear()

    def __init__(self, db_uri: str | None = None):
        if db_uri is None:
            db_uri = DEFAULT_DATABASE

        if db_uri.startswith("sqlite"):
            self.db_uri = db_uri
        else:
            self.db_uri = f"sqlite+aiosqlite:///{db_uri}"
        self.encrypted = False

        # Reuse existing engine for this URI, or create one
        if self.db_uri not in Db._engines:
            engine_kwargs = {"isolation_level": "READ UNCOMMITTED"}
            # In-memory SQLite needs StaticPool to share a single connection
            if ":memory:" in self.db_uri or self.db_uri.endswith("sqlite+aiosqlite://"):
                from sqlalchemy.pool import StaticPool
                engine_kwargs["poolclass"] = StaticPool
                engine_kwargs["connect_args"] = {"check_same_thread": False}
            engine = create_async_engine(self.db_uri, **engine_kwargs)
            listen(engine.sync_engine, "connect", self.set_sqlite_pragma)
            Db._engines[self.db_uri] = engine
            Db._sessionmakers[self.db_uri] = async_sessionmaker(engine, expire_on_commit=False)

    @property
    def engine(self) -> AsyncEngine:
        return Db._engines[self.db_uri]

    @property
    def _sessionmaker(self) -> async_sessionmaker:
        return Db._sessionmakers[self.db_uri]
        # _logger.info(
        #     "Using database: %s://%s:%s/%s"
        #     % (
        #         self.o.scheme or "",
        #         self.o.hostname or "",
        #         self.o.port or "",
        #         self.o.path or "",
        #     )
        # )
        self.db_uri = db_uri

        # version_db = (
        #     self.session.query(DbConfig.value).filter_by(variable="version").scalar()
        # )

    # def drop_db(self, yes_i_am_sure=False):
    #     if yes_i_am_sure:
    #         self.session.commit()
    #         self.session.close_all()
    #         close_all_sessions()
    #         Base.metadata.drop_all(self.engine)

    # @property
    # def session(self) -> AsyncSession:
    #     return self._session

    def set_sqlite_pragma(self, dbapi_connection, connection_record):
        dbapi_connection.execute("PRAGMA journal_mode=WAL")
        dbapi_connection.execute("PRAGMA synchronous=NORMAL")
        dbapi_connection.execute("PRAGMA temp_store=memory")
        dbapi_connection.execute("PRAGMA mmap_size=30000000000")
        dbapi_connection.execute("PRAGMA cache_size=-64000")
        dbapi_connection.execute("PRAGMA busy_timeout=5000")
        dbapi_connection.execute("PRAGMA foreign_keys=ON")

    def get_session(self) -> AsyncSession:
        session = self._sessionmaker()
        return session

    # Argon2id parameters — OWASP 2024 recommendation
    _ARGON2_TIME_COST = 3
    _ARGON2_MEMORY_COST = 65536  # 64 MB
    _ARGON2_PARALLELISM = 4

    def set_encrypted(self) -> None:
        self.encrypted = True
        _encryption.enable(self.db_uri)

    async def validate_key(self) -> bool:
        async with self._sessionmaker() as session:
            try:
                await session.scalars(select(DbKey.wif).limit(1))
            except DbDecryptionError:
                return False
        return True

    def set_encrypted_key(self, key: str) -> None:
        """Set the AES encryption key directly (hex string, 64 chars / 32 bytes)."""
        _encryption.activate(bytes.fromhex(key), self.db_uri)

    @staticmethod
    def derive_key(password: str, salt: bytes) -> str:
        """Derive a 32-byte AES key from a password using Argon2id.

        Memory-hard KDF resistant to GPU/ASIC brute-force attacks.

        :param password: User password
        :param salt: Random salt (16 bytes)
        :returns: Hex-encoded 32-byte key
        """
        raw = argon2.low_level.hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=salt,
            time_cost=Db._ARGON2_TIME_COST,
            memory_cost=Db._ARGON2_MEMORY_COST,
            parallelism=Db._ARGON2_PARALLELISM,
            hash_len=32,
            type=argon2.low_level.Type.ID,
        )
        return raw.hex()

    async def get_salt(self) -> bytes | None:
        """Get the encryption salt from the config table, or None if not set."""
        async with self._sessionmaker() as session:
            res = await session.scalars(
                select(DbConfig).filter_by(variable="encryption_salt")
            )
            row = res.first()
            if row:
                return bytes.fromhex(row.value)
        return None

    async def set_db_encryption(self, key: str):
        """Enable encryption with a pre-derived key (hex string).

        Used when the key is retrieved from Keychain or already derived.
        """
        self.set_encrypted()
        self.set_encrypted_key(key)

        async with self._sessionmaker() as session:
            res = await session.scalars(
                select(DbConfig).filter_by(variable="encrypted")
            )
            encrypted = res.first()
            if encrypted:
                encrypted.value = "YES"
            else:
                session.add(DbConfig(variable="encrypted", value="YES"))
            await session.commit()

    async def encrypt_with_password(self, password: str) -> str:
        """Encrypt a currently-unencrypted database using a password.

        Reads all keys in plaintext, generates a random salt, derives
        the key via Argon2id, enables encryption, then writes keys back
        as ciphertext. Stores the salt and key in OS keychain.

        :param password: User-chosen password
        :returns: Hex-encoded derived key
        """
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters")
        salt = secrets.token_bytes(16)
        key = self.derive_key(password, salt)

        # Read all keys while still unencrypted
        plaintext_keys: list[tuple[int, bytes | None, str | None]] = []
        async with self._sessionmaker() as session:
            res = await session.scalars(select(DbKey))
            for k in res.all():
                plaintext_keys.append((k.id, k.private, k.wif))

        # Enable encryption
        self.set_encrypted()
        self.set_encrypted_key(key)

        # Write keys back — use update() to avoid re-reading plaintext
        # rows through the now-active encryption TypeDecorator
        async with self._sessionmaker() as session:
            for key_id, private, wif in plaintext_keys:
                values = {}
                if private is not None:
                    values["private"] = private
                if wif is not None:
                    values["wif"] = wif if isinstance(wif, str) else wif.decode("utf8")
                if values:
                    await session.execute(
                        update(DbKey).where(DbKey.id == key_id).values(**values)
                    )

            # Store salt
            res = await session.scalars(
                select(DbConfig).filter_by(variable="encryption_salt")
            )
            salt_row = res.first()
            if salt_row:
                salt_row.value = salt.hex()
            else:
                session.add(DbConfig(variable="encryption_salt", value=salt.hex()))

            # Mark as encrypted
            res = await session.scalars(
                select(DbConfig).filter_by(variable="encrypted")
            )
            enc_row = res.first()
            if enc_row:
                enc_row.value = "YES"
            else:
                session.add(DbConfig(variable="encrypted", value="YES"))

            await session.commit()

        store_key_in_keyring(key)
        return key

    async def unlock_with_password(self, password: str) -> bool:
        """Unlock an encrypted database using a password.

        Reads the salt from the DB, derives the key via Argon2id, and validates.

        :param password: User password
        :returns: True if password is correct
        """
        salt = await self.get_salt()
        if salt is None:
            raise DbError("No encryption salt found. Database may not be encrypted.")
        key = self.derive_key(password, salt)

        self.set_encrypted()
        self.set_encrypted_key(key)
        return await self.validate_key()

    async def try_auto_unlock(self, key_file: str | Path | None = None) -> bool:
        """Try to unlock using available key sources.

        Tries in order of explicitness (most explicit wins):
        stdin pipe → key file (--key-file) → OS keychain.

        :param key_file: Optional path to a key file
        """
        loaders: list[tuple[str, str | None]] = []

        # stdin — only if piped
        stdin_key = load_key_from_stdin()
        if stdin_key:
            loaders.append(("stdin", stdin_key))

        # key file — if provided
        if key_file:
            file_key = load_key_from_file(key_file)
            if file_key:
                loaders.append(("key_file", file_key))

        # keyring — background default
        keyring_key = load_key_from_keyring()
        if keyring_key:
            loaders.append(("keyring", keyring_key))

        for source, key_hex in loaders:
            self.set_encrypted()
            self.set_encrypted_key(key_hex)
            if await self.validate_key():
                _logger.info("Database unlocked via %s", source)
                return True
            _encryption.reset()
        return False

    async def change_password(self, old_password: str, new_password: str) -> str:
        """Re-encrypt database with a new password.

        Verifies the old password, reads all keys (decrypted with old key),
        derives a new key via Argon2id, and re-writes all keys.

        :param old_password: Current password
        :param new_password: New password
        :returns: Hex-encoded new derived key
        """
        if len(new_password) < 8:
            raise ValueError("Password must be at least 8 characters")
        if not await self.unlock_with_password(old_password):
            raise DbError("Current password is incorrect")

        # Read all keys (now decrypted with old key)
        plaintext_keys: list[tuple[int, bytes | None, str | None]] = []
        async with self._sessionmaker() as session:
            for k in (await session.scalars(select(DbKey))).all():
                plaintext_keys.append((k.id, k.private, k.wif))

        # Generate new salt and derive new key
        new_salt = secrets.token_bytes(16)
        new_key = self.derive_key(new_password, new_salt)
        self.set_encrypted_key(new_key)

        # Re-write keys with new encryption — use update() to avoid
        # re-reading rows encrypted with the old key
        async with self._sessionmaker() as session:
            for key_id, private, wif in plaintext_keys:
                values = {}
                if private is not None:
                    values["private"] = private
                if wif is not None:
                    values["wif"] = wif if isinstance(wif, str) else wif.decode("utf8")
                if values:
                    await session.execute(
                        update(DbKey).where(DbKey.id == key_id).values(**values)
                    )

            # Update salt
            res = await session.scalars(
                select(DbConfig).filter_by(variable="encryption_salt")
            )
            salt_row = res.first()
            if salt_row:
                salt_row.value = new_salt.hex()
            else:
                session.add(DbConfig(variable="encryption_salt", value=new_salt.hex()))

            await session.commit()

        # Update keyring
        store_key_in_keyring(new_key)
        return new_key

    async def _import_config_data(self):
        async with self._sessionmaker() as session:
            res = await session.scalars(
                select(DbConfig.value).filter_by(variable="encrypted")
            )

            encrypted = res.first()

            if encrypted == "YES":
                self.set_encrypted()

                res = await session.scalars(select(DbKey.wif).limit(1))
                key = res.first()

                if key and isinstance(key, str) and key.startswith("xprv"):
                    raise DbError(
                        "DbConfig states DB is encrypted, however private keys are unencrypted"
                    )

            stmt = select(DbConfig.value).filter_by(variable="installation_date")
            result = await session.execute(stmt)
            installation_date = result.first()

            if not installation_date:
                await session.merge(
                    DbConfig(variable="version", value=FLUXWALLET_VERSION)
                )
                await session.merge(
                    DbConfig(variable="installation_date", value=str(datetime.now()))
                )
                await session.merge(DbConfig(variable="encrypted", value="NO"))

                url = ""
                try:
                    url = str(session.bind.url)
                except Exception:
                    pass
                await session.merge(DbConfig(variable="installation_url", value=url))
                await session.commit()


# def add_column(engine, table_name, column):
#     """
#     Used to add new column to database with migration and update scripts

#     :param engine:
#     :param table_name:
#     :param column:
#     :return:
#     """
#     column_name = column.compile(dialect=engine.dialect)
#     column_type = column.type.compile(engine.dialect)
#     engine.execute(
#         "ALTER TABLE %s ADD COLUMN %s %s" % (table_name, column_name, column_type)
#     )


class Base(AsyncAttrs, DeclarativeBase):
    pass


class DbAddressBook(Base):
    """
    Fluxwallet address book mapping
    """

    __tablename__ = "address_book"
    id = Column(
        Integer,
        Sequence("addressbook_id_seq"),
        primary_key=True,
        doc="Unique addressbook ID",
    )
    # wallet_name = Column(
    #     String(80), ForeignKey("wallets.name"), unique=True, doc="Unique wallet name"
    # )
    name = Column(String(80), unique=True, doc="Unique address nickname")
    address = Column(
        String(255),
        index=True,
        doc="Address representation of key. A cryptocurrency address is a hash of the public key",
    )


class DbConfig(Base):
    """
    fluxwallet configuration variables

    """

    __tablename__ = "config"
    variable = Column(String(30), primary_key=True)
    value = Column(String(255))


class DbNetwork(Base):
    """
    Database definitions for networks in Sqlalchemy format

    Most network settings and variables can be found outside the database in the libraries configurations settings.
    Use the fluxwallet/data/networks.json file to view and manage settings.

    """

    __tablename__ = "networks"
    name = Column(
        String(20),
        unique=True,
        primary_key=True,
        doc="Network name, i.e.: bitcoin, litecoin, dash",
    )
    description = Column(String(50))

    def __repr__(self):
        return "<DbNetwork(name='%s', description='%s'>" % (self.name, self.description)


class DbWallet(Base):
    """
    Database definitions for wallets in Sqlalchemy format

    Contains one or more keys.

    """

    __tablename__ = "wallets"
    id: Mapped[int] = mapped_column(primary_key=True, doc="Unique wallet ID")
    name: Mapped[str] = mapped_column(String(80), unique=True, doc="Unique wallet name")
    owner: Mapped[str] = mapped_column(String(50), doc="Wallet owner")
    network_name: Mapped[str] = mapped_column(
        String(20),
        ForeignKey("networks.name"),
        doc="Name of network, i.e.: bitcoin, litecoin",
    )
    network: Mapped[DbNetwork] = relationship(doc="Link to DbNetwork object")
    purpose: Mapped[int] = mapped_column(
        doc="Wallet purpose ID. BIP-44 purpose field, indicating which key-scheme is used default is 44",
    )
    scheme: Mapped[str] = mapped_column(
        String(25), doc="Key structure type, can be BIP-32 or single"
    )
    witness_type: Mapped[str] = mapped_column(
        String(20),
        default="legacy",
        doc="Wallet witness type. Can be 'legacy', 'segwit' or 'p2sh-segwit'. Default is legacy.",
    )
    encoding: Mapped[str] = mapped_column(
        String(15),
        default="base58",
        doc="Default encoding to use for address generation, i.e. base58 or bech32. Default is base58.",
    )
    main_key_id: Mapped[int] = mapped_column(
        nullable=True,
        doc="Masterkey ID for this wallet. All other keys are derived from the masterkey in a "
        "HD wallet bip32 wallet",
    )
    keys: Mapped[DbKey] = relationship(
        back_populates="wallet",
        doc="Link to keys (DbKeys objects) in this wallet",
    )
    transactions: Mapped[DbTransaction] = relationship(
        back_populates="wallet",
        doc="Link to transaction (DbTransactions) in this wallet",
    )
    multisig_n_required: Mapped[int] = mapped_column(
        default=1,
        doc="Number of required signature for multisig, "
        "only used for multisignature master key",
    )
    sort_keys: Mapped[bool] = mapped_column(
        default=False, doc="Sort keys in multisig wallet"
    )
    parent_id: Mapped[int] = mapped_column(
        ForeignKey("wallets.id"),
        nullable=True,
        doc="Wallet ID of parent wallet, used in multisig wallets",
    )
    children: Mapped[DbWallet] = relationship(
        # lazy="joined",
        # join_depth=2,
        doc="Wallet IDs of children wallets, used in multisig wallets",
    )
    multisig: Mapped[bool] = mapped_column(
        default=True,
        doc="Indicates if wallet is a multisig wallet. Default is True",
    )
    cosigner_id: Mapped[int] = mapped_column(
        nullable=True,
        doc="ID of cosigner of this wallet. Used in multisig wallets to differentiate between "
        "different wallets",
    )
    key_path: Mapped[str] = mapped_column(
        String(100),
        doc="Key path structure used in this wallet. Key path for multisig wallet, use to create "
        "your own non-standard key path. Key path must follow the following rules: "
        "* Path start with masterkey (m) and end with change / address_index "
        "* If accounts are used, the account level must be 3. I.e.: m/purpose/coin_type/account/ "
        "* All keys must be hardened, except for change, address_index or cosigner_id "
        " Max length of path is 8 levels",
    )
    default_account_id: Mapped[int] = mapped_column(
        nullable=True,
        doc="ID of default account for this wallet if multiple accounts are used",
    )
    discovered: Mapped[bool] = mapped_column(
        default=False, doc="If an initial scan has been run on the wallet"
    )
    ssp_peer_pubkey: Mapped[str] = mapped_column(
        String(66), default="", nullable=False, server_default="",
        doc="Peer's BTC identity compressed pubkey (hex). Used to derive "
            "wkIdentity and witnessScript for SSP relay auth.",
    )

    __table_args__ = (
        CheckConstraint(
            scheme.in_(["single", "bip32"]), name="constraint_allowed_schemes"
        ),
        CheckConstraint(
            encoding.in_(["base58"]),
            name="constraint_default_address_encodings_allowed",
        ),
        CheckConstraint(
            witness_type.in_(["legacy", "segwit", "p2sh-segwit"]),
            name="wallet_constraint_allowed_types",
        ),
    )

    # def __repr__(self):
    #     return f"<DbWallet(name='{self.name}', network='{self.network_name}', parent_id='{self.parent_id}'>"


class DbKeyMultisigChildren(Base):
    """
    Use many-to-many relationship for multisig keys. A multisig keys contains 2 or more child keys
    and a child key can be used in more then one multisig key.

    """

    __tablename__ = "key_multisig_children"

    parent_id = Column(Integer, ForeignKey("keys.id"), primary_key=True)
    child_id = Column(Integer, ForeignKey("keys.id"), primary_key=True)
    key_order = Column(Integer, Sequence("key_multisig_children_id_seq"))


class DbKey(Base):
    """
    Database definitions for keys in Sqlalchemy format

    Part of a wallet, and used by transactions

    """

    __tablename__ = "keys"
    id = Column(Integer, Sequence("key_id_seq"), primary_key=True, doc="Unique Key ID")
    parent_id = Column(
        Integer, Sequence("parent_id_seq"), doc="Parent Key ID. Used in HD wallets"
    )
    name = Column(String(80), index=True, doc="Key name string")
    account_id = Column(
        Integer, index=True, doc="ID of account if key is part of a HD structure"
    )
    depth = Column(
        Integer,
        doc="Depth of key if it is part of a HD structure. Depth=0 means masterkey, "
        "depth=1 are the masterkeys children.",
    )
    change = Column(Integer, doc="Change or normal address: Normal=0, Change=1")
    address_index = Column(
        BigInteger, doc="Index of address in HD key structure address level"
    )
    public = Column(
        LargeBinary(128), index=True, doc="Bytes representation of public key"
    )
    private = Column(
        EncryptedBinary(48), index=True, doc="Bytes representation of private key"
    )
    wif = Column(
        EncryptedString(255),
        index=True,
        doc="Public or private WIF (Wallet Import Format) representation",
    )

    compressed = Column(
        Boolean, default=True, doc="Is key compressed or not. Default is True"
    )
    key_type = Column(
        String(10),
        default="bip32",
        doc="Type of key: single, bip32 or multisig. Default is bip32",
    )
    address = Column(
        String(255),
        index=True,
        doc="Address representation of key. An cryptocurrency address is a hash of the public key",
    )
    cosigner_id = Column(
        Integer, doc="ID of cosigner, used if key is part of HD Wallet"
    )
    encoding = Column(
        String(15),
        default="base58",
        doc="Encoding used to represent address: base58 or bech32",
    )
    purpose = Column(Integer, default=44, doc="Purpose ID, default is 44")
    is_private = Column(Boolean, doc="Is key private or not?")
    path = Column(String(100), doc="String of BIP-32 key path")
    wallet_id = Column(
        Integer,
        ForeignKey("wallets.id"),
        index=True,
        doc="Wallet ID which contains this key",
    )
    wallet: Mapped[DbWallet] = relationship(
        back_populates="keys", doc="Related Wallet object"
    )
    transaction_inputs = relationship(
        "DbTransactionInput",
        cascade="all,delete",
        back_populates="key",
        doc="All DbTransactionInput objects this key is part of",
    )
    transaction_outputs = relationship(
        "DbTransactionOutput",
        cascade="all,delete",
        back_populates="key",
        doc="All DbTransactionOutput objects this key is part of",
    )
    balance = Column(
        BigInteger, default=0, doc="Total balance of UTXO's linked to this key"
    )
    used = Column(
        Boolean,
        default=False,
        doc="Has key already been used on the blockchain in as input or output? "
        "Default is False",
    )
    network_name = Column(
        String(20),
        ForeignKey("networks.name"),
        doc="Name of key network, i.e. bitcoin, litecoin, dash",
    )
    latest_txid = Column(
        LargeBinary(32), doc="TxId of latest transaction downloaded from the blockchain"
    )
    latest_tx_index = Column(
        Integer, doc="Index of latest transaction in sorted list of transactions"
    )
    network = relationship("DbNetwork", doc="DbNetwork object for this key")
    redeem_script = Column(
        LargeBinary, doc="Redeem script for P2SH multisig keys"
    )
    multisig_parents = relationship(
        "DbKeyMultisigChildren",
        backref="child_key",
        primaryjoin=id == DbKeyMultisigChildren.child_id,
        doc="List of parent keys",
    )
    multisig_children = relationship(
        "DbKeyMultisigChildren",
        backref="parent_key",
        order_by="DbKeyMultisigChildren.key_order",
        primaryjoin=id == DbKeyMultisigChildren.parent_id,
        doc="List of children keys",
    )

    __table_args__ = (
        CheckConstraint(
            key_type.in_(["single", "bip32", "multisig"]),
            name="constraint_key_types_allowed",
        ),
        CheckConstraint(
            encoding.in_(["base58"]),
            name="constraint_address_encodings_allowed",
        ),
        UniqueConstraint("wallet_id", "public", name="constraint_wallet_pubkey_unique"),
        UniqueConstraint(
            "wallet_id", "private", name="constraint_wallet_privkey_unique"
        ),
        UniqueConstraint("wallet_id", "wif", name="constraint_wallet_wif_unique"),
        UniqueConstraint(
            "wallet_id", "address", name="constraint_wallet_address_unique"
        ),
    )

    def __repr__(self):
        return "<DbKey(id='%s', name='%s')>" % (self.id, self.name)


# class TransactionType(enum.Enum):
#     """
#     Incoming or Outgoing transaction Enumeration
#     """
#     incoming = 1
#     outgoing = 2


class DbTransaction(Base):
    """
    Database definitions for transactions in Sqlalchemy format

    Refers to 1 or more keys which can be part of a wallet

    """

    __tablename__ = "transactions"
    id = Column(
        Integer,
        Sequence("transaction_id_seq"),
        primary_key=True,
        autoincrement=True,
        doc="Unique transaction index for internal usage",
    )
    txid = Column(
        LargeBinary(32), index=True, doc="Bytes representation of transaction ID"
    )
    wallet_id = Column(
        Integer,
        ForeignKey("wallets.id"),
        index=True,
        doc="ID of wallet which contains this transaction",
    )
    account_id = Column(Integer, index=True, doc="ID of account")
    wallet = relationship(
        "DbWallet",
        back_populates="transactions",
        doc="Link to Wallet object which contains this transaction",
    )
    witness_type = Column(
        String(20), default="legacy", doc="Is this a legacy or segwit transaction?"
    )
    version = Column(
        BigInteger,
        default=1,
        doc="Tranaction version. Default is 1 but some wallets use another version number",
    )
    locktime = Column(
        BigInteger,
        default=0,
        doc="Transaction level locktime. Locks the transaction until a specified block "
        "(value from 1 to 5 million) or until a certain time (Timestamp in seconds after 1-jan-1970)."
        " Default value is 0 for transactions without locktime",
    )
    date = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        doc="Date when transaction was confirmed and included in a block. "
        "Or when it was created when transaction is not send or confirmed",
    )
    coinbase = Column(
        Boolean,
        default=False,
        doc="Is True when this is a coinbase transaction, default is False",
    )
    expiry_height = Column(
        Integer,
        default=0,
        doc="Expiry height (in blocktime) for this transactions. I.e, must be confirmed before this block height."
        "Default is 0: no expiry (not version 4 transaction)",
    )
    confirmations = Column(
        Integer,
        default=0,
        doc="Number of confirmation when this transaction is included in a block. "
        "Default is 0: unconfirmed",
    )
    block_height = Column(
        Integer, index=True, doc="Number of block this transaction is included in"
    )
    size = Column(Integer, doc="Size of the raw transaction in bytes")
    fee = Column(BigInteger, doc="Transaction fee")
    inputs = relationship(
        "DbTransactionInput",
        cascade="all,delete",
        doc="List of all inputs as DbTransactionInput objects",
    )
    outputs = relationship(
        "DbTransactionOutput",
        cascade="all,delete",
        doc="List of all outputs as DbTransactionOutput objects",
    )
    status = Column(
        String(20),
        default="new",
        doc="Current status of transaction, can be one of the following: new', "
        "'unconfirmed', 'confirmed'. Default is 'new'",
    )
    is_complete = Column(
        Boolean,
        default=True,
        doc="Allow to store incomplete transactions, for instance if not all "
        "inputs are known when retrieving UTXO's",
    )
    input_total = Column(
        BigInteger,
        default=0,
        doc="Total value of the inputs of this transaction. Input total = Output total + fee. "
        "Default is 0",
    )
    output_total = Column(
        BigInteger,
        default=0,
        doc="Total value of the outputs of this transaction. Output total = Input total - fee",
    )
    network_name = Column(
        String(20),
        ForeignKey("networks.name"),
        doc="Blockchain network name of this transaction",
    )
    network = relationship("DbNetwork", doc="Link to DbNetwork object")
    raw = Column(
        LargeBinary,
        doc="Raw transaction hexadecimal string. Transaction is included in raw format on the blockchain",
    )
    verified = Column(
        Boolean, default=False, doc="Is transaction verified. Default is False"
    )

    __table_args__ = (
        UniqueConstraint(
            "wallet_id", "txid", name="constraint_wallet_transaction_hash_unique"
        ),
        CheckConstraint(
            status.in_(["new", "unconfirmed", "confirmed"]),
            name="constraint_status_allowed",
        ),
        CheckConstraint(
            witness_type.in_(["legacy", "segwit"]),
            name="transaction_constraint_allowed_types",
        ),
    )

    def __repr__(self):
        return "<DbTransaction(txid='%s', confirmations='%s')>" % (
            self.txid,
            self.confirmations,
        )


class DbTransactionInput(Base):
    """
    Transaction Input Table

    Relates to Transaction table and Key table

    """

    __tablename__ = "transaction_inputs"
    transaction_id = Column(
        Integer,
        ForeignKey("transactions.id"),
        primary_key=True,
        index=True,
        doc="Input is part of transaction with this ID",
    )
    transaction = relationship(
        "DbTransaction", back_populates="inputs", doc="Related DbTransaction object"
    )
    index_n = Column(Integer, primary_key=True, doc="Index number of transaction input")
    key_id = Column(
        Integer, ForeignKey("keys.id"), index=True, doc="ID of key used in this input"
    )
    key = relationship(
        "DbKey", back_populates="transaction_inputs", doc="Related DbKey object"
    )
    address = Column(
        String(255),
        doc="Address string of input, used if no key is associated. "
        "An cryptocurrency address is a hash of the public key or a redeemscript",
    )
    witnesses = Column(
        LargeBinary, doc="Witnesses (signatures) used in Segwit transaction inputs"
    )
    witness_type = Column(
        String(20),
        default="legacy",
        doc="Type of transaction, can be legacy, segwit or p2sh-segwit. Default is legacy",
    )
    prev_txid = Column(
        LargeBinary(32),
        doc="Transaction hash of previous transaction. Previous unspent outputs (UTXO) is spent "
        "in this input",
    )
    output_n = Column(
        BigInteger,
        doc="Output_n of previous transaction output that is spent in this input",
    )
    script = Column(
        LargeBinary, doc="Unlocking script to unlock previous locked output"
    )
    script_type = Column(
        String(20),
        default="sig_pubkey",
        doc="Unlocking script type. Can be 'coinbase', 'sig_pubkey', 'p2sh_multisig', 'signature', "
        "'unknown', 'p2sh_p2wpkh' or 'p2sh_p2wsh'. Default is sig_pubkey",
    )
    sequence = Column(
        BigInteger,
        doc="Transaction sequence number. Used for timelock transaction inputs",
    )
    value = Column(BigInteger, default=0, doc="Value of transaction input")
    double_spend = Column(
        Boolean,
        default=False,
        doc="Indicates if a service provider tagged this transaction as double spend",
    )

    __table_args__ = (
        CheckConstraint(
            witness_type.in_(["legacy", "segwit", "p2sh-segwit"]),
            name="transactioninput_constraint_allowed_types",
        ),
        UniqueConstraint(
            "transaction_id", "index_n", name="constraint_transaction_input_unique"
        ),
    )


class DbTransactionOutput(Base):
    """
    Transaction Output Table

    Relates to Transaction and Key table

    When spent is False output is considered an UTXO

    """

    __tablename__ = "transaction_outputs"
    transaction_id = Column(
        Integer,
        ForeignKey("transactions.id"),
        primary_key=True,
        index=True,
        doc="Transaction ID of parent transaction",
    )
    transaction = relationship(
        "DbTransaction", back_populates="outputs", doc="Link to transaction object"
    )
    output_n = Column(
        Integer, primary_key=True, doc="Sequence number of transaction output"
    )
    key_id = Column(
        Integer,
        ForeignKey("keys.id"),
        index=True,
        doc="ID of key used in this transaction output",
    )
    key = relationship(
        "DbKey",
        back_populates="transaction_outputs",
        doc="List of DbKey object used in this output",
    )
    address = Column(
        String(255),
        doc="Address string of output, used if no key is associated. "
        "An cryptocurrency address is a hash of the public key or a redeemscript",
    )
    script = Column(LargeBinary, doc="Locking script which locks transaction output")
    script_type = Column(
        String(20),
        default="p2pkh",
        doc="Locking script type. Can be one of these values: 'p2pkh', 'multisig', 'p2sh', 'p2pk', "
        "'nulldata', 'unknown', 'p2wpkh', 'p2wsh', 'p2tr'. Default is p2pkh",
    )
    value = Column(BigInteger, default=0, doc="Total transaction output value")
    spent = Column(
        Boolean,
        default=False,
        doc="Indicated if output is already spent in another transaction",
    )
    spending_txid = Column(
        LargeBinary(32), doc="Transaction hash of input which spends this output"
    )
    spending_index_n = Column(
        Integer, doc="Index number of transaction input which spends this output"
    )

    __table_args__ = (
        UniqueConstraint(
            "transaction_id", "output_n", name="constraint_transaction_output_unique"
        ),
    )


def db_update_version_id(db, version):
    _logger.info("Updated fluxwallet database to version %s" % version)
    db.session.query(DbConfig).filter(DbConfig.variable == "version").update(
        {DbConfig.value: version}
    )
    db.session.commit()
    return version


# def db_update(db, version_db, code_version=FLUXWALLET_VERSION):
#     # Database changes from version 0.5+
#     #
#     if version_db <= "0.6.3" and code_version > "0.6.3":
#         # Example: column = Column('latest_txid', String(32))
#         column = Column(
#             "witnesses",
#             LargeBinary,
#             doc="Witnesses (signatures) used in Segwit transaction inputs",
#         )
#         add_column(db.engine, "transaction_inputs", column)
#         # version_db = db_update_version_id(db, '0.6.4')
#     version_db = db_update_version_id(db, code_version)
#     return version_db
