#
#    fluxwallet - Python Cryptocurrency Library
#    SERVICES - Main Service connector
#    © 2017-2022 - 1200 Web Development <http://1200wd.com/>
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
from __future__ import annotations

import asyncio
import json
import logging
import secrets
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeVar, runtime_checkable

import yarl

from fluxwallet import services
from fluxwallet.blocks import Block
from fluxwallet.cache_store import CacheStore
from fluxwallet.config import (
    BLOCK_COUNT_CACHE_TIME,
    DEFAULT_NETWORK,
    FW_DATA_DIR,
    FW_INSTALL_DIR,
    MAX_TRANSACTIONS,
    SERVICE_CACHING_ENABLED,
    SERVICE_MAX_ERRORS,
    TIMEOUT_REQUESTS,
    TYPE_TEXT,
)
from fluxwallet.encoding import int_to_varbyteint, to_bytes, varstr
from fluxwallet.networks import Network
from fluxwallet.services.models import BroadcastResult, ProviderUtxo
from fluxwallet.transactions import (
    FluxTransaction,
    transaction_update_spents,
)

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Callable, Coroutine

_logger = logging.getLogger(__name__)


@runtime_checkable
class ProviderProtocol(Protocol):
    """Structural interface that all blockchain service providers must satisfy."""

    async def blockcount(self) -> int: ...
    async def getbalance(self, addresslist: str | list[str]) -> int: ...
    async def getutxos(
        self, address: str, after_txid: str = "", limit: int = 0
    ) -> list[ProviderUtxo]: ...
    async def getutxos_multi(
        self, addresslist: list[str], limit: int = 0
    ) -> list[ProviderUtxo]: ...
    async def gettransaction(self, txid: str) -> FluxTransaction: ...
    async def gettransactions(
        self, address: str, after_txid: str = "", limit: int = 50
    ) -> list[FluxTransaction]: ...
    async def gettransactions_by_txids(
        self, txids: list[str]
    ) -> tuple[list[FluxTransaction], list[str]]: ...
    def get_transactions_by_address(
        self, address: str, after_tx_index: int = 0, limit: int = 0
    ) -> AsyncGenerator[list[FluxTransaction], None]: ...
    async def getrawtransaction(self, txid: str) -> str: ...
    async def sendrawtransaction(self, rawtx: str) -> BroadcastResult: ...
    async def estimatefee(self, blocks: int = 1) -> int: ...
    async def getblock(
        self,
        blockid: str | int,
        parse_transactions: bool = True,
        page: int = 1,
        limit: int = 0,
    ) -> dict[str, object]: ...
    async def close(self) -> None: ...


T = TypeVar("T")
R = TypeVar("R")


def test_cache(
    f: Callable[..., Coroutine[object, object, T | None]],
) -> Callable[..., Coroutine[object, object, T | None]]:
    @wraps(f)
    async def inner(
        ref: Cache,
        *args: str | int | bytes | bool | None,
        **kwargs: str | int | bytes | bool | None,
    ) -> T | None:
        if await ref.cache_enabled():
            return await f(ref, *args, **kwargs)
        return None

    return inner


class SingletonNetwork(type):
    _instances: dict[tuple[str | Network, bool], Service] = {}

    def __call__(
        cls,
        *args: str | int | bool | list[str] | None,
        **kwargs: str | int | bool | list[str] | Network | None,
    ) -> Service:
        raw_network = kwargs["network"]
        if not isinstance(raw_network, (str, Network)):
            raise TypeError("network must be str or Network")
        network: str | Network = raw_network
        raw_strict = kwargs.get("strict", False)
        strict: bool = bool(raw_strict)
        key: tuple[str | Network, bool] = (network, strict)

        if key not in cls._instances:
            cls._instances[key] = super().__call__(*args, **kwargs)

        return cls._instances[key]


class ServiceError(Exception):
    def __init__(
        self,
        msg: str = "",
        provider_errors: dict[str, str] | None = None,
    ) -> None:
        self.msg: str = msg
        self.provider_errors: dict[str, str] = provider_errors or {}
        _logger.error(msg)

    def __str__(self) -> str:
        return self.msg


def provider_url_for_capability(capability: str, network: str = DEFAULT_NETWORK) -> str:
    """Get the URL of the highest-priority provider with a given capability."""
    providers_defined = None
    for base_dir in (FW_DATA_DIR, Path(FW_INSTALL_DIR, "data")):
        fn = Path(base_dir, "providers.json")
        if fn.exists():
            try:
                with fn.open("r") as f:
                    providers_defined = json.loads(f.read())
            except json.decoder.JSONDecodeError as e:
                raise ServiceError(
                    f"Error reading provider definitions from {fn}: {e}"
                )
            break

    if providers_defined is None:
        raise ServiceError(
            "providers.json not found in user config or bundled data"
        )

    matches = [
        pdef
        for pdef in providers_defined.values()
        if (pdef.get("network") == network or pdef.get("network") == "")
        and capability in pdef.get("capabilities", [])
    ]

    if not matches:
        raise ServiceError(
            f"No provider with capability '{capability}' found for network {network}"
        )

    matches.sort(key=lambda p: p.get("priority", 999))
    return matches[0]["url"]


class Service(metaclass=SingletonNetwork):
    """
    Class to connect to various cryptocurrency service providers. Use to receive network and blockchain information,
    get specific transaction information, current network fees or push a raw transaction.

    The Service class connects to 1 or more service providers at random to retrieve or send information. If a service
    providers fails to correctly respond the Service class will try another available provider.

    """

    def __init__(
        self,
        *,
        network: str | Network = DEFAULT_NETWORK,
        min_providers: int = 1,
        max_providers: int = 1,
        providers: list[str] | None = None,
        timeout: int = TIMEOUT_REQUESTS,
        cache_uri: str | None = None,
        ignore_priority: bool = False,
        exclude_providers: list[str] | None = None,
        max_errors: int = SERVICE_MAX_ERRORS,
        strict: bool = True,
    ) -> None:
        """
        Create a service object for the specified network. By default, the object connect to 1 service provider, but you
        can specify a list of providers or a minimum or maximum number of providers.

        :param network: Specify network used
        :type network: str, Network
        :param min_providers: Minimum number of providers to connect to. Default is 1. Use for instance to receive fee information from a number of providers and calculate the average fee.
        :type min_providers: int
        :param max_providers: Maximum number of providers to connect to. Default is 1.
        :type max_providers: int
        :param providers: List of providers to connect to. Default is all providers and select a provider at random.
        :type providers: list of str
        :param timeout: Timeout for web requests. Leave empty to use default from config settings
        :type timeout: int
        :param cache_uri: Database to use for caching
        :type cache_uri: str
        :param ignore_priority: Ignores provider priority if set to True. Could be used for unit testing, so no providers are missed when testing. Default is False
        :type ignore_priority: bool
        :param exclude_providers: Exclude providers in this list, can be used when problems with certain providers arise.
        :type exclude_providers: list of str
        :param strict: Strict checks of valid signatures, scripts and transactions. Normally use strict=True for wallets, transaction validations etcetera. For blockchain parsing strict=False should be used, but be sure to check warnings in the log file. Default is True.
        :type strict: bool
        """

        # this is used for blockcount - can only be called once at a time
        self.lock = asyncio.Lock()

        if not isinstance(network, Network):
            self.network = Network(network)
        else:
            self.network = network

        if min_providers > max_providers:
            max_providers = min_providers

        self.providers_defined = None
        for base_dir in (FW_DATA_DIR, Path(FW_INSTALL_DIR, "data")):
            fn = Path(base_dir, "providers.json")
            if fn.exists():
                try:
                    with fn.open("r") as f:
                        self.providers_defined = json.loads(f.read())
                except json.decoder.JSONDecodeError as e:  # pragma: no cover
                    errstr = f"Error reading provider definitions from {fn}: {e}"
                    _logger.warning(errstr)
                    raise ServiceError(errstr)
                break
        if self.providers_defined is None:
            raise ServiceError(
                "providers.json not found in user config or bundled data"
            )

        for pname, pdef in list(self.providers_defined.items()):
            url = pdef.get("url", "")
            if url:
                parsed = yarl.URL(url)
                if parsed.scheme and parsed.scheme not in ("http", "https"):
                    _logger.warning(
                        "Skipping provider %s: unsupported scheme (%s)", pname, url
                    )
                    del self.providers_defined[pname]

        provider_list = [self.providers_defined[x]["provider"] for x in self.providers_defined]
        if providers is None:
            providers = []
        if exclude_providers is None:
            exclude_providers = []
        if not isinstance(providers, list):
            providers = [providers]
        for p in providers:
            if p not in provider_list:
                raise ServiceError(
                    f"Provider '{p}' not found in provider definitions"
                )

        self.providers = {}
        for p in self.providers_defined:
            if (
                self.providers_defined[p]["network"] == network
                or self.providers_defined[p]["network"] == ""
            ) and (not providers or self.providers_defined[p]["provider"] in providers):
                self.providers.update({p: self.providers_defined[p]})
        for nop in exclude_providers:
            if nop in self.providers:
                del self.providers[nop]

        if not self.providers:
            raise ServiceError(f"No providers found for network {network}")
        self.min_providers = min_providers
        self.max_providers = max_providers
        self.results = {}
        self.errors = {}
        self.resultcount = 0
        self.max_errors = max_errors
        self.complete = None
        self.timeout = timeout
        self._blockcount_update = 0.0
        self._blockcount = 0
        self.cache = None
        self.cache_uri = cache_uri

        try:
            self.cache = Cache(self.network, db_uri=cache_uri or "")
        except Exception as e:
            self.cache = Cache(self.network, db_uri="")
            _logger.warning(f"Could not connect to cache database. Error: {e}")

        self.results_cache_n = 0
        self.ignore_priority = ignore_priority
        self.strict = strict

    def _reset_results(self) -> None:
        self.results = {}
        self.errors = {}
        self.complete = None
        self.resultcount = 0

    def _provider_order(self) -> list[str]:
        provider_lst = [
            p[0]
            for p in sorted(
                [(x, self.providers[x]["priority"]) for x in self.providers],
                key=lambda x: (x[1], secrets.SystemRandom().random()),
                reverse=True,
            )
        ]
        if self.ignore_priority:
            secrets.SystemRandom().shuffle(provider_lst)
        return provider_lst

    def _get_provider(self, sp: str) -> ProviderProtocol:
        client_module = getattr(services, self.providers[sp]["provider"])
        client_class = getattr(client_module, self.providers[sp]["client_class"])
        return client_class(
            self.network,
            self.providers[sp]["url"],
            self.providers[sp]["denominator"],
            self.providers[sp]["api_key"],
            self.providers[sp]["provider_coin_id"],
            self.providers[sp]["network_overrides"],
            self.timeout,
            self._blockcount,
            self.strict,
        )

    def _should_skip(self, sp: str) -> bool:
        if (
            sp not in ["bitcoind", "litecoind", "dashd", "dogecoind", "caching"]
            and not self.providers[sp]["url"]
            and self.network.name != "fluxwallet_test"
        ):
            return True
        return self.providers[sp]["api_key"] == "api-key-needed"

    async def _execute(
        self, caller: Callable[[ProviderProtocol], Coroutine[object, object, R]]
    ) -> R:
        """Execute a typed provider method with failover across providers."""
        self._reset_results()

        for sp in self._provider_order():
            if self.resultcount >= self.max_providers:
                break
            if self._should_skip(sp):
                continue
            try:
                provider = self._get_provider(sp)
                res = await caller(provider)
                if res is False:
                    self.errors[sp] = "Received empty response"
                    continue
                self.results[sp] = res
                self.resultcount += 1
            except Exception as e:
                err = e.msg if isinstance(e, ServiceError) else str(e)
                self.errors[sp] = err
                _logger.warning(f"Error from provider {sp}: {err}")
                if len(self.errors) >= self.max_errors:
                    _logger.warning(
                        f"Aborting, max errors exceeded: {list(self.errors.keys())}"
                    )
                    if self.results:
                        return list(self.results.values())[0]
                    raise ServiceError(
                        f"Max errors exceeded: {list(self.errors.keys())}"
                    )

        if not self.resultcount:
            raise ServiceError(
                "No successful response from any provider",
                provider_errors=dict(self.errors),
            )

        return list(self.results.values())[0]

    async def getbalance(
        self, addresslist: list[str] | str, addresses_per_request: int = 5
    ) -> int:
        """
        Get total balance for address or list of addresses

        :param addresslist: Address or list of addresses
        :type addresslist: list, str
        :param addresses_per_request: Maximum number of addresses per request. Default is 5. Use lower setting when you experience timeouts or service request errors, or higher when possible.
        :type addresses_per_request: int

        :return dict: Balance per address
        """
        if isinstance(addresslist, str):
            addresslist = [addresslist]

        tot_balance = 0
        assert self.cache is not None
        while addresslist:
            for address in addresslist:
                db_addr_result: (
                    dict[str, str | int | None] | None
                ) = await self.cache.getaddress(address)
                if db_addr_result is not None:
                    last_block = db_addr_result.get("last_block")
                    balance_val = db_addr_result.get("balance")
                    if (
                        last_block is not None
                        and isinstance(last_block, int)
                        and last_block >= await self.blockcount()
                        and balance_val is not None
                        and isinstance(balance_val, int)
                    ):
                        tot_balance += balance_val
                        addresslist.remove(address)

            al = addresslist[:addresses_per_request]
            balance = await self._execute(lambda p: p.getbalance(al))
            if balance:
                tot_balance += balance

            if len(addresslist) == 1:
                await self.cache.store_address(addresslist[0], balance=balance)

            addresslist = addresslist[addresses_per_request:]
        return tot_balance

    async def getutxos(
        self, address: str, after_txid: str = "", limit: int = MAX_TRANSACTIONS
    ) -> list[ProviderUtxo]:
        """
        Get list of unspent outputs (UTXO's) for specified address.

        Sorted from old to new, so the highest number of confirmations first.

        :param address: Address string
        :type address: str
        :param after_txid: Transaction ID of last known transaction. Only check for utxos after given tx id. Default: Leave empty to return all utxos.
        :type after_txid: str
        :param limit: Maximum number of utxo's to return. Sometimes ignored by service providers if more results are returned by default.
        :type limit: int

        :return list: UTXO's for address
        """
        if not isinstance(address, TYPE_TEXT):
            raise ServiceError("Address parameter must be of type text")

        self.results_cache_n = 0
        self.complete = True

        assert self.cache is not None
        utxos_cache: list[ProviderUtxo] = []
        if self.min_providers <= 1:
            raw_cache: list[dict[str, str | int | None]] = (
                await self.cache.getutxos(address, bytes.fromhex(after_txid)) or []
            )
            utxos_cache = [ProviderUtxo.model_validate(d) for d in raw_cache]

        if utxos_cache:
            self.results_cache_n = len(utxos_cache)

            # Last updated block does not always include spent info...
            after_txid = utxos_cache[-1].txid

        utxos = await self._execute(lambda p: p.getutxos(address, after_txid, limit))

        # Update cache_transactions_node
        tasks = []
        for utxo in utxos:
            tasks.append(self.cache.store_utxo(utxo.txid, utxo.output_n))

        await asyncio.gather(*tasks)

        if utxos and len(utxos) >= limit:
            self.complete = False
        elif not after_txid:
            balance = sum(u.value for u in utxos)
            await self.cache.store_address(address, balance=balance, n_utxos=len(utxos))

        return utxos_cache + utxos

    async def getutxos_multi(
        self, addresslist: list[str], limit: int = 0
    ) -> list[ProviderUtxo]:
        """Get UTXOs for multiple addresses in a single API call.

        :param addresslist: List of address strings
        :param limit: Maximum UTXOs to return (0 = unlimited)
        :returns: List of ProviderUtxo objects
        """
        if not addresslist:
            return []
        return await self._execute(lambda p: p.getutxos_multi(addresslist, limit))

    async def get_transaction(self, txid: str) -> FluxTransaction:
        """
        Get a transaction by its transaction hash. Convert to fluxwallet Transaction object.

        :param txid: Transaction identification hash
        :type txid: str

        :return Transaction: A single transaction object
        """
        tx: FluxTransaction | None = None
        self.results_cache_n = 0

        assert self.cache is not None
        if self.min_providers <= 1:
            cache_result = await self.cache.get_transaction(bytes.fromhex(txid))
            if isinstance(cache_result, FluxTransaction):
                tx = cache_result
                self.results_cache_n = 1

        if not tx:
            tx = await self._execute(lambda p: p.gettransaction(txid))

            if tx and tx.txid != txid:
                _logger.warning("Incorrect txid after parsing")
                tx.txid = txid

            if len(self.results) and self.min_providers <= 1:
                await self.cache.store_transaction(tx)

        return tx

    async def get_transactions(self, txids: list[str]) -> list[FluxTransaction]:
        """
        Get a transaction by its transaction hash. Convert to fluxwallet Transaction object.

        :param txid: Transaction identification hash
        :type txid: str

        :return Transaction: A single transaction object
        """

        # this is just for tests to be able to do assertions
        self.results_cache_n = 0

        cache_txs: list[FluxTransaction] = []
        provider_txs: list[FluxTransaction] = []
        cache_misses: list[str] = []

        assert self.cache is not None
        if self.min_providers <= 1:
            for txid in txids:
                cache_result = await self.cache.get_transaction(bytes.fromhex(txid))
                if isinstance(cache_result, FluxTransaction):
                    self.results_cache_n += 1
                    cache_txs.append(cache_result)
                else:
                    cache_misses.append(txid)

            txs_result, failed_txids = await self._execute(
                lambda p: p.gettransactions_by_txids(cache_misses)
            )
            txs: list[FluxTransaction] = list(txs_result)
            if failed_txids:
                _logger.warning(
                    "Failed to fetch %d transactions: %s",
                    len(failed_txids),
                    failed_txids[:5],
                )

            for tx in txs:
                if tx and tx.txid not in cache_misses:
                    _logger.warning("Incorrect txid after parsing")
                    continue
                provider_txs.append(tx)

                # what is this results thing?
                if len(self.results):
                    await self.cache.store_transaction(tx)

        return cache_txs + provider_txs

    async def get_transactions_by_address(
        self, address: str, after_tx_index: int = 0, limit: int = MAX_TRANSACTIONS
    ) -> AsyncGenerator[list[FluxTransaction], None]:
        """
        Get all transactions for specified address.

        Sorted from old to new, so transactions with highest number of confirmations first.

        :param address: Address string
        :type address: str
        :param after_txid: Transaction ID of last known transaction. Only check for transactions after given tx id. Default: Leave empty to return all transaction. If used only provide a single address
        :type after_txid: str
        :param limit: Maximum number of transactions to return
        :type limit: int

        :return list: List of Transaction objects
        """
        self._reset_results()
        self.results_cache_n = 0

        if not isinstance(address, TYPE_TEXT):
            raise ServiceError("Address parameter must be of type text")

        assert self.cache is not None
        db_addr: dict[str, str | int | None] | None = await self.cache.getaddress(
            address
        )
        txs_cache: list[FluxTransaction] = []

        # Retrieve transactions from cache
        caching_enabled = True
        if self.min_providers > 1:  # Disable cache if comparing providers
            caching_enabled = False

        if caching_enabled:
            # change this to yield
            cache_txs_result: list[FluxTransaction] = (
                await self.cache.get_transactions(address, after_tx_index, limit) or []
            )
            if cache_txs_result:
                txs_cache = cache_txs_result
                self.results_cache_n = len(txs_cache)

        if txs_cache:
            txs_cache = transaction_update_spents(txs_cache, address)
            yield txs_cache

        tx_generator = None

        cache_up_to_date = False
        if db_addr is not None:
            last_block = db_addr.get("last_block")
            if isinstance(last_block, int) and last_block >= await self.blockcount():
                cache_up_to_date = True

        # if our cache isn't up to date with the latest block, go out to service provider
        if not cache_up_to_date or not caching_enabled:
            for sp in self._provider_order():
                if self._should_skip(sp):
                    continue
                try:
                    provider = self._get_provider(sp)
                    tx_generator = provider.get_transactions_by_address(
                        address, after_tx_index, limit
                    )
                    break
                except Exception as e:
                    err = e.msg if isinstance(e, ServiceError) else str(e)
                    self.errors[sp] = err
            else:
                if self.errors:
                    raise ServiceError(
                        "No successful response from any provider",
                        provider_errors=dict(self.errors),
                    )

        if not tx_generator:
            return

        last_block = await self.blockcount()

        new_tx_count = 0
        async for txs in tx_generator:
            new_tx_count += len(txs)

            txs = transaction_update_spents(txs, address)

            if caching_enabled:
                # speed this up
                for t in txs:
                    await self.cache.store_transaction(t)

            yield txs

        if caching_enabled:
            await self.cache.store_address(
                address,
                last_block,
                last_tx_index=new_tx_count + after_tx_index,
                txs_complete=True,
            )

    async def getrawtransaction(self, txid: str) -> str:
        """
        Get a raw transaction by its transaction hash

        :param txid: Transaction identification hash
        :type txid: str

        :return str: Raw transaction as hexstring
        """
        self.results_cache_n = 0
        assert self.cache is not None
        rawtx_result: str | None = await self.cache.getrawtransaction(
            bytes.fromhex(txid)
        )
        if rawtx_result:
            self.results_cache_n = 1
            return rawtx_result

        return await self._execute(lambda p: p.getrawtransaction(txid))

    async def sendrawtransaction(self, rawtx: str) -> BroadcastResult:
        """
        Push a raw transaction to the network

        :param rawtx: Raw transaction as hexstring or bytes
        :type rawtx: str

        :return BroadcastResult: Send transaction result
        """
        return await self._execute(lambda p: p.sendrawtransaction(rawtx))

    async def estimatefee(self, blocks: int = 3, priority: str = "") -> int:
        """
        Estimate fee per kilobyte for a transaction for this network with expected confirmation within a certain
        amount of blocks

        :param blocks: Expected confirmation time in blocks. Default is 3.
        :type blocks: int
        :param priority: Priority for transaction: can be 'low', 'medium' or 'high'. Overwrites value supplied in 'blocks' argument
        :type priority: str

        :return int: Fee in the smallest network denominator (satoshi)
        """
        self.results_cache_n = 0

        if priority:
            if priority == "low":
                blocks = 10
            elif priority == "high":
                blocks = 1

        assert self.cache is not None
        if self.min_providers <= 1:  # Disable cache if comparing providers
            cached_fee = await self.cache.estimatefee(blocks)
            if isinstance(cached_fee, int) and cached_fee:
                self.results_cache_n = 1
                return cached_fee

        fee = await self._execute(lambda p: p.estimatefee(blocks))
        if not fee:  # pragma: no cover
            if self.network.fee_default:
                fee = self.network.fee_default
            else:
                raise ServiceError(
                    "Could not estimate fees, please define default fees in network settings"
                )
        if fee < self.network.fee_min:
            fee = self.network.fee_min
        elif fee > self.network.fee_max:
            fee = self.network.fee_max

        await self.cache.store_estimated_fee(blocks, fee)

        return fee

    async def store_blockcount(self, blockcount: int) -> None:
        self._blockcount_update = time.monotonic()
        self._blockcount = blockcount
        assert self.cache is not None
        await self.cache.store_blockcount(blockcount)

    def wihin_blockcount_cache_time(self) -> bool:
        now = time.monotonic()

        return not self._blockcount_update + BLOCK_COUNT_CACHE_TIME < now

    async def blockcount(self) -> int:
        """
        Get the latest block number: The block number of last block in longest chain on the Blockchain.

        Block count is cashed for BLOCK_COUNT_CACHE_TIME seconds to avoid to many calls to service providers.

        :return int:
        """

        if self.wihin_blockcount_cache_time():
            return self._blockcount
        async with self.lock:
            # first guy does the work, the rest use the cache
            if self.wihin_blockcount_cache_time():
                return self._blockcount

            self._blockcount = await self._execute(lambda p: p.blockcount())
            self._blockcount_update = time.monotonic()

            assert self.cache is not None
            # Store result in cache
            if len(self.results) and list(self.results.keys())[0] != "caching":
                await self.cache.store_blockcount(self._blockcount)
            return self._blockcount

    async def getblock(
        self,
        blockid: int | str,
        parse_transactions: bool = True,
        page: int = 1,
        limit: int | None = None,
    ) -> Block | None:
        """
        Get block with specified block height or block hash from service providers.

        If parse_transaction is set to True a list of Transaction object will be returned otherwise a
        list of transaction ID's.

        Some providers require 1 or 2 extra request per transaction, so to avoid timeouts or rate limiting errors
        you can specify a page and limit for the transaction. For instance with page=2, limit=4 only transaction
        5 to 8 are returned to the Blocks's 'transaction' attribute.

        If you only use a local bcoin or bitcoind provider, make sure you set the limit to maximum (i.e. 9999)
        because all transactions are already downloaded when fetching the block.

        >>> from fluxwallet.services.core import Service
        >>> srv = Service()
        >>> b = srv.getblock(0)
        >>> b
        <Block(000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f, 0, transactions: 1)>

        :param blockid: Hash or block height of block
        :type blockid: str, int
        :param parse_transactions: Return Transaction objects or just transaction ID's. Default is return txids.
        :type parse_transactions: bool
        :param page: Page number of transaction paging. Default is start from the beginning: 1
        :type page: int
        :param limit: Maximum amount of transaction to return. Default is 25 if parse transaction is enabled, otherwise returns all txid's (9999)
        :type limit: int

        :return Block:
        """
        if limit is None:
            limit = 25 if parse_transactions else 99999

        assert self.cache is not None
        cache_result = await self.cache.getblock(blockid)
        block: Block | None = None
        if isinstance(cache_result, Block):
            block = cache_result
        is_last_page = False

        if block:
            # Block found get transactions from cache
            cached_txs: list[FluxTransaction | str] = list(
                await self.cache.getblocktransactions(block.height, page, limit) or []
            )
            block.transactions = cached_txs
            if block.transactions:
                self.results_cache_n = 1
            is_last_page = page * limit > block.tx_count
        if (
            not block
            or (not len(block.transactions) and limit != 0)
            or (not is_last_page and len(block.transactions) < limit)
            or (
                is_last_page
                and ((page - 1) * limit - block.tx_count + len(block.transactions)) < 0
            )
        ):
            self.results_cache_n = 0
            bd = await self._execute(
                lambda p: p.getblock(blockid, parse_transactions, page, limit)
            )
            if not bd:
                return None

            block = Block(
                bd["block_hash"],
                bd["version"],
                bd["prev_block"],
                bd["merkle_root"],
                bd["time"],
                bd["bits"],
                bd["nonce"],
                bd["txs"],
                bd["height"],
                bd["depth"],
                self.network,
            )
            block.tx_count = bd["tx_count"]
            block.limit = limit
            block.page = page

            if parse_transactions and self.min_providers <= 1:
                order_n = (page - 1) * limit
                for tx in block.transactions:
                    await self.cache.store_transaction(tx, order_n)
                    order_n += 1
            self.complete = len(block.transactions) == block.tx_count
            await self.cache.store_block(block)
        return block

    async def getcacheaddressinfo(self, address: str) -> dict[str, str | int | None]:
        """
        Get address information from cache. I.e. balance, number of transactions, number of utox's, etc

        Cache will only be filled after all transactions for a specific address are retrieved (with get_transactions ie)

        :param address: address string
        :type address: str

        :return dict:
        """
        addr_dict: dict[str, str | int | None] = {"address": address}
        assert self.cache is not None
        addr_rec: dict[str, str | int | None] | None = await self.cache.getaddress(
            address
        )

        if addr_rec is not None:
            addr_dict["balance"] = addr_rec.get("balance")
            addr_dict["last_block"] = addr_rec.get("last_block")
            addr_dict["n_txs"] = addr_rec.get("n_txs")
            addr_dict["n_utxos"] = addr_rec.get("n_utxos")

        return addr_dict

    async def isspent(self, txid: str, output_n: int) -> bool:
        """
        Check if the output with provided transaction ID and output number is spent.

        :param txid: Transaction ID hex
        :type txid: str
        :param output_n: Output number
        :type output_n: int

        :return bool:
        """
        assert self.cache is not None
        cache_result = await self.cache.get_transaction(bytes.fromhex(txid))
        if (
            isinstance(cache_result, FluxTransaction)
            and len(cache_result.outputs) > output_n
            and cache_result.outputs[output_n].spent is not None
        ):
            return cache_result.outputs[output_n].spent
        return False

    async def getinputvalues(self, t: FluxTransaction) -> FluxTransaction:
        """
        Retrieve values for transaction inputs for given Transaction.

        Raw transactions as stored on the blockchain do not contain the input values but only the previous
        transaction hash and index number. This method retrieves the previous transaction and reads the value.

        :param t: Transaction
        :type t: Transaction

        :return Transaction:
        """
        prev_txs: list[FluxTransaction] = []
        for i in t.inputs:
            if not i.value:
                if i.prev_txid not in [pt.txid for pt in prev_txs]:
                    fetched = await self.get_transactions([i.prev_txid.hex()])
                    prev_txs.extend(fetched)
                    prev_t = fetched[0] if fetched else None
                else:
                    matching = [pt for pt in prev_txs if pt.txid == i.prev_txid.hex()]
                    prev_t = matching[0] if matching else None
                if prev_t is not None:
                    i.value = prev_t.outputs[i.output_n_int].value
        return t


class Cache:
    """
    Store transaction, utxo and address information in LMDB cache to increase speed and avoid duplicate calls to
    service providers.

    Once confirmed a transaction is immutable so we have to fetch it from a service provider only once. When checking
    for new transactions or utxo's for a certain address we only have to check the new blocks.

    This class is used by the Service class and normally you won't need to access it directly.

    """

    def __init__(self, network: Network, db_uri: str = "") -> None:
        """
        Open Cache class

        :param network: Specify network used
        :type network: Network
        :param db_uri: Path for LMDB cache directory
        :type db_uri: str
        """

        self.db_uri: str = db_uri
        self.network: Network = network
        self.cache: CacheStore | None = None
        self.cache_started: bool = False

    async def cache_enabled(self) -> bool:
        """
        Check if caching is enabled. Returns False if SERVICE_CACHING_ENABLED is False or no cache is available.

        :return bool:
        """
        if not self.cache_started and SERVICE_CACHING_ENABLED:
            try:
                path = (
                    self.db_uri if self.db_uri else str(Path(FW_DATA_DIR, "cache.lmdb"))
                )
                self.cache = CacheStore(path)
                self.cache_started = True
            except Exception as e:
                _logger.warning(f"Could not open CacheStore: {e}")
                return False

        return not (not SERVICE_CACHING_ENABLED or not self.cache)

    @staticmethod
    def _parse_cached_transaction(
        txid: bytes,
        tx_data: dict[str, str | int | float | bool | None],
        nodes: list[dict[str, str | int | bytes | bool | None]],
    ) -> FluxTransaction:
        """Build a FluxTransaction from cached dicts."""
        raw_locktime = tx_data.get("locktime", 0)
        locktime = raw_locktime if isinstance(raw_locktime, int) else 0
        raw_version = tx_data.get("version", 1)
        version = raw_version if isinstance(raw_version, int) else 1
        raw_network = tx_data.get("network_name", "")
        network_name = raw_network if isinstance(raw_network, str) else ""
        raw_fee = tx_data.get("fee", 0)
        fee = raw_fee if isinstance(raw_fee, int) else 0
        raw_date_val = tx_data.get("date")
        date_val: datetime | None = (
            datetime.fromisoformat(raw_date_val)
            if isinstance(raw_date_val, str)
            else None
        )
        raw_confirmations = tx_data.get("confirmations", 0)
        confirmations = raw_confirmations if isinstance(raw_confirmations, int) else 0
        raw_block_height = tx_data.get("block_height")
        block_height = raw_block_height if isinstance(raw_block_height, int) else None
        raw_witness_type = tx_data.get("witness_type", "legacy")
        witness_type = (
            raw_witness_type if isinstance(raw_witness_type, str) else "legacy"
        )

        t = FluxTransaction(
            locktime=locktime,
            version=version,
            network=network_name,
            fee=fee,
            txid=txid.hex(),
            date=date_val,
            confirmations=confirmations,
            block_height=block_height,
            status="confirmed",
            witness_type=witness_type,
        )

        for n in nodes:
            if n.get("is_input"):
                raw_ref_txid: str | int | bytes | bool | None = n.get(
                    "ref_txid", b"\x00" * 32
                )
                ref_txid_bytes: bytes
                if isinstance(raw_ref_txid, str):
                    ref_txid_bytes = bytes.fromhex(raw_ref_txid)
                elif isinstance(raw_ref_txid, bytes):
                    ref_txid_bytes = raw_ref_txid
                else:
                    ref_txid_bytes = b"\x00" * 32
                if ref_txid_bytes == b"\x00" * 32:
                    t.coinbase = True
                raw_ref_index = n.get("ref_index_n", 0)
                ref_index = raw_ref_index if isinstance(raw_ref_index, int) else 0
                raw_script = n.get("script", b"")
                script: bytes | str = (
                    raw_script if isinstance(raw_script, (bytes, str)) else b""
                )
                raw_address = n.get("address", "")
                address = raw_address if isinstance(raw_address, str) else ""
                raw_sequence = n.get("sequence", 0xFFFFFFFF)
                sequence = raw_sequence if isinstance(raw_sequence, int) else 0xFFFFFFFF
                raw_value = n.get("value", 0)
                value = raw_value if isinstance(raw_value, int) else 0
                raw_index_n = n.get("index_n", 0)
                index_n = raw_index_n if isinstance(raw_index_n, int) else 0
                raw_witnesses = n.get("witnesses", b"")
                witnesses: bytes = (
                    raw_witnesses if isinstance(raw_witnesses, bytes) else b""
                )
                t.add_input(
                    ref_txid_bytes.hex(),
                    ref_index,
                    unlocking_script=script,
                    address=address,
                    sequence=sequence,
                    value=value,
                    index_n=index_n,
                    witnesses=witnesses,
                    strict=False,
                )
            else:
                raw_ref_txid_out: str | int | bytes | bool | None = n.get("ref_txid")
                ref_txid_str: str | None
                if isinstance(raw_ref_txid_out, bytes):
                    ref_txid_str = raw_ref_txid_out.hex()
                elif isinstance(raw_ref_txid_out, str):
                    ref_txid_str = raw_ref_txid_out
                else:
                    ref_txid_str = None
                raw_out_value = n.get("value", 0)
                out_value = raw_out_value if isinstance(raw_out_value, int) else 0
                raw_out_address = n.get("address", "")
                out_address = (
                    raw_out_address if isinstance(raw_out_address, str) else ""
                )
                raw_lock_script = n.get("script", b"")
                lock_script: bytes | str = (
                    raw_lock_script
                    if isinstance(raw_lock_script, (bytes, str))
                    else b""
                )
                raw_spent = n.get("spent")
                spent = raw_spent if isinstance(raw_spent, bool) else False
                raw_out_index = n.get("index_n", 0)
                out_index = raw_out_index if isinstance(raw_out_index, int) else 0
                raw_spending_index = n.get("ref_index_n")
                spending_index = (
                    raw_spending_index if isinstance(raw_spending_index, int) else None
                )
                t.add_output(
                    out_value,
                    out_address,
                    lock_script=lock_script,
                    spent=spent,
                    output_n=out_index,
                    spending_txid=ref_txid_str,
                    spending_index_n=spending_index,
                    strict=False,
                )

        t.update_totals()
        t.size = len(t.raw())
        t.calc_weight_units()
        _logger.info(f"Retrieved transaction {t.txid} from cache")
        return t

    @test_cache
    async def get_transaction(self, txid: bytes) -> FluxTransaction | None:
        """
        Get transaction from cache. Returns None if not available.

        :param txid: Transaction identification hash
        :type txid: bytes

        :return Transaction: A single Transaction object
        """
        assert self.cache is not None
        tx_data = self.cache.get_transaction(txid)
        if not tx_data:
            return None

        # Only return if this tx belongs to our network
        if tx_data.get("network_name") and tx_data["network_name"] != self.network.name:
            return None

        nodes = self.cache.get_tx_nodes(txid)

        t = self._parse_cached_transaction(txid, tx_data, nodes)

        if t.block_height:
            bc_result = await self.blockcount()
            if isinstance(bc_result, int) and bc_result:
                t.confirmations = (bc_result - t.block_height) + 1

        return t

    @test_cache
    async def getaddress(self, address: str) -> dict[str, str | int | None] | None:
        """
        Get address information from cache.

        :param address: Address string
        :type address: str

        :return dict: Address cache data or None
        """
        assert self.cache is not None
        data = self.cache.get_address(address)
        if not data:
            return None
        if data.get("network_name") and data["network_name"] != self.network.name:
            return None
        return data

    @test_cache
    async def get_transactions(
        self, address: str, after_tx_index: int = 0, limit: int = MAX_TRANSACTIONS
    ) -> list[FluxTransaction]:
        """
        Get transactions from cache for an address. Returns empty list if none found.

        :param address: Address string
        :type address: str
        :param after_tx_index: Skip transactions before this index
        :type after_tx_index: int
        :param limit: Maximum number of transactions to return
        :type limit: int

        :return list: List of Transaction objects
        """
        db_addr = await self.getaddress(address)
        if not db_addr:
            return []

        # Scan all cached transactions to find those referencing this address
        # We iterate over all transactions and check their nodes for the address
        txs_for_address = self._find_transactions_for_address(address)

        if after_tx_index:
            # Filter to transactions at or after the given index
            txs_for_address = txs_for_address[after_tx_index:]

        txs: list[FluxTransaction] = []
        for txid, tx_data, nodes in txs_for_address:
            t = self._parse_cached_transaction(txid, tx_data, nodes)
            if t:
                if t.block_height:
                    bc_result = await self.blockcount()
                    if isinstance(bc_result, int) and bc_result:
                        t.confirmations = (bc_result - t.block_height) + 1
                txs.append(t)
                if len(txs) >= limit:
                    break

        return txs

    def _find_transactions_for_address(
        self, address: str
    ) -> list[
        tuple[
            bytes,
            dict[str, str | int | float | bool | None],
            list[dict[str, str | int | bytes | bool | None]],
        ]
    ]:
        """Scan cache for all transactions that have a node referencing the given address.

        Returns list of (txid, tx_data, nodes) sorted by block_height then order_n.
        """
        results = []
        assert self.cache is not None
        # Iterate over all transactions in the LMDB store
        with self.cache._env.begin(db=self.cache._db_transactions) as txn:
            cursor = txn.cursor()
            for raw_txid, raw_data in cursor:
                tx_data = self.cache._decrypt(raw_data)
                if (
                    tx_data.get("network_name")
                    and tx_data["network_name"] != self.network.name
                ):
                    continue
                nodes = self.cache.get_tx_nodes(raw_txid)
                for node in nodes:
                    if node.get("address") == address:
                        results.append((raw_txid, tx_data, nodes))
                        break

        # Sort by block_height, then order_n
        results.sort(
            key=lambda x: (x[1].get("block_height") or 0, x[1].get("order_n") or 0)
        )
        return results

    @test_cache
    async def getblocktransactions(
        self, height: int, page: int, limit: int
    ) -> list[FluxTransaction]:
        """
        Get range of transactions from a block

        :param height: Block height
        :type height: int
        :param page: Transaction page
        :type page: int
        :param limit: Number of transactions per page
        :type limit: int

        :return:
        """
        n_from = (page - 1) * limit
        n_to = page * limit

        assert self.cache is not None
        # Scan transactions for those at the given block height
        matching: list[
            tuple[
                bytes,
                dict[str, str | int | float | bool | None],
                list[dict[str, str | int | bytes | bool | None]],
                int,
            ]
        ] = []
        with self.cache._env.begin(db=self.cache._db_transactions) as txn:
            cursor = txn.cursor()
            for raw_txid, raw_data in cursor:
                tx_data = self.cache._decrypt(raw_data)
                if tx_data.get("block_height") == height:
                    raw_order_n = tx_data.get("order_n", 0)
                    order_n = raw_order_n if isinstance(raw_order_n, int) else 0
                    if n_from <= order_n < n_to:
                        nodes = self.cache.get_tx_nodes(raw_txid)
                        matching.append((raw_txid, tx_data, nodes, order_n))

        matching.sort(key=lambda x: x[3])

        txs: list[FluxTransaction] = []
        for raw_txid, tx_data, nodes, _ in matching:
            t = self._parse_cached_transaction(raw_txid, tx_data, nodes)
            if t:
                txs.append(t)
        return txs

    @test_cache
    async def getrawtransaction(self, txid: bytes) -> str | None:
        """
        Get a raw transaction string from cache if available.

        :param txid: Transaction identification hash
        :type txid: bytes

        :return str: Raw transaction as hexstring
        """
        assert self.cache is not None
        tx_data = self.cache.get_transaction(txid)
        if not tx_data:
            return None
        if tx_data.get("network_name") and tx_data["network_name"] != self.network.name:
            return None

        nodes = self.cache.get_tx_nodes(txid)
        t = self._parse_cached_transaction(txid, tx_data, nodes)
        return t.raw_hex()

    @test_cache
    async def getutxos(
        self, address: str, after_txid: bytes | None = None
    ) -> list[dict[str, str | int | None]]:
        """
        Get list of unspent outputs (UTXO's) for specified address from cache.

        Sorted from old to new, so highest number of confirmations first.

        :param address: Address string
        :type address: str
        :param after_txid: Transaction ID of last known transaction. Only check for utxos after given tx id. Default: Leave empty to return all utxos.
        :type after_txid: bytes

        :return dict: UTXO's per address
        """
        # Find all transactions with outputs for this address
        txs_for_address = self._find_transactions_for_address(address)

        utxos: list[dict] = []
        for txid_bytes, tx_data, nodes in txs_for_address:
            for node in nodes:
                if node.get("is_input") or node.get("address") != address:
                    continue

                if node.get("spent") is False:
                    utxos.append(
                        {
                            "address": address,
                            "txid": txid_bytes.hex(),
                            "confirmations": tx_data.get("confirmations", 0),
                            "output_n": node.get("index_n", 0),
                            "input_n": 0,
                            "block_height": tx_data.get("block_height"),
                            "fee": tx_data.get("fee", 0),
                            "size": 0,
                            "value": node.get("value", 0),
                            "script": "",
                            "date": tx_data.get("date"),
                        }
                    )
                elif node.get("spent") is None:
                    # Unknown spent status, stop here
                    return utxos

            if txid_bytes == after_txid:
                utxos = []

        return utxos

    @test_cache
    async def estimatefee(self, blocks: int) -> int | None:
        """
        Get fee estimation from cache for confirmation within specified amount of blocks.

        :param blocks: Expected confirmation time in blocks.
        :type blocks: int

        :return int: Fee in the smallest network denominator (satoshi)
        """
        if blocks <= 1:
            varname = "fee_high"
        elif blocks <= 5:
            varname = "fee_medium"
        else:
            varname = "fee_low"

        assert self.cache is not None
        value = self.cache.get_var(varname, self.network.name)
        if value:
            return int(value)
        return None

    @test_cache
    async def blockcount(self, never_expires: bool = False) -> int | None:
        """
        Get number of blocks on the current network from cache if recent data is available.

        :param never_expires: Always return latest blockcount found.
        :type never_expires: bool

        :return int:
        """
        assert self.cache is not None
        # get_var already handles TTL expiration; for never_expires we need raw access
        if never_expires:
            # Read directly, bypassing TTL check
            with self.cache._env.begin(db=self.cache._db_vars) as txn:
                raw = txn.get(self.cache._var_key("blockcount", self.network.name))
            if raw is None:
                return 0
            data = self.cache._decrypt(raw)
            raw_val = data.get("value", 0)
            return int(raw_val) if raw_val is not None else 0

        value = self.cache.get_var("blockcount", self.network.name)
        if value:
            return int(value)
        return 0

    @test_cache
    async def getblock(self, blockid: int | str) -> Block | None:
        """
        Get specific block from cache.

        :param blockid: Block height or block hash
        :type blockid: int, str

        :return Block:
        """
        assert self.cache is not None
        block_data: dict[str, object] | None = None
        if isinstance(blockid, int):
            block_data = self.cache.get_block(blockid)
            if not block_data:
                return None
            if (
                block_data.get("network_name")
                and block_data["network_name"] != self.network.name
            ):
                return None
        else:
            # Search by block hash - scan blocks
            target_hash = to_bytes(blockid)
            # Scan is acceptable here; blocks DB is small
            with self.cache._env.begin(db=self.cache._db_blocks) as txn:
                cursor = txn.cursor()
                for _, raw in cursor:
                    data = self.cache._decrypt(raw)
                    if data.get("block_hash") == target_hash:
                        block_data = data
                        break
            if not block_data:
                return None

        raw_block_hash = block_data.get("block_hash", b"")
        block_hash: bytes | str = (
            raw_block_hash if isinstance(raw_block_hash, (bytes, str)) else b""
        )
        raw_network_name = block_data.get("network_name", "")
        blk_network: str = raw_network_name if isinstance(raw_network_name, str) else ""
        raw_merkle = block_data.get("merkle_root", b"")
        merkle_root: bytes | str = (
            raw_merkle if isinstance(raw_merkle, (bytes, str)) else b""
        )
        raw_time = block_data.get("time", 0)
        blk_time: int = raw_time if isinstance(raw_time, int) else 0
        raw_nonce = block_data.get("nonce", 0)
        blk_nonce: int | bytes | str = (
            raw_nonce if isinstance(raw_nonce, (int, bytes, str)) else 0
        )
        raw_version = block_data.get("version", 1)
        blk_version: int | bytes | str = (
            raw_version if isinstance(raw_version, (int, bytes, str)) else 1
        )
        raw_prev = block_data.get("prev_block", b"")
        prev_block: bytes | str = (
            raw_prev if isinstance(raw_prev, (bytes, str)) else b""
        )
        raw_bits = block_data.get("bits", 0)
        blk_bits: int | bytes | str = (
            raw_bits if isinstance(raw_bits, (int, bytes, str)) else 0
        )

        b = Block(
            block_hash=block_hash,
            height=block_data.get("height"),
            network=blk_network,
            merkle_root=merkle_root,
            time=blk_time,
            nonce=blk_nonce,
            version=blk_version,
            prev_block=prev_block,
            bits=blk_bits,
        )
        raw_tx_count = block_data.get("tx_count", 0)
        b.tx_count = raw_tx_count if isinstance(raw_tx_count, int) else 0
        _logger.info("Retrieved block with height %d from cache" % b.height)
        return b

    @test_cache
    async def store_blockcount(self, blockcount: int | str) -> None:
        """
        Store network blockcount in cache for 60 seconds

        :param blockcount: Number of latest block
        :type blockcount: int, str

        :return:
        """
        assert self.cache is not None
        self.cache.put_var(
            "blockcount",
            self.network.name,
            str(blockcount),
            expires=datetime.now(timezone.utc) + timedelta(seconds=60),
        )

    @test_cache
    async def store_transaction(
        self, t: FluxTransaction, order_n: int | None = None
    ) -> None:
        """
        Store transaction in cache.

        :param t: Transaction
        :type t: Transaction
        :param order_n: Order in block
        :type order_n: int

        :return:
        """
        assert self.cache is not None
        # Only store complete and confirmed transactions
        if not t.txid:  # pragma: no cover
            _logger.info("Caching failure tx: Missing transaction hash")
            return
        if not t.date or not t.block_height or not t.network:
            _logger.info(
                "Caching failure tx: Incomplete transaction missing date, block height or network info"
            )
            return
        if not t.coinbase and [i for i in t.inputs if not i.value]:
            _logger.info("Caching failure tx: One the transaction inputs has value 0")
            return

        txid = bytes.fromhex(t.txid)

        # Skip if already cached
        if self.cache.get_transaction(txid):
            return

        tx_data = {
            "date": t.date.isoformat() if isinstance(t.date, datetime) else t.date,
            "confirmations": t.confirmations,
            "block_height": t.block_height,
            "network_name": t.network.name,
            "fee": t.fee,
            "order_n": order_n,
            "version": t.version_int,
            "locktime": t.locktime,
            "witness_type": t.witness_type
            if isinstance(t.witness_type, str)
            else t.witness_type.value,
            "expiry_height": t.expiry_height,
        }
        self.cache.put_transaction(txid, tx_data)

        for i in t.inputs:
            if (
                i.value is None or i.address is None or i.output_n is None
            ):  # pragma: no cover
                _logger.info(
                    "Caching failure tx: Input value, address or output_n missing"
                )
                return

            witnesses = int_to_varbyteint(len(i.witnesses)) + b"".join(
                [bytes(varstr(w)) for w in i.witnesses]
            )

            node_data = {
                "address": i.address,
                "value": i.value,
                "ref_txid": i.prev_txid
                if isinstance(i.prev_txid, bytes)
                else bytes.fromhex(i.prev_txid),
                "ref_index_n": i.output_n_int,
                "script": i.unlocking_script
                if isinstance(i.unlocking_script, bytes)
                else bytes(i.unlocking_script)
                if i.unlocking_script
                else b"",
                "sequence": i.sequence,
                "witnesses": witnesses,
            }
            self.cache.put_tx_node(txid, i.index_n, True, node_data)

        for o in t.outputs:
            if (
                o.value is None or o.address is None or o.output_n is None
            ):  # pragma: no cover
                _logger.info(
                    "Caching failure tx: Output value, address or output_n missing"
                )
                return

            node_data = {
                "address": o.address,
                "value": o.value,
                "spent": o.spent,
                "ref_txid": (
                    None
                    if not o.spending_txid
                    else (
                        bytes.fromhex(o.spending_txid)
                        if isinstance(o.spending_txid, str)
                        else o.spending_txid
                    )
                ),
                "ref_index_n": o.spending_index_n,
                "script": o.lock_script
                if isinstance(o.lock_script, bytes)
                else bytes(o.lock_script)
                if o.lock_script
                else b"",
            }
            self.cache.put_tx_node(txid, o.output_n, False, node_data)

        _logger.info(f"Added transaction {t.txid} to cache")

    @test_cache
    async def store_utxo(self, txid: str, index_n: int) -> None:
        """
        Mark a transaction output as unspent in cache.

        :param txid: Transaction ID
        :type txid: str
        :param index_n: Index number of output
        :type index_n: int

        :return:
        """
        assert self.cache is not None
        txid_bytes = bytes.fromhex(txid)
        node = self.cache.get_tx_node(txid_bytes, index_n, False)
        if node:
            node["spent"] = False
            self.cache.put_tx_node(txid_bytes, index_n, False, node)

    @test_cache
    async def store_address(
        self,
        address: str,
        last_block: int | None = None,
        balance: int = 0,
        n_utxos: int | None = None,
        txs_complete: bool = False,
        last_txid: bytes | None = None,
        last_tx_index: int | None = None,
    ) -> None:
        """
        Store address information in cache.

        :param address: Address string
        :type address: str
        :param last_block: Number of last block retrieved
        :type last_block: int
        :param balance: Total balance of address in satoshis
        :type balance: int
        :param n_utxos: Total number of UTXO's for this address
        :type n_utxos: int
        :param txs_complete: True if all transactions for this address are cached
        :type txs_complete: bool
        :param last_txid: Transaction ID of last downloaded transaction
        :type last_txid: bytes
        :param last_tx_index: Index of last transaction
        :type last_tx_index: int

        :return:
        """
        n_txs = None

        if txs_complete:
            # Count transactions and utxos for this address by scanning cache
            txs_for_address = self._find_transactions_for_address(address)
            n_txs = len(txs_for_address)

            if n_utxos is None:
                unspent_count = 0
                has_unknown_spent = False
                for _, _, nodes in txs_for_address:
                    for node in nodes:
                        if node.get("is_input") or node.get("address") != address:
                            continue
                        if node.get("spent") is False:
                            unspent_count += 1
                        elif node.get("spent") is None:
                            has_unknown_spent = True
                n_utxos = None if has_unknown_spent else unspent_count

            if not balance:
                # Calculate balance from inputs and outputs
                total_in = 0
                total_out = 0
                for _, _, nodes in txs_for_address:
                    for node in nodes:
                        if node.get("address") != address:
                            continue
                        raw_node_val = node.get("value", 0)
                        node_val = raw_node_val if isinstance(raw_node_val, int) else 0
                        if node.get("is_input"):
                            total_in += node_val
                        else:
                            total_out += node_val
                balance = total_out - total_in

        existing_result = await self.getaddress(address)
        existing: dict[str, str | int | None] | None = (
            existing_result if isinstance(existing_result, dict) else None
        )

        assert self.cache is not None
        addr_data: dict[str, str | int | None] = {
            "network_name": self.network.name,
            "last_block": last_block
            if last_block
            else (existing.get("last_block") if existing else None),
            "balance": balance
            if balance is not None
            else (existing.get("balance") if existing else None),
            "n_utxos": n_utxos
            if n_utxos is not None
            else (existing.get("n_utxos") if existing else None),
            "n_txs": n_txs
            if n_txs is not None
            else (existing.get("n_txs") if existing else None),
            "last_txid": (
                last_txid.hex() if isinstance(last_txid, bytes) else last_txid
            )
            if last_txid is not None
            else (existing.get("last_txid") if existing else None),
            "last_tx_index": last_tx_index
            if last_tx_index is not None
            else (existing.get("last_tx_index") if existing else None),
        }
        self.cache.put_address(address, addr_data)

    @test_cache
    async def store_estimated_fee(self, blocks: int, fee: int) -> None:
        """
        Store estimated fee in cache.

        :param blocks: Confirmation within x blocks
        :type blocks: int
        :param fee: Estimated fee in satoshis
        :type fee: int

        :return:
        """
        if blocks <= 1:
            varname = "fee_high"
        elif blocks <= 5:
            varname = "fee_medium"
        else:
            varname = "fee_low"

        assert self.cache is not None
        self.cache.put_var(
            varname,
            self.network.name,
            str(fee),
            expires=datetime.now(timezone.utc) + timedelta(seconds=600),
        )

    @test_cache
    async def store_block(self, block: Block) -> None:
        """
        Store block in cache.

        :param block: Block
        :type block: Block

        :return:
        """
        # Genesis block exception
        if (
            not (
                block.height
                and block.block_hash
                and block.prev_block
                and block.merkle_root
                and block.bits
                and block.version
            )
            and block.block_hash != b"\x00\x00\x00\x00\x00\x19\xd6h\x9c\x08Z\xe1e\x83\x1e\x93O\xf7c\xaeF" b"\xa2\xa6\xc1r\xb3\xf1\xb6\n\x8c\xe2o"
        ):  # Bitcoin genesis block
            _logger.info("Caching failure block: incomplete data")
            return

        assert self.cache is not None
        block_data = {
            "block_hash": block.block_hash,
            "network_name": self.network.name,
            "version": block.version_int,
            "prev_block": block.prev_block,
            "bits": block.bits_int,
            "merkle_root": block.merkle_root,
            "nonce": block.nonce_int,
            "time": block.time,
            "tx_count": block.tx_count,
            "height": block.height,
        }
        if block.height is not None:
            self.cache.put_block(block.height, block_data)
        _logger.info("Stored block %d in cache" % block.height)
