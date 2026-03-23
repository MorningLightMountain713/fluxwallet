"""
Flux service provider using the flux-blockchain-explorer API (ClickHouse-backed).

Primary endpoint: the FluxIndexer REST API (v1).
"""

from __future__ import annotations

import asyncio
import collections.abc
import logging
import re
import ssl
from decimal import Decimal

import certifi
import httpx
import yarl

from fluxwallet.config import TIMEOUT_REQUESTS
from fluxwallet.networks import Network
from fluxwallet.transactions import FluxTransaction, Input, Output

_logger = logging.getLogger(__name__)

PROVIDERNAME = "flux_explorer"

# Concurrency limit for parallel fetches.
_CONCURRENCY = 10
# Maximum batch size for transaction batch endpoint.
_BATCH_SIZE = 100

_BASE58_RE = re.compile(r"^[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]{25,35}$")
_TXID_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_MAX_MONEY = 440_000_000 * 100_000_000


def _validate_address(address: str) -> None:
    if not _BASE58_RE.match(address):
        raise ValueError(f"Invalid address format: {address!r}")


def _validate_utxo(u: dict[str, str | int]) -> bool:
    txid = u.get("txid", "")
    if not _TXID_RE.match(str(txid)):
        _logger.warning("Skipping UTXO with invalid txid: %s", txid)
        return False
    vout = u.get("vout")
    if not isinstance(vout, int) or vout < 0:
        _logger.warning("Skipping UTXO with invalid vout: %s", vout)
        return False
    sats = u.get("valueSat")
    if not isinstance(sats, (int, str)):
        _logger.warning("Skipping UTXO with invalid value: %s", sats)
        return False
    sats_int = int(sats)
    if sats_int <= 0 or sats_int > _MAX_MONEY:
        _logger.warning("Skipping UTXO with invalid value: %s", sats_int)
        return False
    return True


class ClientError(Exception):
    """Error raised by the FluxExplorer service client."""

    def __init__(self, msg: str = "") -> None:
        self.msg: str = msg
        _logger.warning(msg)

    def __str__(self) -> str:
        return self.msg


class FluxExplorerClient:
    """Async client for the flux-blockchain-explorer API (v1).

    Uses the ClickHouse-backed FluxIndexer REST API. All methods are async.
    """

    def __init__(
        self,
        network: str | Network,
        base_url: str,
        denominator: int = 100_000_000,
        api_key: str = "",
        provider_coin_id: str = "",
        network_overrides: dict[str, str] | None = None,
        timeout: int = TIMEOUT_REQUESTS,
        latest_block: int | None = None,
        strict: bool = True,
    ) -> None:
        if not isinstance(network, Network):
            self.network = Network(network)
        else:
            self.network = network
        self.base_url = base_url.rstrip("/")
        parsed = yarl.URL(self.base_url)
        if parsed.scheme != "https":
            raise ValueError(f"FluxExplorerClient requires HTTPS, got: {self.base_url}")
        self.provider = PROVIDERNAME
        self.units = denominator
        self.timeout = timeout
        self.latest_block = latest_block
        ssl_ctx = ssl.create_default_context(cafile=certifi.where())
        self._client = httpx.AsyncClient(
            verify=ssl_ctx,
            timeout=timeout,
            headers={"Accept": "application/json"},
        )

    # --- HTTP helpers ---

    async def _get(self, path: str) -> dict[str, object] | list[object] | int | str:
        """GET request to the FluxIndexer API.

        :param path: API path (appended to base_url/api/v1)
        :returns: Parsed JSON response
        :raises ClientError: On HTTP errors or connection failures
        """
        url = f"{self.base_url}/api/v1{path}"
        try:
            response = await self._client.get(url)
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as e:
            msg = str(e)
            try:
                msg = e.response.text
            except Exception:
                pass
            raise ClientError(f"HTTP {e.response.status_code} from {url}: {msg}")
        except httpx.RequestError as e:
            raise ClientError(f"Request failed for {url}: {e}")

    async def _post(
        self, path: str, data: dict[str, object]
    ) -> dict[str, object]:
        """POST request to the FluxIndexer API.

        :param path: API path (appended to base_url/api/v1)
        :param data: JSON body
        :returns: Parsed JSON response
        :raises ClientError: On HTTP errors or connection failures
        """
        url = f"{self.base_url}/api/v1{path}"
        try:
            response = await self._client.post(url, json=data)
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as e:
            msg = str(e)
            try:
                msg = e.response.text
            except Exception:
                pass
            raise ClientError(f"HTTP {e.response.status_code} from {url}: {msg}")
        except httpx.RequestError as e:
            raise ClientError(f"Request failed for {url}: {e}")

    # --- Blockchain queries ---

    async def blockcount(self) -> int:
        """Get the current block height.

        Uses /api/v1/status which returns indexer.currentHeight.

        :returns: Current block height
        """
        result = await self._get("/status")
        if not isinstance(result, dict):
            raise ClientError("Unexpected /api/v1/status response type")
        indexer = result.get("indexer")
        if not isinstance(indexer, dict):
            raise ClientError("No indexer data in /api/v1/status response")
        height = indexer.get("currentHeight")
        if height is None:
            raise ClientError("No currentHeight in /api/v1/status response")
        return int(height)

    async def getblock(
        self, blockid: str | int, parse_transactions: bool = True, page: int = 1, limit: int = 0
    ) -> dict[str, object]:
        """Get block data by height or hash.

        :param blockid: Block height (int) or hash (str)
        :param parse_transactions: If True, include transaction details
        :param page: Page number (unused, for API compat)
        :param limit: Limit (unused, for API compat)
        :returns: Block data dict
        """
        result = await self._get(f"/blocks/{blockid}")
        if not isinstance(result, dict):
            raise ClientError(f"Unexpected block response type: {type(result)}")
        return result

    # --- Address queries ---

    async def getbalance(self, addresslist: str | list[str]) -> int:
        """Get balance for an address in satoshis.

        :param addresslist: Single address string or list of addresses
        :returns: Balance in satoshis
        """
        if isinstance(addresslist, list):
            total = 0
            for addr in addresslist:
                total += await self.getbalance(addr)
            return total
        _validate_address(addresslist)
        result = await self._get(f"/addresses/{addresslist}")
        if not isinstance(result, dict):
            raise ClientError(f"Unexpected address response type: {type(result)}")
        balance = result.get("balance", "0")
        return int(balance)

    async def getutxos(
        self,
        address: str,
        after_txid: str = "",
        limit: int = 0,
    ) -> list[dict[str, str | int | None]]:
        """Get unspent transaction outputs for an address.

        :param address: Flux address (t1... or t3...)
        :param after_txid: Only return UTXOs after this txid (unused, for API compat)
        :param limit: Maximum number of UTXOs to return (0 = unlimited)
        :returns: List of UTXO dicts in wallet-expected format
        """
        _validate_address(address)
        raw = await self._get(f"/addresses/{address}/utxos")
        if not isinstance(raw, dict):
            raise ClientError(f"Unexpected UTXO response type: {type(raw)}")
        raw_utxos = raw.get("utxos", [])
        if not isinstance(raw_utxos, list):
            raise ClientError(f"Unexpected utxos field type: {type(raw_utxos)}")

        utxos: list[dict[str, str | int | None]] = []
        for u in raw_utxos:
            if not isinstance(u, dict):
                continue
            if not _validate_utxo(u):
                continue
            sats = int(u["valueSat"])
            utxos.append({
                "address": address,
                "txid": str(u["txid"]),
                "output_n": int(u["vout"]),
                "value": sats,
                "script": "",
                "confirmations": int(u.get("blockHeight", 0)),
            })
            if limit and len(utxos) >= limit:
                break

        return utxos

    async def getutxos_multi(
        self,
        addresslist: list[str],
        limit: int = 0,
    ) -> list[dict[str, str | int | None]]:
        """Get UTXOs for multiple addresses.

        The explorer API does not have a multi-address UTXO endpoint,
        so we query each address individually (concurrently).

        :param addresslist: List of Flux addresses
        :param limit: Maximum UTXOs to return (0 = unlimited)
        :returns: List of UTXO dicts in wallet-expected format
        """
        if not addresslist:
            return []

        for addr in addresslist:
            _validate_address(addr)

        sem = asyncio.Semaphore(_CONCURRENCY)

        async def _fetch(addr: str) -> list[dict[str, str | int | None]]:
            async with sem:
                return await self.getutxos(addr)

        results = await asyncio.gather(
            *[_fetch(addr) for addr in addresslist],
            return_exceptions=True,
        )

        utxos: list[dict[str, str | int | None]] = []
        for addr, result in zip(addresslist, results):
            if isinstance(result, BaseException):
                _logger.warning("Failed to fetch UTXOs for %s: %s", addr, result)
                continue
            utxos.extend(result)
            if limit and len(utxos) >= limit:
                return utxos[:limit]

        return utxos

    # --- Transaction queries ---

    async def gettransaction(self, txid: str) -> FluxTransaction:
        """Get a transaction by txid.

        The explorer returns full transaction data in JSON with vin/vout.
        Parses into a FluxTransaction object.

        :param txid: Transaction ID
        :returns: Parsed FluxTransaction
        """
        tx_data = await self._get(f"/transactions/{txid}")
        if not isinstance(tx_data, dict):
            raise ClientError(f"Unexpected tx response type: {type(tx_data)}")

        # Try to get raw hex for proper parsing
        raw_hex = ""
        if tx_data.get("hex"):
            raw_hex = str(tx_data["hex"])
        else:
            # Request with includeHex=true
            tx_hex_data = await self._get(f"/transactions/{txid}?includeHex=true")
            if isinstance(tx_hex_data, dict) and tx_hex_data.get("hex"):
                raw_hex = str(tx_hex_data["hex"])
                # Merge any additional data
                tx_data = tx_hex_data

        if raw_hex:
            t = FluxTransaction.parse_hex(
                raw_hex,
                network=self.network.name,
            )
        else:
            # Fallback: construct from decoded JSON data
            t = self._build_transaction_from_explorer(tx_data)

        t.txid = str(tx_data.get("txid", txid))
        t.date = None
        t.confirmations = int(tx_data.get("confirmations", 0))
        t.status = "confirmed" if t.confirmations else "unconfirmed"
        t.block_height = tx_data.get("blockHeight")
        fees_raw = tx_data.get("fees", "0")
        t.fee = int(Decimal(str(fees_raw)) * self.units)

        return t

    async def gettransactions(
        self,
        address: str,
        after_txid: str = "",
        limit: int = 50,
    ) -> list[FluxTransaction]:
        """Get transactions for an address using cursor-based pagination.

        :param address: Flux address
        :param after_txid: Only return transactions after this txid
        :param limit: Maximum number of transactions
        :returns: List of FluxTransaction objects
        """
        _validate_address(address)
        transactions: list[FluxTransaction] = []
        cursor_height: int | None = None
        cursor_txid: str | None = None
        found_after = not bool(after_txid)

        while True:
            url = f"/addresses/{address}/transactions?limit={min(limit * 2, 100)}"
            if cursor_height is not None and cursor_txid is not None:
                url += f"&cursorHeight={cursor_height}&cursorTxid={cursor_txid}"

            result = await self._get(url)
            if not isinstance(result, dict):
                break

            txs = result.get("transactions", [])
            if not isinstance(txs, list) or not txs:
                break

            for tx_data in txs:
                if not isinstance(tx_data, dict):
                    continue
                txid = str(tx_data.get("txid", ""))
                if not found_after:
                    if txid == after_txid:
                        found_after = True
                    continue

                transactions.append(self._parse_address_tx(tx_data, address))

                if len(transactions) >= limit:
                    return transactions

            # Check for next cursor
            next_cursor = result.get("nextCursor")
            if not isinstance(next_cursor, dict):
                break
            cursor_height = next_cursor.get("height")
            cursor_txid = next_cursor.get("txid")
            if cursor_height is None or cursor_txid is None:
                break

        return transactions

    async def get_transactions_by_address(
        self,
        address: str,
        after_tx_index: int = 0,
        limit: int = 0,
    ) -> collections.abc.AsyncGenerator[list[FluxTransaction], None]:
        """Async generator yielding transaction batches for an address.

        Uses cursor-based pagination from the explorer API.

        :param address: Flux address
        :param after_tx_index: Number of transactions already known (skip)
        :param limit: Maximum new transactions to return (0 = all)
        :yields: List[FluxTransaction] per batch
        """
        _validate_address(address)

        # Get total transaction count to determine how many to skip/fetch.
        addr_result = await self._get(f"/addresses/{address}")
        if not isinstance(addr_result, dict):
            return
        total_txs = int(addr_result.get("txs", 0))

        new_txs = total_txs - after_tx_index
        if new_txs <= 0:
            return

        if limit:
            new_txs = min(new_txs, limit)

        total_yielded = 0
        cursor_height: int | None = None
        cursor_txid: str | None = None
        # Skip the first after_tx_index transactions using offset
        offset = after_tx_index if after_tx_index > 0 else 0
        first_request = True

        while total_yielded < new_txs:
            batch_limit = min(100, new_txs - total_yielded)
            url = f"/addresses/{address}/transactions?limit={batch_limit}"
            if cursor_height is not None and cursor_txid is not None:
                url += f"&cursorHeight={cursor_height}&cursorTxid={cursor_txid}"
            elif first_request and offset > 0:
                url += f"&offset={offset}"
            first_request = False

            try:
                result = await self._get(url)
            except Exception as e:
                _logger.warning(
                    "Failed to fetch tx page for %s: %s", address, e
                )
                break

            if not isinstance(result, dict):
                break

            txs = result.get("transactions", [])
            if not isinstance(txs, list) or not txs:
                break

            batch: list[FluxTransaction] = []
            for tx_data in txs:
                if not isinstance(tx_data, dict):
                    continue
                batch.append(self._parse_address_tx(tx_data, address))

            total_yielded += len(batch)

            if batch:
                yield batch

            if limit and total_yielded >= limit:
                return

            # Advance cursor
            next_cursor = result.get("nextCursor")
            if not isinstance(next_cursor, dict):
                break
            cursor_height = next_cursor.get("height")
            cursor_txid = next_cursor.get("txid")
            if cursor_height is None or cursor_txid is None:
                break

    async def gettransactions_by_txids(
        self, txids: list[str]
    ) -> tuple[list[FluxTransaction], list[str]]:
        """Fetch multiple transactions using the batch endpoint.

        Returns (successful_transactions, failed_txids) so callers can
        retry or log failures without losing the successful results.
        """
        if not txids:
            return [], []

        succeeded: list[FluxTransaction] = []
        failed: list[str] = []

        # Process in batches of _BATCH_SIZE (API limit is 100)
        for i in range(0, len(txids), _BATCH_SIZE):
            batch_txids = txids[i : i + _BATCH_SIZE]
            try:
                result = await self._post(
                    "/transactions/batch", {"txids": batch_txids}
                )
                if not isinstance(result, dict):
                    failed.extend(batch_txids)
                    continue

                batch_txs = result.get("transactions", [])
                if not isinstance(batch_txs, list):
                    failed.extend(batch_txids)
                    continue

                for tx_data in batch_txs:
                    if not isinstance(tx_data, dict):
                        continue
                    if tx_data.get("error"):
                        failed.append(str(tx_data.get("txid", "")))
                        continue
                    try:
                        t = self._build_transaction_from_explorer(tx_data)
                        t.txid = str(tx_data.get("txid", ""))
                        t.confirmations = int(tx_data.get("confirmations", 0))
                        t.status = "confirmed" if t.confirmations else "unconfirmed"
                        t.block_height = tx_data.get("blockHeight", tx_data.get("block_height"))
                        fees_raw = tx_data.get("fees", "0")
                        t.fee = int(Decimal(str(fees_raw)) * self.units)
                        succeeded.append(t)
                    except Exception as e:
                        _logger.warning(
                            "Failed to parse tx %s: %s",
                            tx_data.get("txid", ""),
                            e,
                        )
                        failed.append(str(tx_data.get("txid", "")))

            except Exception as e:
                _logger.warning("Batch tx fetch failed: %s", e)
                failed.extend(batch_txids)

        return succeeded, failed

    async def getrawtransaction(self, txid: str) -> str:
        """Get raw transaction hex by txid.

        Requests the transaction with includeHex=true.

        :param txid: Transaction ID
        :returns: Raw hex string (empty if unavailable)
        """
        try:
            result = await self._get(f"/transactions/{txid}?includeHex=true")
            if isinstance(result, dict):
                return str(result.get("hex", ""))
        except ClientError:
            pass
        return ""

    # --- Transaction parsing ---

    def _parse_address_tx(
        self, tx_data: dict[str, object], address: str
    ) -> FluxTransaction:
        """Parse a transaction from the address transactions endpoint.

        The address transactions endpoint returns summary data (direction,
        receivedValue, sentValue) without full vin/vout. We construct a
        minimal FluxTransaction with the metadata available.
        """
        t = FluxTransaction(
            inputs=[],
            outputs=[],
            network=self.network.name,
        )
        t.txid = str(tx_data.get("txid", ""))
        t.confirmations = int(tx_data.get("confirmations", 0))
        t.status = "confirmed" if t.confirmations else "unconfirmed"
        t.block_height = tx_data.get("blockHeight")
        fees_raw = tx_data.get("feeValue", "0")
        t.fee = int(Decimal(str(fees_raw)))
        return t

    def _build_transaction_from_explorer(
        self, tx_data: dict[str, object]
    ) -> FluxTransaction:
        """Build a FluxTransaction from explorer API decoded transaction data.

        :param tx_data: Decoded transaction dict from /api/v1/transactions/:txid
        :returns: FluxTransaction object
        """
        inputs: list[Input] = []
        vin_list = tx_data.get("vin", [])
        if isinstance(vin_list, list):
            for vin in vin_list:
                if not isinstance(vin, dict):
                    continue
                # Skip coinbase inputs
                if vin.get("coinbase"):
                    continue
                addresses = vin.get("addresses", [])
                addr = ""
                if isinstance(addresses, list) and addresses:
                    addr = str(addresses[0])
                elif vin.get("addr"):
                    addr = str(vin["addr"])
                value_raw = vin.get("value", "0")
                value = int(Decimal(str(value_raw)) * self.units)
                inp = Input(
                    prev_txid=str(vin.get("txid", "")),
                    output_n=int(vin.get("vout", 0)),
                    value=value,
                    address=addr,
                    witness_type="legacy",
                )
                inputs.append(inp)

        outputs: list[Output] = []
        vout_list = tx_data.get("vout", [])
        if isinstance(vout_list, list):
            for vout in vout_list:
                if not isinstance(vout, dict):
                    continue
                script_pub_key = vout.get("scriptPubKey", {})
                if not isinstance(script_pub_key, dict):
                    script_pub_key = {}
                addresses = script_pub_key.get("addresses", [])
                addr = addresses[0] if isinstance(addresses, list) and addresses else ""
                value_raw = vout.get("value", "0")
                value = int(Decimal(str(value_raw)) * self.units)
                if value < 0 or value > _MAX_MONEY:
                    raise ValueError(f"API returned invalid output value: {value}")
                lock_script_hex = str(script_pub_key.get("hex", ""))
                out = Output(
                    value=value,
                    address=str(addr),
                    lock_script=bytes.fromhex(lock_script_hex) if lock_script_hex else b"",
                    network=self.network.name,
                    output_n=int(vout.get("n", 0)),
                )
                outputs.append(out)

        version = int(tx_data.get("version", 4))
        locktime = int(tx_data.get("lockTime", tx_data.get("locktime", 0)))

        return FluxTransaction(
            inputs=inputs,
            outputs=outputs,
            network=self.network.name,
            version=version,
            locktime=locktime,
        )

    # --- Broadcasting ---

    async def sendrawtransaction(self, rawtx: str) -> dict[str, str]:
        """Broadcast a raw transaction.

        :param rawtx: Transaction hex string
        :returns: Dict with 'txid' key
        :raises ClientError: If broadcast fails
        """
        result = await self._post("/transactions/broadcast", {"rawtx": rawtx})
        txid = result.get("txid")
        if not txid:
            raise ClientError(f"No txid in broadcast response: {result}")
        return {"txid": str(txid)}

    # --- Fee estimation ---

    async def estimatefee(self, blocks: int = 1) -> int:
        """Estimate fee rate for Flux transactions.

        Flux uses a fixed fee rate of 1 sat/byte.

        :param blocks: Target confirmation blocks (unused for Flux)
        :returns: Fee rate in satoshis per KB
        """
        return 1000  # 1 sat/byte = 1000 sat/KB

    # --- Sapling-specific endpoints ---

    async def get_sapling_commitments(
        self, from_height: int, to_height: int, limit: int = 10000
    ) -> list[dict[str, str | int]]:
        """Get Sapling note commitments for a height range.

        :param from_height: Start block height (inclusive)
        :param to_height: End block height (inclusive)
        :param limit: Maximum commitments to return
        :returns: List of commitment dicts with block_height, txid,
                  output_index, cmu, ephemeral_key, enc_ciphertext, timestamp
        """
        result = await self._get(
            f"/sapling/commitments?from={from_height}&to={to_height}&limit={limit}"
        )
        if not isinstance(result, dict):
            raise ClientError(f"Unexpected commitments response type: {type(result)}")
        commitments = result.get("commitments", [])
        if not isinstance(commitments, list):
            raise ClientError(f"Unexpected commitments field type: {type(commitments)}")
        return commitments

    async def get_sapling_nullifiers(
        self, from_height: int, to_height: int, limit: int = 10000
    ) -> list[dict[str, str | int]]:
        """Get Sapling nullifiers for a height range.

        :param from_height: Start block height (inclusive)
        :param to_height: End block height (inclusive)
        :param limit: Maximum nullifiers to return
        :returns: List of nullifier dicts with block_height, txid,
                  spend_index, nullifier, anchor, timestamp
        """
        result = await self._get(
            f"/sapling/nullifiers?from={from_height}&to={to_height}&limit={limit}"
        )
        if not isinstance(result, dict):
            raise ClientError(f"Unexpected nullifiers response type: {type(result)}")
        nullifiers = result.get("nullifiers", [])
        if not isinstance(nullifiers, list):
            raise ClientError(f"Unexpected nullifiers field type: {type(nullifiers)}")
        return nullifiers

    async def get_sapling_tree_state(self, height: int) -> dict[str, str | int]:
        """Get Sapling tree root at a given block height.

        :param height: Block height
        :returns: Dict with height and sapling_root
        """
        result = await self._get(f"/sapling/tree-state/{height}")
        if not isinstance(result, dict):
            raise ClientError(f"Unexpected tree-state response type: {type(result)}")
        return result

    # --- Cleanup ---

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        await self._client.aclose()
