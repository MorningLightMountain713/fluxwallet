"""
Flux service provider using the Insight API (bitcore-node compatible).

Primary endpoint: explorer.runonflux.io (same backend as SSP wallet).
"""

from __future__ import annotations

import logging
from decimal import Decimal

import httpx

from fluxwallet.config.config import TIMEOUT_REQUESTS
from fluxwallet.networks import Network
from fluxwallet.transactions import FluxTransaction, Input, Output

_logger = logging.getLogger(__name__)

PROVIDERNAME = "flux"


class ClientError(Exception):
    """Error raised by the Flux service client."""

    def __init__(self, msg: str = ""):
        self.msg = msg
        _logger.warning(msg)

    def __str__(self) -> str:
        return self.msg


class FluxClient:
    """Async client for the Flux Insight API.

    Uses the same Insight-compatible API as the SSP wallet
    (explorer.runonflux.io). All methods are async.
    """

    def __init__(
        self,
        network: str,
        base_url: str,
        denominator: int,
        api_key: str = "",
        provider_coin_id: str = "",
        network_overrides: dict | None = None,
        timeout: int = TIMEOUT_REQUESTS,
        latest_block: int | None = None,
        strict: bool = True,
    ):
        if not isinstance(network, Network):
            self.network = Network(network)
        else:
            self.network = network
        self.base_url = base_url.rstrip("/")
        self.provider = PROVIDERNAME
        self.units = denominator
        self.timeout = timeout
        self.latest_block = latest_block
        self._client = httpx.AsyncClient(
            timeout=timeout,
            headers={"Accept": "application/json"},
        )

    async def _get(self, path: str) -> dict | list | int | str:
        """Make a GET request to the Insight API.

        :param path: API path (appended to base_url/api)
        :returns: Parsed JSON response
        :raises ClientError: On HTTP errors or connection failures
        """
        url = f"{self.base_url}/api{path}"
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

    async def _post(self, path: str, data: dict) -> dict:
        """Make a POST request to the Insight API.

        :param path: API path (appended to base_url/api)
        :param data: JSON body
        :returns: Parsed JSON response
        :raises ClientError: On HTTP errors or connection failures
        """
        url = f"{self.base_url}/api{path}"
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

        Uses /api/sync which returns {height, status, ...}.

        :returns: Current block height
        """
        result = await self._get("/sync")
        height = result.get("height")
        if height is None:
            raise ClientError("No height in /api/sync response")
        return int(height)

    async def getblock(
        self, block_hash: str, parse_transactions: bool = False
    ) -> dict:
        """Get block data by hash.

        :param block_hash: Block hash
        :param parse_transactions: If True, parse transaction objects
        :returns: Block data dict
        """
        return await self._get(f"/block/{block_hash}")

    async def getblockhash(self, height: int) -> str:
        """Get block hash by height.

        :param height: Block height
        :returns: Block hash string
        """
        result = await self._get(f"/block-index/{height}")
        return result["blockHash"]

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
        result = await self._get(f"/addr/{addresslist}/balance")
        return int(result)

    async def getutxos(
        self,
        address: str,
        after_txid: str = "",
        limit: int = 0,
    ) -> list[dict]:
        """Get unspent transaction outputs for an address.

        :param address: Flux address (t1... or t3...)
        :param after_txid: Only return UTXOs after this txid (unused, for API compat)
        :param limit: Maximum number of UTXOs to return (0 = unlimited)
        :returns: List of UTXO dicts in wallet-expected format
        """
        raw_utxos = await self._get(f"/addr/{address}/utxo")
        if not isinstance(raw_utxos, list):
            raise ClientError(f"Unexpected UTXO response type: {type(raw_utxos)}")

        utxos = []
        for u in raw_utxos:
            utxos.append({
                "address": u.get("address", address),
                "txid": u["txid"],
                "output_n": u["vout"],
                "value": u["satoshis"],
                "script": u.get("scriptPubKey", ""),
                "confirmations": u.get("confirmations", 0),
            })
            if limit and len(utxos) >= limit:
                break

        return utxos

    # --- Transaction queries ---

    async def gettransaction(self, txid: str) -> FluxTransaction:
        """Get a transaction by txid.

        Fetches the raw hex and parses it into a FluxTransaction object.

        :param txid: Transaction ID
        :returns: Parsed FluxTransaction
        """
        # Get decoded tx for metadata
        tx_data = await self._get(f"/tx/{txid}")

        # Get raw hex for proper parsing
        raw_data = await self._get(f"/rawtx/{txid}")
        raw_hex = raw_data.get("rawtx", "")

        if raw_hex:
            t = FluxTransaction.parse_hex(
                raw_hex,
                network=self.network.name,
            )
        else:
            # Fallback: construct from decoded data
            t = self._build_transaction_from_insight(tx_data)

        t.txid = txid
        t.date = None
        t.confirmations = tx_data.get("confirmations", 0)
        t.status = "confirmed" if t.confirmations else "unconfirmed"
        t.block_height = tx_data.get("blockheight")
        t.fee = int(Decimal(str(tx_data.get("fees", 0))) * self.units)

        return t

    async def gettransactions(
        self,
        address: str,
        after_txid: str = "",
        limit: int = 50,
    ) -> list[FluxTransaction]:
        """Get transactions for an address.

        :param address: Flux address
        :param after_txid: Only return transactions after this txid
        :param limit: Maximum number of transactions
        :returns: List of FluxTransaction objects
        """
        transactions = []
        page = 0
        found_after = not bool(after_txid)

        while True:
            result = await self._get(f"/txs/?address={address}&pageNum={page}")
            txs = result.get("txs", [])
            if not txs:
                break

            for tx_data in txs:
                txid = tx_data.get("txid", "")
                if not found_after:
                    if txid == after_txid:
                        found_after = True
                    continue

                t = self._build_transaction_from_insight(tx_data)
                t.txid = txid
                t.confirmations = tx_data.get("confirmations", 0)
                t.status = "confirmed" if t.confirmations else "unconfirmed"
                t.block_height = tx_data.get("blockheight")
                t.fee = int(Decimal(str(tx_data.get("fees", 0))) * self.units)
                transactions.append(t)

                if len(transactions) >= limit:
                    return transactions

            pages_total = result.get("pagesTotal", 1)
            page += 1
            if page >= pages_total:
                break

        return transactions

    def _build_transaction_from_insight(self, tx_data: dict) -> FluxTransaction:
        """Build a FluxTransaction from Insight API decoded transaction data.

        :param tx_data: Decoded transaction dict from /api/tx/:txid
        :returns: FluxTransaction object
        """
        inputs = []
        for vin in tx_data.get("vin", []):
            inp = Input(
                prev_txid=vin.get("txid", ""),
                output_n=vin.get("vout", 0),
                value=int(Decimal(str(vin.get("value", 0))) * self.units),
                address=vin.get("addr", ""),
                witness_type="legacy",
            )
            inputs.append(inp)

        outputs = []
        for vout in tx_data.get("vout", []):
            script_pub_key = vout.get("scriptPubKey", {})
            addresses = script_pub_key.get("addresses", [])
            addr = addresses[0] if addresses else ""
            value = int(Decimal(str(vout.get("value", 0))) * self.units)
            out = Output(
                value=value,
                address=addr,
                lock_script=bytes.fromhex(script_pub_key.get("hex", "")),
                network=self.network.name,
                output_n=vout.get("n", 0),
            )
            outputs.append(out)

        return FluxTransaction(
            inputs=inputs,
            outputs=outputs,
            network=self.network.name,
            version=tx_data.get("version", 4),
            locktime=tx_data.get("locktime", 0),
        )

    # --- Broadcasting ---

    async def sendrawtransaction(self, rawtx: str) -> dict[str, str]:
        """Broadcast a raw transaction.

        :param rawtx: Transaction hex string
        :returns: Dict with 'txid' key
        :raises ClientError: If broadcast fails
        """
        result = await self._post("/tx/send", {"rawtx": rawtx})
        txid = result.get("txid")
        if not txid:
            raise ClientError(f"No txid in broadcast response: {result}")
        return {"txid": txid}

    # --- Fee estimation ---

    async def estimatefee(self, blocks: int = 1) -> int:
        """Estimate fee rate for Flux transactions.

        Flux uses a fixed fee rate of 1 sat/byte.

        :param blocks: Target confirmation blocks (unused for Flux)
        :returns: Fee rate in satoshis per KB
        """
        return 1000  # 1 sat/byte = 1000 sat/KB

    # --- Cleanup ---

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        await self._client.aclose()
