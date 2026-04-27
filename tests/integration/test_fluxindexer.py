#
#    fluxwallet - Integration tests for FluxIndexerClient
#

import httpx
import pytest
from pytest_httpx import HTTPXMock

from fluxwallet.services.fluxindexer import ClientError, FluxIndexerClient

BASE_URL = "https://indexer.runonflux.io"

# Valid-looking Flux test addresses (base58, correct length)
ADDR1 = "t1RKat4ST1xNpMhE8b3iFjEZSFh2kiUMhC4"
ADDR2 = "t1VpKgwWg8GZfPYFLTbS6dMRZqnCPxDfMyn"

TXID_A = "ab" * 32
TXID_B = "cd" * 32


@pytest.fixture
def client():
    return FluxIndexerClient("flux", BASE_URL, 100_000_000)


@pytest.mark.asyncio
async def test_blockcount(client: FluxIndexerClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url=f"{BASE_URL}/api/v1/status",
        json={"indexer": {"chainHeight": 12345, "currentHeight": 12340}},
    )
    result = await client.blockcount()
    assert result == 12345


@pytest.mark.asyncio
async def test_getbalance_single_address(client: FluxIndexerClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url=f"{BASE_URL}/api/v1/addresses/{ADDR1}",
        json={"address": ADDR1, "balance": 987654321, "txs": 5},
    )
    result = await client.getbalance(ADDR1)
    assert result == 987654321


@pytest.mark.asyncio
async def test_getbalance_multiple_addresses(client: FluxIndexerClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url=f"{BASE_URL}/api/v1/addresses/{ADDR1}",
        json={"address": ADDR1, "balance": 100, "txs": 1},
    )
    httpx_mock.add_response(
        url=f"{BASE_URL}/api/v1/addresses/{ADDR2}",
        json={"address": ADDR2, "balance": 200, "txs": 2},
    )
    result = await client.getbalance([ADDR1, ADDR2])
    assert result == 300


@pytest.mark.asyncio
async def test_getutxos(client: FluxIndexerClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url=f"{BASE_URL}/api/v1/addresses/{ADDR1}/utxos",
        json={
            "utxos": [
                {
                    "txid": TXID_A,
                    "vout": 0,
                    "valueSat": 50000,
                    "blockHeight": 10000,
                },
                {
                    "txid": TXID_B,
                    "vout": 1,
                    "valueSat": 75000,
                    "blockHeight": 10001,
                },
            ]
        },
    )
    utxos = await client.getutxos(ADDR1)
    assert len(utxos) == 2
    assert utxos[0].txid == TXID_A
    assert utxos[0].output_n == 0
    assert utxos[0].value == 50000
    assert utxos[0].address == ADDR1
    assert utxos[1].txid == TXID_B
    assert utxos[1].output_n == 1
    assert utxos[1].value == 75000


@pytest.mark.asyncio
async def test_gettransaction(client: FluxIndexerClient, httpx_mock: HTTPXMock):
    """Gettransaction falls back to JSON-based parsing when no hex is available."""
    httpx_mock.add_response(
        url=f"{BASE_URL}/api/v1/transactions/{TXID_A}",
        json={
            "txid": TXID_A,
            "version": 4,
            "lockTime": 0,
            "vin": [],
            "vout": [],
            "confirmations": 100,
            "blockHeight": 1400000,
            "fees": "0.0001",
        },
    )
    # Second request with includeHex=true also returns no hex
    httpx_mock.add_response(
        url=f"{BASE_URL}/api/v1/transactions/{TXID_A}?includeHex=true",
        json={
            "txid": TXID_A,
            "version": 4,
            "lockTime": 0,
            "vin": [],
            "vout": [],
            "confirmations": 100,
            "blockHeight": 1400000,
            "fees": "0.0001",
        },
    )
    tx = await client.gettransaction(TXID_A)
    assert tx.txid == TXID_A
    assert tx.confirmations == 100
    assert tx.block_height == 1400000
    assert tx.fee == 10000  # 0.0001 * 100_000_000


@pytest.mark.asyncio
async def test_sendrawtransaction_success(client: FluxIndexerClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url=f"{BASE_URL}/api/v1/transactions/broadcast",
        json={"txid": "newtxid123abc"},
    )
    result = await client.sendrawtransaction("deadbeef")
    assert result.txid == "newtxid123abc"


@pytest.mark.asyncio
async def test_sendrawtransaction_error(client: FluxIndexerClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url=f"{BASE_URL}/api/v1/transactions/broadcast",
        json={"error": "bad-txns-inputs-missingorspent"},
    )
    with pytest.raises(ClientError, match="No txid in broadcast response"):
        await client.sendrawtransaction("deadbeef")


@pytest.mark.asyncio
async def test_estimatefee(client: FluxIndexerClient):
    fee = await client.estimatefee()
    assert fee == 1000  # Flux fixed: 1 sat/byte = 1000 sat/KB


@pytest.mark.asyncio
async def test_get_sapling_commitments(client: FluxIndexerClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url=f"{BASE_URL}/api/v1/sapling/commitments?from=100&to=200&limit=10000",
        json={
            "commitments": [
                {
                    "block_height": 150,
                    "txid": TXID_A,
                    "output_index": 0,
                    "cmu": "aabb" * 8,
                    "ephemeral_key": "ccdd" * 8,
                    "enc_ciphertext": "eeff" * 8,
                    "timestamp": 1700000000,
                },
            ]
        },
    )
    result = await client.get_sapling_commitments(100, 200)
    assert len(result) == 1
    assert result[0]["block_height"] == 150
    assert result[0]["txid"] == TXID_A
    assert result[0]["cmu"] == "aabb" * 8


@pytest.mark.asyncio
async def test_get_sapling_tree_state(client: FluxIndexerClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url=f"{BASE_URL}/api/v1/sapling/tree-state/5000",
        json={"height": 5000, "sapling_root": "ff00" * 16},
    )
    result = await client.get_sapling_tree_state(5000)
    assert result["height"] == 5000
    assert result["sapling_root"] == "ff00" * 16


@pytest.mark.asyncio
async def test_http_500_error(client: FluxIndexerClient, httpx_mock: HTTPXMock):
    for _ in range(3):
        httpx_mock.add_response(
            url=f"{BASE_URL}/api/v1/status",
            status_code=500,
            text="Internal Server Error",
        )
    with pytest.raises(ClientError, match="HTTP 500"):
        await client.blockcount()


@pytest.mark.asyncio
async def test_connection_error(client: FluxIndexerClient, httpx_mock: HTTPXMock):
    for _ in range(3):
        httpx_mock.add_exception(
            httpx.ConnectError("Connection refused"),
            url=f"{BASE_URL}/api/v1/status",
        )
    with pytest.raises(ClientError, match="Request failed"):
        await client.blockcount()


@pytest.mark.asyncio
async def test_blockcount_missing_indexer_data(client: FluxIndexerClient, httpx_mock: HTTPXMock):
    """Blockcount raises ClientError when indexer key is missing from response."""
    httpx_mock.add_response(
        url=f"{BASE_URL}/api/v1/status",
        json={"status": "ok"},
    )
    with pytest.raises(ClientError, match="No indexer data"):
        await client.blockcount()
