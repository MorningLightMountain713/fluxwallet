#
#    fluxwallet - Unit tests for InsightClient (Insight API)
#

import httpx
import pytest
from pytest_httpx import HTTPXMock

from fluxwallet.services.insight import ClientError, InsightClient

# Valid-looking Flux test addresses (base58, correct length)
ADDR1 = "t1RKat4ST1xNpMhE8b3iFjEZSFh2kiUMhC4"
ADDR2 = "t1VpKgwWg8GZfPYFLTbS6dMRZqnCPxDfMyn"
ADDR3 = "t1N5jzMkfqEoGB5T3FHQwVk2SQz7x9tLQms"


@pytest.fixture
def client():
    return InsightClient("flux", "https://explorer.runonflux.io", 100000000)


@pytest.mark.asyncio
async def test_blockcount(client: InsightClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url="https://explorer.runonflux.io/api/sync",
        json={"height": 1500000, "status": "finished", "type": "from insight"},
    )
    result = await client.blockcount()
    assert result == 1500000


@pytest.mark.asyncio
async def test_getbalance(client: InsightClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url="https://explorer.runonflux.io/api/addr/t1RKat4ST1xNpMhE8b3iFjEZSFh2kiUMhC4/balance",
        json=123456789,
    )
    result = await client.getbalance("t1RKat4ST1xNpMhE8b3iFjEZSFh2kiUMhC4")
    assert result == 123456789


@pytest.mark.asyncio
async def test_getbalance_multiple(client: InsightClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url=f"https://explorer.runonflux.io/api/addr/{ADDR2}/balance",
        json=100,
    )
    httpx_mock.add_response(
        url=f"https://explorer.runonflux.io/api/addr/{ADDR3}/balance",
        json=200,
    )
    result = await client.getbalance([ADDR2, ADDR3])
    assert result == 300


@pytest.mark.asyncio
async def test_getutxos(client: InsightClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url="https://explorer.runonflux.io/api/addr/t1RKat4ST1xNpMhE8b3iFjEZSFh2kiUMhC4/utxo",
        json=[
            {
                "address": "t1RKat4ST1xNpMhE8b3iFjEZSFh2kiUMhC4",
                "txid": "ab" * 32,
                "vout": 0,
                "satoshis": 50000,
                "scriptPubKey": "76a914" + "00" * 20 + "88ac",
                "confirmations": 10,
            },
            {
                "address": "t1RKat4ST1xNpMhE8b3iFjEZSFh2kiUMhC4",
                "txid": "cd" * 32,
                "vout": 1,
                "satoshis": 75000,
                "scriptPubKey": "76a914" + "00" * 20 + "88ac",
                "confirmations": 5,
            },
        ],
    )
    utxos = await client.getutxos("t1RKat4ST1xNpMhE8b3iFjEZSFh2kiUMhC4")
    assert len(utxos) == 2
    assert utxos[0].txid == "ab" * 32
    assert utxos[0].output_n == 0
    assert utxos[0].value == 50000
    assert utxos[1].output_n == 1
    assert utxos[1].value == 75000


@pytest.mark.asyncio
async def test_getutxos_with_limit(client: InsightClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url=f"https://explorer.runonflux.io/api/addr/{ADDR2}/utxo",
        json=[
            {"txid": "aa" * 32, "vout": 0, "satoshis": 1000, "confirmations": 1},
            {"txid": "bb" * 32, "vout": 0, "satoshis": 2000, "confirmations": 1},
            {"txid": "cc" * 32, "vout": 0, "satoshis": 3000, "confirmations": 1},
        ],
    )
    utxos = await client.getutxos(ADDR2, limit=2)
    assert len(utxos) == 2


@pytest.mark.asyncio
async def test_gettransaction(client: InsightClient, httpx_mock: HTTPXMock):
    """Test gettransaction with metadata (fees, confirmations, block height)."""
    txid = "ab" * 32

    # We provide a real raw tx hex so the parser path is used instead of the fallback.
    # For this test, we just verify metadata is correctly extracted even with empty rawtx (fallback).
    httpx_mock.add_response(
        url=f"https://explorer.runonflux.io/api/tx/{txid}",
        json={
            "txid": txid,
            "version": 4,
            "locktime": 0,
            "vin": [],
            "vout": [],
            "confirmations": 100,
            "blockheight": 1400000,
            "fees": 0.0001,
        },
    )
    httpx_mock.add_response(
        url=f"https://explorer.runonflux.io/api/rawtx/{txid}",
        json={"rawtx": ""},  # Empty rawtx forces fallback path
    )
    tx = await client.gettransaction(txid)
    assert tx.txid == txid
    assert tx.confirmations == 100
    assert tx.block_height == 1400000
    assert tx.fee == 10000  # 0.0001 * 100000000


@pytest.mark.asyncio
async def test_sendrawtransaction(client: InsightClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url="https://explorer.runonflux.io/api/tx/send",
        json={"txid": "newtxid123"},
    )
    result = await client.sendrawtransaction("deadbeef")
    assert result.txid == "newtxid123"


@pytest.mark.asyncio
async def test_sendrawtransaction_error(client: InsightClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url="https://explorer.runonflux.io/api/tx/send",
        json={"error": "bad-txns"},
    )
    with pytest.raises(ClientError, match="No txid in broadcast response"):
        await client.sendrawtransaction("deadbeef")


@pytest.mark.asyncio
async def test_estimatefee(client: InsightClient):
    fee = await client.estimatefee()
    assert fee == 1000  # 1 sat/byte = 1000 sat/KB


@pytest.mark.asyncio
async def test_error_handling_http_error(client: InsightClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url="https://explorer.runonflux.io/api/sync",
        status_code=404,
        text="Not Found",
    )
    with pytest.raises(ClientError, match="HTTP 404"):
        await client.blockcount()


@pytest.mark.asyncio
async def test_error_handling_connection_error(client: InsightClient, httpx_mock: HTTPXMock):
    for _ in range(3):
        httpx_mock.add_exception(
            httpx.ConnectError("Connection refused"),
            url="https://explorer.runonflux.io/api/sync",
        )
    with pytest.raises(ClientError, match="Request failed"):
        await client.blockcount()


@pytest.mark.asyncio
async def test_getblockhash(client: InsightClient, httpx_mock: HTTPXMock):
    httpx_mock.add_response(
        url="https://explorer.runonflux.io/api/block-index/100",
        json={"blockHash": "00000000abc123"},
    )
    result = await client.getblockhash(100)
    assert result == "00000000abc123"
