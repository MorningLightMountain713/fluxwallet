#
#    fluxwallet - Integration tests for Service orchestration layer
#
# The Service class uses a SingletonNetwork metaclass and reads providers.json
# during __init__, making direct instantiation in tests fragile. Instead, we
# test the _execute dispatch logic by patching the provider instantiation and
# verifying that Service delegates correctly to the underlying provider.

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from fluxwallet.networks import Network
from fluxwallet.services.core import Service, ServiceError
from fluxwallet.services.models import BroadcastResult, ProviderUtxo

pytestmark = pytest.mark.no_chain_stub

ADDR1 = "t1RKat4ST1xNpMhE8b3iFjEZSFh2kiUMhC4"


def _make_mock_provider(**overrides: object) -> MagicMock:
    """Build a mock provider with AsyncMock methods for each ProviderProtocol method."""
    provider = MagicMock()
    provider.blockcount = AsyncMock(return_value=overrides.get("blockcount", 150000))
    provider.estimatefee = AsyncMock(return_value=overrides.get("estimatefee", 1000))
    provider.getbalance = AsyncMock(return_value=overrides.get("getbalance", 500000))
    provider.sendrawtransaction = AsyncMock(
        return_value=overrides.get("sendrawtransaction", BroadcastResult(txid="abc123"))
    )
    provider.getutxos = AsyncMock(return_value=overrides.get("getutxos", []))
    provider.gettransaction = AsyncMock(return_value=overrides.get("gettransaction", MagicMock()))
    provider.close = AsyncMock()
    return provider


def _build_service_with_mock_provider(mock_provider: MagicMock) -> Service:
    """Construct a Service instance, bypassing providers.json and singleton caching.

    We clear the singleton cache, provide a minimal providers dict, and patch _get_provider to return our mock.
    """
    # Clear singleton so we get a fresh instance
    Service._instances = {}

    # Minimal providers.json structure
    providers_defined = {
        "test_provider": {
            "provider": "fluxindexer",
            "client_class": "FluxIndexerClient",
            "url": "https://test.example.com",
            "network": "flux",
            "denominator": 100_000_000,
            "api_key": "",
            "provider_coin_id": "",
            "network_overrides": {},
            "priority": 10,
            "capabilities": [
                "blockcount",
                "balance",
                "utxos",
                "transactions",
                "broadcast",
            ],
        }
    }

    with patch.object(Service, "__init__", lambda self, **kw: None):
        svc = Service.__new__(Service)

    # Manually set the attributes that __init__ would set
    svc.lock = asyncio.Lock()
    svc.network = Network("flux")
    svc.providers_defined = providers_defined
    svc.providers = dict(providers_defined)
    svc.min_providers = 1
    svc.max_providers = 1
    svc.results = {}
    svc.errors = {}
    svc.resultcount = 0
    svc.max_errors = 5
    svc.complete = None
    svc.timeout = 10
    svc._blockcount_update = 0.0
    svc._blockcount = 0
    svc.cache = MagicMock()
    svc.cache_uri = None
    svc.results_cache_n = 0
    svc.ignore_priority = False
    svc.strict = True

    # Patch _get_provider to return our mock
    svc._get_provider = MagicMock(return_value=mock_provider)

    return svc


@pytest.mark.asyncio
async def test_blockcount_returns_int_from_provider():
    mock_provider = _make_mock_provider(blockcount=250000)
    svc = _build_service_with_mock_provider(mock_provider)

    result = await svc._execute(lambda p: p.blockcount())
    assert result == 250000
    mock_provider.blockcount.assert_awaited_once()


@pytest.mark.asyncio
async def test_estimatefee_returns_expected_fee():
    mock_provider = _make_mock_provider(estimatefee=1000)
    svc = _build_service_with_mock_provider(mock_provider)

    result = await svc._execute(lambda p: p.estimatefee(1))
    assert result == 1000
    mock_provider.estimatefee.assert_awaited_once_with(1)


@pytest.mark.asyncio
async def test_getbalance_delegates_to_provider():
    mock_provider = _make_mock_provider(getbalance=42000000)
    svc = _build_service_with_mock_provider(mock_provider)

    result = await svc._execute(lambda p: p.getbalance(ADDR1))
    assert result == 42000000
    mock_provider.getbalance.assert_awaited_once_with(ADDR1)


@pytest.mark.asyncio
async def test_sendrawtransaction_returns_result():
    expected = BroadcastResult(txid="deadbeef1234")
    mock_provider = _make_mock_provider(sendrawtransaction=expected)
    svc = _build_service_with_mock_provider(mock_provider)

    result = await svc._execute(lambda p: p.sendrawtransaction("aabbccdd"))
    assert result.txid == "deadbeef1234"
    mock_provider.sendrawtransaction.assert_awaited_once_with("aabbccdd")


@pytest.mark.asyncio
async def test_execute_raises_service_error_on_provider_failure():
    """When all providers fail, _execute raises ServiceError with provider info."""
    mock_provider = _make_mock_provider()
    mock_provider.blockcount = AsyncMock(side_effect=Exception("connection timeout"))
    svc = _build_service_with_mock_provider(mock_provider)

    with pytest.raises(ServiceError, match="No service provider responded successfully") as exc:
        await svc._execute(lambda p: p.blockcount())

    # The error dict should contain the provider name
    assert "test_provider" in svc.errors
    assert "connection timeout" in svc.errors["test_provider"]
    # ...and the reason must reach the message, not just the attached dict.
    assert "connection timeout" in str(exc.value)
    assert "test_provider" in str(exc.value)


@pytest.mark.asyncio
async def test_getutxos_delegates_to_provider():
    utxo = ProviderUtxo(
        address=ADDR1,
        txid="ab" * 32,
        output_n=0,
        value=100000,
        block_height=5000,
        confirmations=10,
    )
    mock_provider = _make_mock_provider(getutxos=[utxo])
    svc = _build_service_with_mock_provider(mock_provider)

    result = await svc._execute(lambda p: p.getutxos(ADDR1))
    assert len(result) == 1
    assert result[0].value == 100000
    assert result[0].txid == "ab" * 32
