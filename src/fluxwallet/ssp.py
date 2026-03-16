"""
SSP (Self-Sovereign Protocol) 2-of-2 multisig wallet integration.

Acts as the wallet side (key #1) in the SSP protocol. Coordinates with
SSP Key (mobile app, key #2) via the SSP Relay server for transaction
co-signing.

Usage:
    ssp = await SSPWallet.create("my_ssp", mnemonic, "relay.sspwallet.io")
    await ssp.pair_with_key()         # Display identity for SSP Key to scan
    await ssp.wait_for_pairing()      # Wait for SSP Key to respond with xpub
    txid = await ssp.send([(addr, amount)])  # Co-sign and broadcast
"""

from __future__ import annotations

import logging

from fluxwallet.db import Db
from fluxwallet.keys import HDKey
from fluxwallet.mnemonic import Mnemonic
from fluxwallet.services.relay import SSPRelayClient, RelayError
from fluxwallet.wallet import Wallet, WalletError

_logger = logging.getLogger(__name__)

# BIP48 key path for SSP multisig (Flux uses P2SH = scriptType 0)
SSP_KEY_PATH = [
    "m", "purpose'", "coin_type'", "account'", "script_type'", "change", "address_index"
]
SSP_PURPOSE = 48
SSP_SCRIPT_TYPE = 0  # P2SH


class SSPWallet:
    """SSP 2-of-2 multisig wallet (initiator / key #1 side).

    Wraps a standard Wallet with SSP relay integration for co-signing
    with the SSP Key mobile app.
    """

    def __init__(
        self,
        wallet: Wallet,
        relay: SSPRelayClient,
        master_key: HDKey,
    ):
        self.wallet = wallet
        self.relay = relay
        self._master_key = master_key
        self._wk_identity: str | None = None
        self._peer_xpub: HDKey | None = None

    @classmethod
    async def create(
        cls,
        name: str,
        keys: str,
        relay_url: str,
        network: str = "flux",
        db_uri: str | None = None,
    ) -> SSPWallet:
        """Create a new SSP wallet from a mnemonic seed phrase.

        This creates the wallet's BIP48 master key but does NOT create the
        multisig wallet yet — that happens after pairing with SSP Key.

        :param name: Wallet name
        :param keys: Mnemonic seed phrase
        :param relay_url: SSP Relay server URL
        :param network: Network name (default: 'flux')
        :param db_uri: Database URI (default: use default)
        :returns: SSPWallet instance ready for pairing
        """
        db = await Db.start()

        # Derive BIP48 master key
        if isinstance(keys, str) and len(keys.split()) > 1:
            seed = Mnemonic().to_seed(keys)
            master_key = HDKey.from_seed(seed, network=network)
        elif isinstance(keys, HDKey):
            master_key = keys
        else:
            master_key = HDKey(keys, network=network)

        # Derive identity key for relay auth (m/48'/19167'/0'/0'/10/0)
        identity_key = _derive_identity_key(master_key, network)
        relay = SSPRelayClient(relay_url, identity_key)

        # Create a placeholder single-key wallet to store the master key
        # The actual multisig wallet is created after pairing
        from fluxwallet.wallets import wallet_delete_if_exists
        await wallet_delete_if_exists(name, force=True)
        wallet = await Wallet.create(
            name, keys=master_key, network=network, db_uri=db_uri,
        )

        return cls(wallet, relay, master_key)

    @classmethod
    async def from_existing(
        cls,
        wallet: Wallet,
        relay_url: str,
    ) -> SSPWallet:
        """Wrap an existing BIP48 multisig wallet.

        :param wallet: Existing Wallet instance (must be multisig)
        :param relay_url: SSP Relay server URL
        :returns: SSPWallet instance
        """
        if not wallet.main_key.is_private:
            raise WalletError("SSP wallet requires private keys")

        master_key = wallet.main_key.key()
        identity_key = _derive_identity_key(master_key, wallet.network.name)
        relay = SSPRelayClient(relay_url, identity_key)

        return cls(wallet, relay, master_key)

    # --- Key Derivation ---

    def identity_key(self) -> HDKey:
        """Internal identity key for relay authentication.

        Derivation: m/48'/19167'/0'/0'/10/0
        """
        return _derive_identity_key(self._master_key, self.wallet.network.name)

    def external_identity(self) -> HDKey:
        """External identity key (public FluxID).

        Derivation: m/48'/19167'/0'/0'/11/0
        """
        return _derive_identity_key(self._master_key, self.wallet.network.name, type_index=11)

    def xpub(self) -> str:
        """Our BIP48 public master key (xpub) for sharing with SSP Key."""
        return self._master_key.public_master_multisig(
            witness_type="legacy",
        ).wif_public()

    # --- Pairing ---

    async def pair_with_key(self) -> str:
        """Initiate pairing with SSP Key.

        Returns our BIP48 xpub for SSP Key to scan/input. The xpub is
        shared out-of-band (QR code or text), not via the relay — because
        the shared multisig identity doesn't exist yet at this point.

        For manual input in SSP Key, format as: ``flux:<xpub>``

        :returns: Our BIP48 xpub WIF string
        """
        _logger.info("SSP pairing initiated, share this xpub with SSP Key")
        return self.xpub()

    async def wait_for_pairing(self, timeout: float = 300) -> str:
        """Wait for SSP Key to respond with its xpub via the relay.

        Polls ``GET /v1/sync/{identity}`` because the socket can't be used
        for initial pairing — the shared ``wkIdentity`` (derived from both
        xpubs) doesn't exist yet, so there's no room to join.

        After SSP Key scans our xpub, it derives the multisig addresses
        and POSTs its xpub to ``POST /v1/sync``. We poll to receive it.

        :param timeout: Maximum seconds to wait
        :returns: The peer's xpub WIF string
        :raises RelayError: On timeout
        """
        identity = self.identity_key()
        wallet_identity = identity.address()

        _logger.info("Polling relay for SSP Key response (identity: %s)", wallet_identity)
        sync_data = await self.relay.poll_sync(wallet_identity, timeout=timeout)

        if not sync_data:
            raise RelayError("Timeout waiting for SSP Key pairing response")

        peer_xpub_wif = sync_data.get("keyXpub", "")
        if not peer_xpub_wif:
            raise RelayError("No xpub received from SSP Key")

        self._peer_xpub = HDKey(peer_xpub_wif, network=self.wallet.network.name)
        self._wk_identity = sync_data.get("wkIdentity", "")

        _logger.info("Received SSP Key xpub, wkIdentity: %s", self._wk_identity)
        return peer_xpub_wif

    async def complete_pairing(self, name: str | None = None) -> Wallet:
        """Create the 2-of-2 multisig wallet from both xpubs.

        Must be called after wait_for_pairing() succeeds.

        :param name: Name for the multisig wallet (default: original name + '_ssp')
        :returns: The new multisig Wallet
        """
        if not self._peer_xpub:
            raise WalletError("Not paired yet — call wait_for_pairing() first")

        ms_name = name or f"{self.wallet.name}_ssp"

        from fluxwallet.wallets import wallet_delete_if_exists
        await wallet_delete_if_exists(ms_name, force=True)

        ms_wallet = await Wallet.create(
            ms_name,
            keys=[self._master_key, self._peer_xpub.public()],
            sigs_required=2,
            network=self.wallet.network.name,
            cosigner_id=0,
            key_path=SSP_KEY_PATH,
            purpose=SSP_PURPOSE,
        )

        self.wallet = ms_wallet
        _logger.info("Created SSP multisig wallet: %s", ms_name)
        return ms_wallet

    # --- Transactions ---

    async def send(
        self,
        outputs: list[tuple[str, int]],
        fee: int | None = None,
        timeout: float = 300,
    ) -> str:
        """Create, partially sign, and co-sign a transaction via SSP Key.

        :param outputs: List of (address, amount_satoshis) tuples
        :param fee: Fee in satoshis (default: auto-calculate)
        :param timeout: Max seconds to wait for SSP Key to co-sign
        :returns: Transaction ID after broadcast
        :raises RelayError: On timeout or rejection
        """
        if not self.wallet.multisig:
            raise WalletError("Cannot send from non-multisig wallet. Complete pairing first.")

        if not self._wk_identity:
            self._wk_identity = self.identity_key().address()

        # Ensure relay is connected
        await self.relay.connect(self._wk_identity)

        # Build and partially sign
        wt = await self.wallet.transaction_create(outputs, fee=fee)
        wt.sign(partial=True)

        raw_hex = wt.tx.raw_hex()
        _logger.info("Partially signed tx (%d bytes), sending to SSP Key", len(raw_hex) // 2)

        # Build UTXO metadata for SSP Key
        utxos = []
        for inp in wt.tx.inputs:
            utxos.append({
                "txid": inp.prev_txid.hex() if isinstance(inp.prev_txid, bytes) else inp.prev_txid,
                "vout": inp.output_n_int,
                "satoshis": str(inp.value),
                "scriptPubKey": "",
                "confirmations": 0,
                "coinbase": False,
            })

        # Determine derivation path from the first input's key
        path = "0-0"  # Default: typeIndex=0, addressIndex=0

        # Post to relay
        await self.relay.post_action(
            action="tx",
            payload=raw_hex,
            chain="flux",
            path=path,
            wk_identity=self._wk_identity,
            utxos=utxos,
        )

        # Wait for SSP Key to co-sign, finalize, and broadcast
        txid = await self.relay.wait_for_txid(timeout=timeout)
        _logger.info("Transaction broadcast by SSP Key: %s", txid)

        return txid

    # --- Cleanup ---

    async def close(self) -> None:
        """Close relay connections."""
        await self.relay.close()


def _derive_identity_key(
    master_key: HDKey,
    network: str = "flux",
    type_index: int = 10,
) -> HDKey:
    """Derive the SSP identity key from a BIP48 master key.

    :param master_key: HD master key
    :param network: Network name
    :param type_index: 10 for internal identity, 11 for external
    :returns: Identity HDKey (private)
    """
    from fluxwallet.networks import Network
    coin_type = Network(network).bip44_cointype

    # m/48'/coinType'/0'/0'/typeIndex/0
    path = f"m/48'/{coin_type}'/0'/0'/{type_index}/0"
    return master_key.subkey_for_path(path)
