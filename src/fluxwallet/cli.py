"""
fluxwallet CLI — command-line interface for the Flux wallet library.

Usage:
    fluxwallet wallet list
    fluxwallet wallet info bernard_ssp
    fluxwallet tx send bernard_ssp t1abc... 10000000
    fluxwallet ssp pair bernard_ssp
    fluxwallet mnemonic
"""

from __future__ import annotations

import asyncio
import io
from collections.abc import Awaitable, Callable
from functools import wraps
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, TypeVar

if TYPE_CHECKING:
    from fluxwallet.sapling.keys import SaplingSpendingKey
    from fluxwallet.sapling.wallet import ShieldedWallet
    from fluxwallet.wallet_store import StoredKey

import qrcode
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from fluxwallet.config import DEFAULT_WALLET_FILE
from fluxwallet.services import Service
from fluxwallet.type_guards import is_hdkey, is_wallet_key
from fluxwallet.wallet import Wallet, WalletError
from fluxwallet.wallet.core import _get_store
from fluxwallet.wallet_file import change_password as _change_wallet_password
from fluxwallet.wallet_file import is_wallet_file

console = Console()

# ---------------------------------------------------------------------------
# Async bridge
# ---------------------------------------------------------------------------


_F = TypeVar("_F", bound=Callable[..., Awaitable[object]])


def async_command(f: _F) -> _F:
    """Wrap an async function for use as a typer command."""

    @wraps(f)
    def wrapper(*args: object, **kwargs: object) -> object:
        async def _run() -> object:
            result = f(*args, **kwargs)
            if isinstance(result, Awaitable):
                return await result
            return result

        return asyncio.run(_run())

    return wrapper  # type: ignore[return-value]


def _handle_error(e: Exception) -> None:
    console.print(f"[bold red]Error:[/bold red] {e}")
    raise typer.Exit(1)


def _print_qr(data: str) -> None:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=1,
        border=1,
    )
    qr.add_data(data)
    qr.make(fit=True)
    buf = io.StringIO()
    qr.print_ascii(out=buf, invert=True)
    console.print(buf.getvalue())


async def _ensure_encrypted() -> None:
    """Ensure wallet store is loaded."""
    await _get_store()


# ---------------------------------------------------------------------------
# App structure
# ---------------------------------------------------------------------------


class _CLIState:
    key_file: str | None = None


_cli = _CLIState()


def _global_options(
    key_file: Annotated[
        str | None, typer.Option("--key-file", help="Path to encryption key file")
    ] = None,
) -> None:
    _cli.key_file = key_file
    from fluxwallet.wallet.core import _mgr

    _mgr.key_file = key_file


app = typer.Typer(
    name="fluxwallet",
    help="Flux blockchain wallet CLI",
    no_args_is_help=True,
    callback=_global_options,
)
wallet_app = typer.Typer(help="Wallet management", no_args_is_help=True)
key_app = typer.Typer(help="Key and address management", no_args_is_help=True)
tx_app = typer.Typer(help="Transactions", no_args_is_help=True)
ssp_app = typer.Typer(help="SSP 2-of-2 multisig co-signing", no_args_is_help=True)
db_app = typer.Typer(help="Database operations", no_args_is_help=True)

shielded_app = typer.Typer(
    help="Shielded (Sapling) transaction management", no_args_is_help=True
)

app.add_typer(wallet_app, name="wallet")
app.add_typer(key_app, name="key")
app.add_typer(tx_app, name="tx")
app.add_typer(ssp_app, name="ssp")
app.add_typer(db_app, name="db")
app.add_typer(shielded_app, name="shielded")


# ---------------------------------------------------------------------------
# wallet commands
# ---------------------------------------------------------------------------


@wallet_app.command("list")
@async_command
async def wallet_list() -> None:
    """List all wallets."""
    from fluxwallet.wallets import wallets_list

    wallets = await wallets_list()
    if not wallets:
        console.print("No wallets found.")
        return

    PURPOSE_LABELS = {44: "standard", 48: "multisig"}

    table = Table(title="Wallets")
    table.add_column("ID", style="dim")
    table.add_column("Name", style="bold")
    table.add_column("Network")
    table.add_column("Type")

    for w in wallets:
        purpose = w["purpose"]
        if not isinstance(purpose, int):
            purpose = int(purpose) if purpose is not None else 0
        table.add_row(
            str(w["id"]),
            str(w["name"]),
            str(w["network"]),
            PURPOSE_LABELS.get(purpose, f"BIP{purpose}"),
        )

    console.print(table)


@wallet_app.command("create")
@async_command
async def wallet_create(
    name: Annotated[str, typer.Argument(help="Wallet name")],
    network: Annotated[
        str, typer.Option("--network", "-n", help="Network name")
    ] = "flux",
) -> None:
    """Create a new wallet from a generated mnemonic."""
    from fluxwallet.mnemonic import Mnemonic

    try:
        await _ensure_encrypted()
        mnemonic = Mnemonic().generate()
        w = await Wallet.from_mnemonic(name, mnemonic, network=network)
        key = await w.new_key()

        console.print(
            Panel(
                f"[bold]Name:[/bold]      {w.name}\n"
                f"[bold]Network:[/bold]   {w.network.name}\n"
                f"[bold]Receive:[/bold]   {key.address}\n"
                f"[bold]z-receive:[/bold] {await _get_z_address(w.name)}\n"
                f"[bold]Mnemonic:[/bold]  {mnemonic}",
                title="Wallet Created",
            )
        )
        console.print("[yellow]Write down your mnemonic and store it safely![/yellow]")
    except WalletError as e:
        _handle_error(e)


@wallet_app.command("restore")
@async_command
async def wallet_restore(
    name: Annotated[str, typer.Argument(help="Wallet name")],
    network: Annotated[
        str, typer.Option("--network", "-n", help="Network name")
    ] = "flux",
) -> None:
    """Restore a wallet from a mnemonic seed phrase."""
    try:
        await _ensure_encrypted()
        mnemonic = typer.prompt("Mnemonic seed phrase", hide_input=True)
        w = await Wallet.from_mnemonic(name, mnemonic, network=network)
        key = await w.new_key()

        z_line = ""
        try:
            z_line = f"\n[bold]z-receive:[/bold] {await _get_z_address(w.name)}"
        except ValueError:
            pass

        console.print(
            Panel(
                f"[bold]Name:[/bold]      {w.name}\n"
                f"[bold]Network:[/bold]   {w.network.name}\n"
                f"[bold]Receive:[/bold]   {key.address}"
                f"{z_line}",
                title="Wallet Restored",
            )
        )
    except WalletError as e:
        _handle_error(e)


@wallet_app.command("info")
@async_command
async def wallet_info(
    name: Annotated[str, typer.Argument(help="Wallet name")],
) -> None:
    """Show wallet details, balance, and receive address."""
    try:
        w = await Wallet.open(name)
        try:
            with console.status("Updating from network..."):
                await w.utxos_update()
        except Exception:
            pass
        balance = await w.balance(as_string=True)
        key = await w.get_key()

        # Check for stored Sapling key
        z_addr_line = ""
        try:
            z_addr = await _get_z_address(w.name)
            # Truncate to fit panel (width - borders - label)
            max_addr = console.width - 17
            display = z_addr if len(z_addr) <= max_addr else z_addr[:max_addr - 1] + "…"
            z_addr_line = f"\n[bold]z-receive:[/bold] {display}"
        except ValueError:
            pass

        info = (
            f"[bold]Name:[/bold]      {w.name}\n"
            f"[bold]Network:[/bold]   {w.network.name}\n"
            f"[bold]Scheme:[/bold]    {w.scheme}\n"
            f"[bold]Multisig:[/bold]  {w.multisig}\n"
            f"[bold]Balance:[/bold]   {balance}\n"
            f"[bold]Receive:[/bold]   {key.address}"
            f"{z_addr_line}"
        )
        if w.ssp_peer_pubkey:
            info += "\n[bold]SSP:[/bold]       paired"

        console.print(Panel(info, title=w.name))
    except WalletError as e:
        _handle_error(e)


@wallet_app.command("rename")
@async_command
async def wallet_rename(
    name: Annotated[str, typer.Argument(help="Current wallet name")],
    new_name: Annotated[str, typer.Argument(help="New wallet name")],
) -> None:
    """Rename a wallet."""
    try:
        w = await Wallet.open(name)
        await w.set_name(new_name)
        console.print(f"Renamed '{name}' to '{new_name}'.")
    except WalletError as e:
        _handle_error(e)


@wallet_app.command("delete")
@async_command
async def wallet_delete(
    name: Annotated[str, typer.Argument(help="Wallet name")],
    force: Annotated[
        bool, typer.Option("--force", "-f", help="Skip confirmation")
    ] = False,
) -> None:
    """Delete a wallet."""
    from fluxwallet.wallets import wallet_delete as _wallet_delete

    if not force:
        typer.confirm(f"Delete wallet '{name}'?", abort=True)
    try:
        await _wallet_delete(name, force=True)
        console.print(f"Wallet '{name}' deleted.")
    except WalletError as e:
        _handle_error(e)


@wallet_app.command("balance")
@async_command
async def wallet_balance(
    name: Annotated[str, typer.Argument(help="Wallet name")],
) -> None:
    """Show wallet balance."""
    try:
        w = await Wallet.open(name)
        with console.status("Updating from network..."):
            await w.utxos_update()
        balance = await w.balance(as_string=True)
        console.print(f"{balance}")
    except WalletError as e:
        _handle_error(e)


@wallet_app.command("scan")
@async_command
async def wallet_scan(
    name: Annotated[str, typer.Argument(help="Wallet name")],
) -> None:
    """Full scan wallet from network."""
    try:
        w = await Wallet.open(name)
        with console.status("Scanning..."):
            await w.scan()
        balance = await w.balance(as_string=True)
        console.print(f"Scan complete. Balance: {balance}")
    except WalletError as e:
        _handle_error(e)


# ---------------------------------------------------------------------------
# key commands
# ---------------------------------------------------------------------------


@key_app.command("import")
@async_command
async def key_import(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
) -> None:
    """Import a private key (WIF) or public key into a wallet."""
    try:
        key = typer.prompt("Key (WIF or public)")
        w = await Wallet.open(wallet)
        wk = await w.import_key(key)
        if wk is None:
            console.print("Key already exists in wallet.")
        else:
            console.print(f"Imported: {wk.address}")
    except WalletError as e:
        _handle_error(e)


@key_app.command("address")
@async_command
async def key_address(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    qr: Annotated[bool, typer.Option("--qr", help="Display QR code")] = False,
) -> None:
    """Show next unused receive and change addresses."""
    try:
        w = await Wallet.open(wallet)
        receive = await w.get_key()
        change = await w.get_key_change()
        console.print(f"[bold]Receive:[/bold] {receive.address}")
        console.print(f"[bold]Change:[/bold]  {change.address}")
        if qr:
            _print_qr(receive.address)
    except WalletError as e:
        _handle_error(e)


@key_app.command("list")
@async_command
async def key_list(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    limit: Annotated[int, typer.Option("--limit", "-n", help="Max keys to show")] = 0,
) -> None:
    """List wallet keys and addresses."""
    from fluxwallet.wallet.core import AUTH_ONLY_NETWORKS

    try:
        w = await Wallet.open(wallet)
        keys = await w.keys()

        table = Table(title=f"Keys — {wallet}")
        table.add_column("Path", style="dim")
        table.add_column("Address")
        table.add_column("Used")
        table.add_column("Type")

        shown = 0
        # Separate transparent and shielded, show transparent first
        transparent_keys = []
        sapling_keys = []
        for k in keys:
            if k.network_name in AUTH_ONLY_NETWORKS:
                continue
            if k.key_type == "sapling":
                continue
            if k.key_type == "sapling_address":
                sapling_keys.append(k)
            elif k.depth is not None and k.depth >= 5:
                transparent_keys.append(k)

        for k in transparent_keys:
            if limit and shown >= limit:
                break
            key_type = "change" if k.change else "receive"
            table.add_row(
                str(k.path) if k.path else "",
                str(k.address) if k.address else "",
                "yes" if k.used else "",
                key_type,
            )
            shown += 1

        z_receive_n = 0
        z_change_n = 0
        for k in sapling_keys:
            if limit and shown >= limit:
                break
            if k.change:
                label = "z-change"
                z_change_n += 1
                display_path = f"z/1/{z_change_n - 1}"
            else:
                label = "z-receive"
                z_receive_n += 1
                display_path = f"z/0/{z_receive_n - 1}"
            table.add_row(
                display_path, k.address or "", "yes" if k.used else "", label
            )
            shown += 1

        console.print(table)
    except WalletError as e:
        _handle_error(e)


@key_app.command("new")
@async_command
async def key_new(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    change: Annotated[
        bool, typer.Option("--change", help="Generate change address")
    ] = False,
    shielded: Annotated[
        bool, typer.Option("--shielded", "-z", help="Generate shielded z-address")
    ] = False,
    qr: Annotated[bool, typer.Option("--qr", help="Display QR code")] = False,
) -> None:
    """Generate a new receiving address."""
    try:
        w = await Wallet.open(wallet)
        if shielded:
            addr_key = await w.new_sapling_key(change=1 if change else 0)
            console.print(addr_key.address)
            if qr:
                _print_qr(addr_key.address)
        else:
            key = await w.new_key(change=1 if change else 0)
            console.print(key.address)
            if qr:
                _print_qr(key.address)
    except WalletError as e:
        _handle_error(e)


# ---------------------------------------------------------------------------
# tx commands
# ---------------------------------------------------------------------------


@tx_app.command("list")
@async_command
async def tx_list(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
) -> None:
    """List wallet transactions."""
    try:
        w = await Wallet.open(wallet)
        txs = await w.transactions(as_dict=True)

        if not txs:
            console.print("No transactions.")
            return

        table = Table(title=f"Transactions — {wallet}")
        table.add_column("TxID", style="dim")
        table.add_column("Date")
        table.add_column("Confirmations", justify="right")
        table.add_column("Status")

        for tx_dict in txs:
            txid = str(tx_dict.get("txid", ""))
            table.add_row(
                txid[:16] + "..." if len(txid) > 16 else txid,
                str(tx_dict.get("date", "")),
                str(tx_dict.get("confirmations", "")),
                str(tx_dict.get("status", "")),
            )

        console.print(table)
    except WalletError as e:
        _handle_error(e)


@tx_app.command("utxos")
@async_command
async def tx_utxos(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
) -> None:
    """List unspent transaction outputs."""
    try:
        w = await Wallet.open(wallet)
        with console.status("Updating UTXOs..."):
            await w.utxos_update()
        utxos = await w.utxos()

        if not utxos:
            console.print("No UTXOs.")
            return

        table = Table(title=f"UTXOs — {wallet}")
        table.add_column("TxID", style="dim")
        table.add_column("Index", justify="right")
        table.add_column("Address")
        table.add_column("Value", justify="right")
        table.add_column("Confirmations", justify="right")

        from fluxwallet.values import Value

        for u in utxos:
            txid = str(u.get("txid", ""))
            value = Value.from_satoshi(int(u["value"]), network="flux")
            table.add_row(
                txid[:16] + "..." if len(txid) > 16 else txid,
                str(u.get("output_n", "")),
                str(u.get("address", "")),
                str(value),
                str(u.get("confirmations", "")),
            )

        console.print(table)
    except WalletError as e:
        _handle_error(e)


@tx_app.command("update")
@async_command
async def tx_update(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
) -> None:
    """Update UTXOs from network."""
    try:
        w = await Wallet.open(wallet)
        with console.status("Updating UTXOs..."):
            await w.utxos_update()
        balance = await w.balance(as_string=True)
        console.print(f"Updated. Balance: {balance}")
    except WalletError as e:
        _handle_error(e)


@tx_app.command("send")
@async_command
async def tx_send(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    address: Annotated[str, typer.Argument(help="Destination address")],
    amount: Annotated[
        str, typer.Argument(help="Amount in FLUX (e.g. 1.5) or satoshis with --sat")
    ],
    sat: Annotated[bool, typer.Option("--sat", help="Amount is in satoshis")] = False,
    fee: Annotated[int | None, typer.Option("--fee", help="Fee in satoshis")] = None,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip confirmation")] = False,
    relay: Annotated[
        str, typer.Option("--relay", help="SSP relay server URL")
    ] = "relay.sspwallet.io",
    timeout: Annotated[
        int, typer.Option("--timeout", help="SSP Key approval timeout in seconds")
    ] = 300,
) -> None:
    """Send a transaction. Automatically uses SSP co-signing for multisig wallets."""
    from fluxwallet.values import Value, value_to_satoshi

    ssp = None
    try:
        amount_sat = int(amount) if sat else value_to_satoshi(amount)

        w = await Wallet.open(wallet)
        with console.status("Updating UTXOs..."):
            await w.utxos_update()

        amt_str = Value.from_satoshi(amount_sat, network="flux").format_unit()

        if not yes:
            typer.confirm(f"Send {amt_str} to {address}?", abort=True)

        if w.multisig and w.ssp_peer_pubkey:
            # SSP multisig — co-sign via relay
            from fluxwallet.ssp import SSPWallet

            ssp = await SSPWallet.from_existing(w, relay)
            with console.status("Waiting for SSP Key approval..."):
                txid = await ssp.send([(address, amount_sat)], fee=fee, timeout=timeout)
            console.print(
                Panel(
                    f"[bold]TxID:[/bold] {txid}",
                    title="Transaction Sent",
                )
            )
        else:
            # Standard single-sig send
            wt = await w.send([(address, amount_sat)], fee=fee, offline=False)
            console.print(
                Panel(
                    f"[bold]TxID:[/bold] {wt.tx.txid}",
                    title="Transaction Sent",
                )
            )
    except Exception as e:
        _handle_error(e)
    finally:
        if ssp:
            await ssp.close()


@tx_app.command("sweep")
@async_command
async def tx_sweep(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    address: Annotated[str, typer.Argument(help="Destination address")],
    fee: Annotated[int | None, typer.Option("--fee", help="Fee in satoshis")] = None,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip confirmation")] = False,
) -> None:
    """Sweep all funds to an address."""
    try:
        w = await Wallet.open(wallet)
        with console.status("Updating UTXOs..."):
            await w.utxos_update()
        balance = await w.balance(as_string=True)

        if not yes:
            typer.confirm(f"Sweep {balance} to {address}?", abort=True)

        wt = await w.sweep(address, fee=fee, offline=False)
        console.print(
            Panel(
                f"[bold]TxID:[/bold] {wt.tx.txid}",
                title="Sweep Sent",
            )
        )
    except (WalletError, Exception) as e:
        _handle_error(e)


# ---------------------------------------------------------------------------
# ssp commands
# ---------------------------------------------------------------------------


@ssp_app.command("pair")
@async_command
async def ssp_pair(
    wallet: Annotated[
        str | None, typer.Argument(help="Existing multisig wallet to re-pair")
    ] = None,
    new: Annotated[
        str | None,
        typer.Option("--new", help="Create new multisig wallet with this name"),
    ] = None,
    restore: Annotated[
        bool,
        typer.Option(
            "--restore", "-r", help="Restore from existing mnemonic (prompted)"
        ),
    ] = False,
    relay: Annotated[
        str, typer.Option("--relay", help="Relay server URL")
    ] = "relay.sspwallet.io",
) -> None:
    """Pair or re-pair a wallet with SSP Key."""
    from fluxwallet.mnemonic import Mnemonic
    from fluxwallet.ssp import SSPWallet
    from fluxwallet.wallets import wallet_exists

    if not wallet and not new:
        console.print(
            "[bold red]Error:[/bold red] Provide a wallet name to re-pair, or --new NAME to create one."
        )
        raise typer.Exit(1)

    ssp = None
    try:
        if new:
            if await wallet_exists(new):
                _handle_error(WalletError(f"Wallet '{new}' already exists"))

            if restore:
                seed_phrase = typer.prompt("Mnemonic seed phrase", hide_input=True)
            else:
                m = Mnemonic()
                seed_phrase = m.generate()
                console.print(
                    Panel(
                        seed_phrase,
                        title="Generated Mnemonic — SAVE THIS",
                        border_style="red",
                    )
                )

            await _ensure_encrypted()
            ssp = await SSPWallet.create_paired(new, seed_phrase, relay)
            is_repair = False
            name = new
        else:
            if wallet is None:
                console.print(
                    "[bold red]Error:[/bold red] Provide a wallet name to re-pair."
                )
                raise typer.Exit(1)
            w = await Wallet.open(wallet)
            if not w.multisig:
                _handle_error(
                    WalletError(
                        f"'{wallet}' is not a multisig wallet. Use --new to create one."
                    )
                )
            ssp = await SSPWallet.repair(w, relay)
            is_repair = True
            name = wallet

        # Step 1: BTC identity sync
        btc_xpub = ssp.xpub_identity()
        identity = ssp.identity_key()

        console.print(Panel("Scan with SSP Key (BTC identity)", title="Step 1"))
        _print_qr(btc_xpub)
        console.print(f"Manual: btc:{btc_xpub}", soft_wrap=True)

        with console.status("Waiting for SSP Key BTC sync..."):
            await ssp.wait_for_btc_sync(timeout=300)
        console.print("[green]BTC sync received.[/green]")

        # Step 2: Flux chain sync
        flux_xpub = await ssp.pair_with_key()

        console.print(Panel("Switch to Flux in SSP Key, then scan", title="Step 2"))
        _print_qr(flux_xpub)
        console.print(f"Manual: flux:{flux_xpub}", soft_wrap=True)
        console.print(f"Identity: {identity.address()}")

        with console.status("Waiting for SSP Key Flux sync..."):
            await ssp.wait_for_chain_sync(timeout=300)
        console.print("[green]Flux sync received.[/green]")

        # Step 3: Complete
        if is_repair:
            await ssp.complete_repair()
            console.print(Panel(f"Re-pairing complete for: {name}", title="Done"))
        else:
            ms_wallet = await ssp.complete_pairing()
            key = await ms_wallet.new_key()
            console.print(
                Panel(
                    f"[bold]Wallet:[/bold]  {ms_wallet.name}\n"
                    f"[bold]Address:[/bold] {key.address}",
                    title="Multisig Wallet Created",
                )
            )

    except KeyboardInterrupt:
        console.print("\nPairing cancelled.")
        raise typer.Exit(1)
    except Exception as e:
        _handle_error(e)
    finally:
        if ssp:
            await ssp.close()


@ssp_app.command("info")
@async_command
async def ssp_info(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
) -> None:
    """Show SSP wallet identity info."""
    try:
        w = await Wallet.open(wallet)

        info = (
            f"[bold]Name:[/bold]      {w.name}\n"
            f"[bold]Multisig:[/bold]  {w.multisig}\n"
            f"[bold]Network:[/bold]   {w.network.name}"
        )

        if w.ssp_peer_pubkey:
            from fluxwallet.ssp import _derive_relay_auth

            private_cosigner = None
            for cs in w.cosigner:
                if cs.main_key and cs.main_key.is_private:
                    private_cosigner = cs
                    break

            if private_cosigner and private_cosigner.main_key is not None:
                mk = private_cosigner.main_key
                if is_wallet_key(mk):
                    mk_result = mk.key()
                    if mk_result is not None:
                        master_key = mk_result
                elif is_hdkey(mk):
                    master_key = mk
                else:
                    master_key = None
                if master_key is not None:
                    wk_identity, witness_script, our_pubkey = _derive_relay_auth(
                        master_key,
                        w.ssp_peer_pubkey,
                    )
                    info += (
                        f"\n[bold]Paired:[/bold]    yes"
                        f"\n[bold]wkIdentity:[/bold]{wk_identity}"
                        f"\n[bold]Our pubkey:[/bold]{our_pubkey[:16]}..."
                        f"\n[bold]Peer pubkey:[/bold]{w.ssp_peer_pubkey[:16]}..."
                    )
        else:
            info += "\n[bold]Paired:[/bold]    no"

        console.print(Panel(info, title=f"SSP — {w.name}"))
    except WalletError as e:
        _handle_error(e)


# ---------------------------------------------------------------------------
# db commands
# ---------------------------------------------------------------------------


@db_app.command("info")
@async_command
async def db_info() -> None:
    """Show wallet file info."""
    wallet_path = str(DEFAULT_WALLET_FILE)
    exists = Path(wallet_path).exists()
    encrypted = is_wallet_file(wallet_path) if exists else False
    info = (
        f"[bold]Path:[/bold]      {wallet_path}\n"
        f"[bold]Exists:[/bold]    {'yes' if exists else 'no'}\n"
        f"[bold]Encrypted:[/bold] {'yes' if encrypted else 'n/a'}"
    )
    console.print(Panel(info, title="Wallet File"))


@db_app.command("change-password")
@async_command
async def db_change_password() -> None:
    """Change the wallet file encryption password."""
    wallet_path = str(DEFAULT_WALLET_FILE)
    if not Path(wallet_path).exists():
        console.print("No wallet file found. Create a wallet first.")
        return

    old_password = typer.prompt("Current password", hide_input=True)
    new_password = typer.prompt("New password", hide_input=True)
    confirm = typer.prompt("Confirm new password", hide_input=True)
    if new_password != confirm:
        _handle_error(Exception("Passwords do not match"))

    try:
        _change_wallet_password(wallet_path, old_password, new_password)
        console.print("[green]Password changed.[/green]")
    except Exception as e:
        _handle_error(e)


@db_app.command("migrate")
@async_command
async def db_migrate(
    source: Annotated[
        str, typer.Option("--from", help="Path to legacy SQLite database")
    ],
    password: Annotated[
        str | None,
        typer.Option("--password", "-p", help="Password for new wallet file"),
    ] = None,
) -> None:
    """Migrate a legacy SQLite wallet database to the new encrypted format."""
    from fluxwallet.migrate import migrate_sqlite_to_store

    if not Path(source).exists():
        _handle_error(Exception(f"Source file not found: {source}"))

    if not password:
        password = typer.prompt(
            "Choose a password for the new wallet file", hide_input=True
        )
        confirm = typer.prompt("Confirm password", hide_input=True)
        if password != confirm:
            _handle_error(Exception("Passwords do not match"))

    wallet_path = str(DEFAULT_WALLET_FILE)
    if Path(wallet_path).exists():
        _handle_error(
            Exception(f"Wallet file already exists at {wallet_path}. Remove it first.")
        )

    store = migrate_sqlite_to_store(source)
    mk = store.save(password, path=wallet_path)

    from fluxwallet.wallet_file import store_key_in_keyring

    stored = store_key_in_keyring(mk.hex())

    console.print(
        f"[green]Migrated {len(store.wallets)} wallets, {len(store.keys)} keys, "
        f"{len(store.transactions)} transactions[/green]"
    )
    console.print(f"Saved to: {wallet_path}")
    if stored:
        console.print("[green]Master key stored in OS keychain.[/green]")
    else:
        console.print(
            "[yellow]No keychain available — you'll need your password to unlock.[/yellow]"
        )


# ---------------------------------------------------------------------------
# shielded commands
# ---------------------------------------------------------------------------


FLUX_EXPLORER_URL = "http://178.79.183.164:42067"
FLUX_COIN_TYPE = 19167


async def _find_sapling_master(wallet_name: str) -> StoredKey:
    """Find the master Sapling key (spending/viewing material) for a wallet."""
    from fluxwallet.wallet.core import _get_store

    store = await _get_store()
    for k in store.keys.values():
        if k.key_type == "sapling" and k.name == f"{wallet_name}_sapling":
            return k
    raise ValueError(
        f"No Sapling key found for wallet '{wallet_name}'. "
        "Recreate the wallet from its mnemonic to enable shielded support."
    )


async def _load_sapling_key(wallet_name: str) -> SaplingSpendingKey:
    """Load the stored Sapling spending key for a wallet."""
    from fluxwallet.sapling.keys import SaplingSpendingKey

    k = await _find_sapling_master(wallet_name)
    if k.private is None:
        raise ValueError(f"Sapling key for '{wallet_name}' has no private key")
    # Master key has no address — pass empty bytes for default_addr
    return SaplingSpendingKey(k.private, k.public or b"", b"")


async def _get_z_address(wallet_name: str) -> str:
    """Get the latest receive z-address for a wallet."""
    from fluxwallet.wallet.core import _get_store

    w = await Wallet.open(wallet_name)
    store = await _get_store()
    addrs = store.get_keys(
        wallet_id=w.wallet_id, key_type="sapling_address", change=0
    )
    if not addrs:
        raise ValueError(f"No z-address for wallet '{wallet_name}'")
    addrs.sort(key=lambda k: k.address_index, reverse=True)
    return addrs[0].address


async def _open_shielded_wallet(
    wallet_name: str, explorer: str
) -> tuple[ShieldedWallet, Wallet]:
    """Open a wallet and create its ShieldedWallet with persisted state."""
    from fluxwallet.sapling.wallet import ShieldedWallet

    w = await Wallet.open(wallet_name)
    if w.multisig:
        raise ValueError(
            "Shielded transactions are not supported for multisig wallets. "
            "Sapling uses a single spending key, not M-of-N."
        )
    sk = await _load_sapling_key(wallet_name)
    store = await _get_store()
    sw_stored = store.get_wallet(name=wallet_name)
    if sw_stored is None:
        raise ValueError(f"Wallet '{wallet_name}' not found in store")
    return ShieldedWallet(sk, explorer, w.wallet_id, store, sw_stored), w


async def _broadcast_raw_tx(raw_tx: bytes) -> str:
    """Broadcast a raw transaction and return the txid."""
    srv = Service(network="flux")
    result = await srv.sendrawtransaction(raw_tx.hex())
    return result.get("txid", raw_tx.hex()[:64])


async def _new_z_address(wallet_name: str) -> tuple[str, int]:
    """Generate the next diversified receive z-address."""
    w = await Wallet.open(wallet_name)
    addr_key = await w.new_sapling_key(change=0)
    return addr_key.address, addr_key.address_index


@shielded_app.command("address")
@async_command
async def shielded_address(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
) -> None:
    """Show the current Sapling z-address for this wallet."""
    from fluxwallet.sapling import SHIELDED_AVAILABLE

    if not SHIELDED_AVAILABLE:
        _handle_error(
            Exception("Shielded support not installed. Install fluxwallet-sapling.")
        )
        return

    try:
        z_address = await _get_z_address(wallet)

        console.print(
            Panel(
                f"[bold]Wallet:[/bold]    {wallet}\n"
                f"[bold]z-receive:[/bold] {z_address}",
                title="Shielded Address",
            )
        )
    except Exception as e:
        _handle_error(e)


@shielded_app.command("new-address")
@async_command
async def shielded_new_address(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
) -> None:
    """Generate a new diversified Sapling receive z-address."""
    from fluxwallet.sapling import SHIELDED_AVAILABLE

    if not SHIELDED_AVAILABLE:
        _handle_error(
            Exception("Shielded support not installed. Install fluxwallet-sapling.")
        )
        return

    try:
        z_address, diversifier = await _new_z_address(wallet)

        console.print(
            Panel(
                f"[bold]Wallet:[/bold]       {wallet}\n"
                f"[bold]z-receive:[/bold]    {z_address}\n"
                f"[bold]Diversifier:[/bold]  {diversifier}",
                title="New Shielded Address",
            )
        )
    except Exception as e:
        _handle_error(e)


@shielded_app.command("balance")
@async_command
async def shielded_balance(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    explorer: Annotated[
        str, typer.Option("--explorer", help="Explorer API URL")
    ] = FLUX_EXPLORER_URL,
) -> None:
    """Show shielded balance for this wallet."""
    from fluxwallet.sapling import SHIELDED_AVAILABLE

    if not SHIELDED_AVAILABLE:
        _handle_error(
            Exception("Shielded support not installed. Install fluxwallet-sapling.")
        )
        return

    from fluxwallet.values import Value

    try:
        sw, _ = await _open_shielded_wallet(wallet, explorer)

        balance_sat = sw.balance()
        balance_str = Value.from_satoshi(balance_sat, network="flux").format_unit()

        console.print(
            Panel(
                f"[bold]Wallet:[/bold]  {wallet}\n"
                f"[bold]Balance:[/bold] {balance_str}\n"
                f"[bold]Notes:[/bold]   {len(sw.unspent_notes())} unspent\n"
                f"[bold]Synced:[/bold]  block {sw.last_scanned_height}",
                title="Shielded Balance",
            )
        )
    except Exception as e:
        _handle_error(e)


@shielded_app.command("sync")
@async_command
async def shielded_sync(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    up_to: Annotated[int, typer.Option("--up-to", help="Scan up to this block height")],
    explorer: Annotated[
        str, typer.Option("--explorer", help="Explorer API URL")
    ] = FLUX_EXPLORER_URL,
) -> None:
    """Scan the blockchain for shielded notes belonging to this wallet."""
    from fluxwallet.sapling import SHIELDED_AVAILABLE

    if not SHIELDED_AVAILABLE:
        _handle_error(
            Exception("Shielded support not installed. Install fluxwallet-sapling.")
        )
        return


    try:
        sw, _ = await _open_shielded_wallet(wallet, explorer)

        with console.status("Scanning shielded transactions..."):
            new_count = await sw.sync(up_to_height=up_to)

        console.print(
            Panel(
                f"[bold]Wallet:[/bold]     {wallet}\n"
                f"[bold]New notes:[/bold]  {new_count}\n"
                f"[bold]Total:[/bold]      {len(sw.unspent_notes())} unspent\n"
                f"[bold]Scanned to:[/bold] block {sw.last_scanned_height}",
                title="Shielded Sync Complete",
            )
        )
    except Exception as e:
        _handle_error(e)


@shielded_app.command("shield")
@async_command
async def shielded_shield(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    amount: Annotated[int, typer.Argument(help="Amount in satoshis to shield")],
    fee: Annotated[int, typer.Option("--fee", help="Fee in satoshis")] = 10000,
    explorer: Annotated[
        str, typer.Option("--explorer", help="Explorer API URL")
    ] = FLUX_EXPLORER_URL,
) -> None:
    """Shield transparent funds (t->z transaction)."""
    from fluxwallet.sapling import SHIELDED_AVAILABLE

    if not SHIELDED_AVAILABLE:
        _handle_error(
            Exception("Shielded support not installed. Install fluxwallet-sapling.")
        )
        return

    from fluxwallet.encoding import addr_base58_to_pubkeyhash
    from fluxwallet.values import Value
    from fluxwallet.wallet.core import _get_store

    try:
        sw, w = await _open_shielded_wallet(wallet, explorer)

        amt_str = Value.from_satoshi(amount, network="flux").format_unit()
        typer.confirm(f"Shield {amt_str} (fee: {fee} sat)?", abort=True)

        store = await _get_store()
        utxo_list = await w.utxos()

        total_needed = amount + fee
        transparent_inputs: list[dict[str, bytes | int]] = []
        gathered = 0
        for utxo in utxo_list:
            if gathered >= total_needed:
                break
            key_id = utxo["key_id"]
            if not isinstance(key_id, int):
                continue
            k = store.get_key(key_id=key_id)
            if k is None or k.private is None:
                continue
            addr = utxo["address"]
            if not isinstance(addr, str):
                continue
            txid_hex = utxo["txid"]
            if not isinstance(txid_hex, str):
                continue
            output_n = utxo["output_n"]
            if not isinstance(output_n, int):
                continue
            utxo_value = utxo["value"]
            if not isinstance(utxo_value, int):
                continue

            pkh = addr_base58_to_pubkeyhash(addr)
            transparent_inputs.append(
                {
                    "txid": bytes.fromhex(txid_hex),
                    "vout": output_n,
                    "address_hash": pkh,
                    "value": utxo_value,
                    "secret_key": k.private,
                }
            )
            gathered += utxo_value

        if gathered < total_needed:
            console.print(
                f"[red]Insufficient transparent balance: "
                f"need {total_needed}, have {gathered}[/red]"
            )
            raise typer.Exit(1)

        with console.status("Building shielding transaction..."):
            raw_tx = await sw.shield(transparent_inputs, amount, fee=fee)

        with console.status("Broadcasting..."):
            txid = await _broadcast_raw_tx(raw_tx)

        console.print(
            Panel(
                f"[bold]txid:[/bold] {txid}",
                title="Shielding Transaction Sent",
            )
        )
    except Exception as e:
        _handle_error(e)


@shielded_app.command("send")
@async_command
async def shielded_send(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    address: Annotated[str, typer.Argument(help="Destination z-address")],
    amount: Annotated[int, typer.Argument(help="Amount in satoshis")],
    memo: Annotated[
        str, typer.Option("--memo", help="Encrypted memo (max 512 bytes)")
    ] = "",
    fee: Annotated[int, typer.Option("--fee", help="Fee in satoshis")] = 10000,
    explorer: Annotated[
        str, typer.Option("--explorer", help="Explorer API URL")
    ] = FLUX_EXPLORER_URL,
) -> None:
    """Send shielded funds (z->z transaction)."""
    from fluxwallet.sapling import SHIELDED_AVAILABLE

    if not SHIELDED_AVAILABLE:
        _handle_error(
            Exception("Shielded support not installed. Install fluxwallet-sapling.")
        )
        return

    from fluxwallet.sapling.keys import SaplingPaymentAddress
    from fluxwallet.values import Value

    try:
        sw, _ = await _open_shielded_wallet(wallet, explorer)

        from fluxwallet.encoding import bech32_decode

        addr_bytes = bech32_decode(address, prefix="za")
        dest = SaplingPaymentAddress(addr_bytes)
        amt_str = Value.from_satoshi(amount, network="flux").format_unit()
        typer.confirm(f"Send {amt_str} to {address[:20]}...?", abort=True)

        with console.status("Building shielded transaction..."):
            raw_tx = await sw.send(dest, amount, fee=fee, memo=memo.encode())

        with console.status("Broadcasting..."):
            txid = await _broadcast_raw_tx(raw_tx)

        console.print(
            Panel(
                f"[bold]txid:[/bold] {txid}",
                title="Shielded Transaction Sent",
            )
        )
    except Exception as e:
        _handle_error(e)


@shielded_app.command("deshield")
@async_command
async def shielded_deshield(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    address: Annotated[str, typer.Argument(help="Destination t-address")],
    amount: Annotated[int, typer.Argument(help="Amount in satoshis")],
    fee: Annotated[int, typer.Option("--fee", help="Fee in satoshis")] = 10000,
    explorer: Annotated[
        str, typer.Option("--explorer", help="Explorer API URL")
    ] = FLUX_EXPLORER_URL,
) -> None:
    """Deshield funds to a transparent address (z->t transaction)."""
    from fluxwallet.sapling import SHIELDED_AVAILABLE

    if not SHIELDED_AVAILABLE:
        _handle_error(
            Exception("Shielded support not installed. Install fluxwallet-sapling.")
        )
        return

    from fluxwallet.values import Value

    try:
        sw, _ = await _open_shielded_wallet(wallet, explorer)

        amt_str = Value.from_satoshi(amount, network="flux").format_unit()
        typer.confirm(f"Deshield {amt_str} to {address}?", abort=True)

        with console.status("Building deshielding transaction..."):
            raw_tx = await sw.deshield(address, amount, fee=fee)

        with console.status("Broadcasting..."):
            txid = await _broadcast_raw_tx(raw_tx)

        console.print(
            Panel(
                f"[bold]txid:[/bold] {txid}",
                title="Deshielding Transaction Sent",
            )
        )
    except Exception as e:
        _handle_error(e)


# ---------------------------------------------------------------------------
# top-level commands
# ---------------------------------------------------------------------------


@app.command("mnemonic")
def mnemonic_generate(
    words: Annotated[
        int, typer.Option("--words", "-w", help="Number of words (12 or 24)")
    ] = 24,
) -> None:
    """Generate a new mnemonic seed phrase."""
    from fluxwallet.mnemonic import Mnemonic

    if words not in (12, 24):
        _handle_error(Exception("--words must be 12 or 24"))

    strength = 256 if words == 24 else 128
    m = Mnemonic()
    phrase = m.generate(strength=strength)

    console.print(
        Panel(
            phrase,
            title=f"Mnemonic ({words} words)",
            subtitle="SAVE THIS SECURELY",
            border_style="yellow",
        )
    )
