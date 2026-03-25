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
from typing import Annotated, TypeVar

import qrcode
import typer
from typer import rich_utils

rich_utils.STYLE_HELPTEXT = ""  # type: ignore[assignment]

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm
from rich.table import Table

from fluxwallet.config import DEFAULT_WALLET_FILE
from fluxwallet.encoding import bech32_decode
from fluxwallet.keys import HDKey
from fluxwallet.sapling import SHIELDED_AVAILABLE
from fluxwallet.services import Service
from fluxwallet.type_guards import is_hdkey, is_wallet_key
from fluxwallet.values import Value, value_to_satoshi
from fluxwallet.wallet import Wallet, WalletError
from fluxwallet.wallet.core import AUTH_ONLY_NETWORKS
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


def _print_decoded_tx(wt: object) -> None:
    """Print decoded transaction details."""
    tx = wt.tx  # type: ignore[attr-defined]
    fee_str = Value.from_satoshi(tx.fee or 0, network="flux").format_unit()
    lines = [
        f"[bold]TxID:[/bold]    {tx.txid}",
        f"[bold]Size:[/bold]    {tx.size} bytes",
        f"[bold]Fee:[/bold]     {fee_str}",
        f"[bold]Inputs:[/bold]  {len(tx.inputs)}",
    ]
    for i, inp in enumerate(tx.inputs):
        lines.append(f"  [{i}] {inp.prev_txid.hex()[:16]}... vout={inp.output_n}")
    lines.append(f"[bold]Outputs:[/bold] {len(tx.outputs)}")
    for i, out in enumerate(tx.outputs):
        out_val = Value.from_satoshi(out.value, network="flux").format_unit()
        lines.append(f"  [{i}] {out.address or '(unknown)'} {out_val}")
    console.print(Panel("\n".join(lines), title="Transaction"))


def _print_decoded_raw(raw_tx: bytes) -> None:
    """Parse and print a raw transaction hex."""
    from fluxwallet.transactions import FluxTransaction

    tx = FluxTransaction.parse(raw_tx)
    lines = [
        f"[bold]TxID:[/bold]    {tx.txid}",
        f"[bold]Size:[/bold]    {tx.size} bytes",
        f"[bold]Inputs:[/bold]  {len(tx.inputs)}",
    ]
    for i, inp in enumerate(tx.inputs):
        lines.append(f"  [{i}] {inp.prev_txid.hex()[:16]}... vout={inp.output_n}")
    lines.append(f"[bold]Outputs:[/bold] {len(tx.outputs)}")
    for i, out in enumerate(tx.outputs):
        out_val = Value.from_satoshi(out.value, network="flux").format_unit()
        lines.append(f"  [{i}] {out.address or '(unknown)'} {out_val}")
    console.print(Panel("\n".join(lines), title="Transaction"))


def _handle_error(e: Exception) -> None:
    from fluxwallet.services.core import ServiceError

    if isinstance(e, ServiceError) and e.provider_errors:
        console.print(f"[bold red]Error:[/bold red] {e.msg}")
        for provider, err in e.provider_errors.items():
            console.print(f"  [bold]{provider}:[/bold] {err}")
    else:
        console.print(f"[bold red]Error:[/bold red] {e}")
    raise typer.Exit(1)


def _confirm(message: str) -> None:
    """Rich-styled confirmation prompt. Aborts on 'no'."""
    console.print(Panel(message, border_style="yellow"))
    if not Confirm.ask("[bold]Continue?[/bold]", console=console, default=False):
        raise typer.Abort()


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
    await Wallet.ensure_loaded()


def _get_master_key(w: Wallet) -> HDKey:
    """Extract the master HDKey from a wallet (regular or multisig)."""
    if w.multisig:
        for cs in w.cosigner:
            if cs.main_key and cs.main_key.is_private:
                if is_wallet_key(cs.main_key):
                    k = cs.main_key.key()
                    if k is not None:
                        return k
                elif is_hdkey(cs.main_key):
                    return cs.main_key
        raise WalletError("No private key found in multisig cosigners")
    mk = w.main_key
    if is_wallet_key(mk):
        k = mk.key()
        if k is not None:
            return k
    elif is_hdkey(mk):
        return mk
    raise WalletError("No master key available")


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
    Wallet.configure(key_file=key_file)
    Wallet.set_password_prompt(lambda: typer.prompt("Wallet password", hide_input=True))


app = typer.Typer(
    name="fluxwallet",
    help="Flux blockchain wallet CLI\n\nUnlock: stdin pipe > --key-file > OS keychain > password prompt.",
    no_args_is_help=True,
    add_completion=False,
    callback=_global_options,
)
wallet_app = typer.Typer(help="Wallet management", no_args_is_help=True)
key_app = typer.Typer(help="Key and address management", no_args_is_help=True)
tx_app = typer.Typer(help="Transactions", no_args_is_help=True)
ssp_app = typer.Typer(help="SSP 2-of-2 multisig co-signing", no_args_is_help=True)
db_app = typer.Typer(help="Database operations", no_args_is_help=True)

def _require_shielded() -> None:
    if not SHIELDED_AVAILABLE:
        console.print(
            "[bold red]Error:[/bold red] Shielded transactions require the sapling package.\n"
            "Install with: [bold]uv pip install fluxwallet\\[shielded][/bold]"
        )
        raise typer.Exit(1)


shielded_app = typer.Typer(
    help="Shielded (Sapling) transaction management",
    no_args_is_help=True,
    callback=_require_shielded,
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
    wallets = await Wallet.list_all()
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
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    network: Annotated[
        str, typer.Option("--network", "-n", help="Network name")
    ] = "flux",
) -> None:
    """Create a new wallet from a generated mnemonic."""
    from fluxwallet.mnemonic import Mnemonic

    try:
        await _ensure_encrypted()
        mnemonic = Mnemonic().generate()
        w = await Wallet.from_mnemonic(wallet, mnemonic, network=network)
        key = await w.new_key()

        z_line = ""
        if SHIELDED_AVAILABLE:
            z_line = f"[bold]z-receive:[/bold] {await w.z_address()}\n"

        console.print(
            Panel(
                f"[bold]Name:[/bold]      {w.name}\n"
                f"[bold]Network:[/bold]   {w.network.name}\n"
                f"[bold]Receive:[/bold]   {key.address}\n"
                f"{z_line}"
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
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    network: Annotated[
        str, typer.Option("--network", "-n", help="Network name")
    ] = "flux",
) -> None:
    """Restore a wallet from a mnemonic seed phrase."""
    try:
        await _ensure_encrypted()
        mnemonic = typer.prompt("Mnemonic seed phrase", hide_input=True)
        w = await Wallet.from_mnemonic(wallet, mnemonic, network=network)
        key = await w.new_key()

        z_line = ""
        if SHIELDED_AVAILABLE:
            z_line = f"[bold]z-receive:[/bold] {await w.z_address()}\n"

        console.print(
            Panel(
                f"[bold]Name:[/bold]      {w.name}\n"
                f"[bold]Network:[/bold]   {w.network.name}\n"
                f"[bold]Receive:[/bold]   {key.address}\n"
                f"{z_line}",
                title="Wallet Restored",
            )
        )
    except WalletError as e:
        _handle_error(e)


@wallet_app.command("info")
@async_command
async def wallet_info(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
) -> None:
    """Show wallet details, balance, and receive address."""
    try:
        w = await Wallet.open(wallet)
        try:
            with console.status("Updating from network..."):
                await w.utxos_update()
        except Exception:
            pass
        balance = await w.balance(as_string=True)
        key = await w.get_key()

        # Check for stored Sapling key
        z_addr_line = ""
        if SHIELDED_AVAILABLE:
            try:
                z_addr = await w.z_address()
                max_addr = console.width - 17
                display = z_addr if len(z_addr) <= max_addr else z_addr[:max_addr - 1] + "…"
                z_addr_line = f"\n[bold]z-receive:[/bold] {display}"
            except WalletError:
                pass

        fluxid_line = ""
        try:
            from fluxwallet.keys import derive_identity_key

            master_key = _get_master_key(w)
            identity = derive_identity_key(master_key)
            fluxid_line = f"\n[bold]FluxID:[/bold]    {identity.address()}"
        except (WalletError, Exception):
            pass

        info = (
            f"[bold]Name:[/bold]      {w.name}\n"
            f"[bold]Network:[/bold]   {w.network.name}\n"
            f"[bold]Scheme:[/bold]    {w.scheme}\n"
            f"[bold]Multisig:[/bold]  {w.multisig}\n"
            f"[bold]Balance:[/bold]   {balance}\n"
            f"[bold]Receive:[/bold]   {key.address}"
            f"{z_addr_line}"
            f"{fluxid_line}"
        )
        if w.ssp_peer_pubkey:
            info += "\n[bold]SSP:[/bold]       paired"

        console.print(Panel(info, title=w.name))
    except WalletError as e:
        _handle_error(e)


@wallet_app.command("rename")
@async_command
async def wallet_rename(
    wallet: Annotated[str, typer.Argument(help="Current wallet name")],
    new_name: Annotated[str, typer.Argument(help="New wallet name")],
) -> None:
    """Rename a wallet."""
    try:
        w = await Wallet.open(wallet)
        await w.set_name(new_name)
        console.print(f"Renamed '{wallet}' to '{new_name}'.")
    except WalletError as e:
        _handle_error(e)


@wallet_app.command("find")
@async_command
async def wallet_find(
    address: Annotated[str, typer.Argument(help="Address to look up")],
) -> None:
    """Find which wallet owns an address."""
    w = await Wallet.find_by_address(address)
    if w:
        console.print(f"[bold]{w.name}[/bold] (id={w.wallet_id})")
    else:
        console.print("Address not found in any wallet.")


@wallet_app.command("delete")
@async_command
async def wallet_delete(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    yes: Annotated[
        bool, typer.Option("--yes", "-y", help="Skip confirmation")
    ] = False,
) -> None:
    """Delete a wallet."""
    from fluxwallet.wallets import wallet_delete as _wallet_delete

    if not yes:
        _confirm(f"Delete wallet '{wallet}'?")
    try:
        await _wallet_delete(wallet, force=True)
        console.print(f"Wallet '{wallet}' deleted.")
    except WalletError as e:
        _handle_error(e)


@wallet_app.command("balance")
@async_command
async def wallet_balance(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
) -> None:
    """Show wallet balance."""
    try:
        w = await Wallet.open(wallet)
        with console.status("Updating from network..."):
            await w.utxos_update()
        balance = await w.balance(as_string=True)
        console.print(f"{balance}")
    except WalletError as e:
        _handle_error(e)


@wallet_app.command("scan")
@async_command
async def wallet_scan(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
) -> None:
    """Full scan wallet from network."""
    try:
        w = await Wallet.open(wallet)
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
    limit: Annotated[int, typer.Option("--limit", "-l", help="Max keys to show")] = 0,
) -> None:
    """List wallet keys and addresses."""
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


@key_app.command("export")
@async_command
async def key_export(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    private: Annotated[
        bool, typer.Option("--private", help="Export private key (WIF)")
    ] = False,
    account: Annotated[
        int, typer.Option("--account", help="Account ID")
    ] = 0,
) -> None:
    """Export the master public key (xpub) or private key (WIF)."""
    try:
        w = await Wallet.open(wallet)

        if private:
            _confirm("This will display your PRIVATE KEY. Anyone with this key can spend your funds.")
            if w.multisig:
                wifs = w.wif_multisig(is_private=True)
                for i, wif in enumerate(wifs):
                    console.print(f"[bold]Cosigner {i}:[/bold] {wif}")
            else:
                wif = w.wif(is_private=True, account_id=account)
                if wif is None:
                    _handle_error(WalletError("Private key not available"))
                console.print(wif)
        else:
            if w.multisig:
                pm = await w.public_master(account_id=account)
                if isinstance(pm, list):
                    for i, k in enumerate(pm):
                        console.print(f"[bold]Cosigner {i}:[/bold] {k.wif}")
                else:
                    console.print(pm.wif)
            else:
                pm = await w.public_master(account_id=account)
                if isinstance(pm, list):
                    for i, k in enumerate(pm):
                        console.print(f"[bold]Cosigner {i}:[/bold] {k.wif}")
                else:
                    console.print(pm.wif)
    except (WalletError, Exception) as e:
        _handle_error(e)


@key_app.command("identity")
@async_command
async def key_identity(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    qr: Annotated[bool, typer.Option("--qr", help="Display QR code")] = False,
) -> None:
    """Show the wallet's FluxID (Bitcoin identity address for FluxOS login)."""
    from fluxwallet.keys import derive_identity_key

    try:
        w = await Wallet.open(wallet)
        master_key = _get_master_key(w)
        identity = derive_identity_key(master_key)
        console.print(
            Panel(
                f"[bold]Wallet:[/bold] {w.name}\n"
                f"[bold]FluxID:[/bold] {identity.address()}",
                title="FluxID",
            )
        )
        if qr:
            _print_qr(identity.address())
    except (WalletError, Exception) as e:
        _handle_error(e)


@key_app.command("sign")
@async_command
async def key_sign(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    message: Annotated[str, typer.Argument(help="Message to sign")],
    fluxid: Annotated[
        bool, typer.Option("--fluxid", help="Sign with FluxID identity key (Bitcoin prefix)")
    ] = False,
) -> None:
    """Sign a message with the wallet's private key."""
    import base64

    from fluxwallet.keys import sign_message

    try:
        w = await Wallet.open(wallet)

        if fluxid:
            from fluxwallet.keys import derive_identity_key

            master_key = _get_master_key(w)
            identity = derive_identity_key(master_key)
            btc_prefix = b"\x18Bitcoin Signed Message:\n"
            sig, pubkey = sign_message(message, identity, message_prefix=btc_prefix)
            address = identity.address()
        else:
            key = await w.get_key()
            hdkey = key.key()
            if hdkey is None or hdkey.private_byte is None:
                _handle_error(WalletError("No private key available for signing"))
                return
            sig, pubkey = sign_message(message, hdkey)
            address = key.address

        console.print(
            Panel(
                f"[bold]Address:[/bold]   {address}\n"
                f"[bold]Signature:[/bold] {base64.b64encode(sig).decode()}",
                title="Message Signed",
            )
        )
    except (WalletError, Exception) as e:
        _handle_error(e)


@key_app.command("verify")
@async_command
async def key_verify(
    address: Annotated[str, typer.Argument(help="Address that signed the message")],
    message: Annotated[str, typer.Argument(help="Original message")],
    signature: Annotated[str, typer.Argument(help="Base64-encoded signature")],
) -> None:
    """Verify a message signature against an address."""
    import base64

    from fluxwallet.keys import verify_message

    try:
        sig_bytes = base64.b64decode(signature)
        valid = verify_message(message, sig_bytes, address=address)
        if valid:
            console.print("[green]Valid[/green] signature.")
        else:
            console.print("[red]Invalid[/red] signature.")
            raise typer.Exit(1)
    except Exception as e:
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

        for u in utxos:
            txid = u.txid
            value = Value.from_satoshi(u.value, network="flux")
            table.add_row(
                txid[:16] + "..." if len(txid) > 16 else txid,
                str(u.output_n),
                u.address,
                str(value),
                str(u.confirmations),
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
    fee: Annotated[int | None, typer.Option("--fee", help="Fee in satoshis (auto if omitted)")] = None,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip confirmation")] = False,
    broadcast: Annotated[bool, typer.Option("--broadcast", "-b", help="Broadcast transaction")] = False,
    decode: Annotated[bool, typer.Option("--decode", "-d", help="Show decoded transaction")] = False,
    relay: Annotated[
        str, typer.Option("--relay", help="SSP relay server URL")
    ] = "relay.sspwallet.io",
    timeout: Annotated[
        int, typer.Option("--timeout", help="SSP Key approval timeout in seconds")
    ] = 300,
) -> None:
    """Create and sign a transaction. Outputs raw hex by default."""
    ssp = None
    try:
        amount_sat = int(amount) if sat else value_to_satoshi(amount)

        w = await Wallet.open(wallet)
        amt_str = Value.from_satoshi(amount_sat, network="flux").format_unit()

        if not yes:
            _confirm(f"Send {amt_str} to {address}?")

        if w.multisig and w.ssp_peer_pubkey:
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
            wt = await w.send([(address, amount_sat)], fee=fee, offline=not broadcast)
            if decode:
                _print_decoded_tx(wt)
            elif broadcast:
                console.print(
                    Panel(
                        f"[bold]TxID:[/bold] {wt.tx.txid}",
                        title="Transaction Sent",
                    )
                )
            else:
                console.print(wt.tx.raw_hex())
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
    fee: Annotated[int | None, typer.Option("--fee", help="Fee in satoshis (auto if omitted)")] = None,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip confirmation")] = False,
    broadcast: Annotated[bool, typer.Option("--broadcast", "-b", help="Broadcast transaction")] = False,
    decode: Annotated[bool, typer.Option("--decode", "-d", help="Show decoded transaction")] = False,
) -> None:
    """Sweep all funds to an address. Outputs raw hex by default."""
    try:
        w = await Wallet.open(wallet)
        balance = await w.balance(as_string=True)

        if not yes:
            _confirm(f"Sweep {balance} to {address}?")

        wt = await w.sweep(address, fee=fee, offline=not broadcast)
        if decode:
            _print_decoded_tx(wt)
        elif broadcast:
            console.print(
                Panel(
                    f"[bold]TxID:[/bold] {wt.tx.txid}",
                    title="Sweep Sent",
                )
            )
        else:
            console.print(wt.tx.raw_hex())
    except (WalletError, Exception) as e:
        _handle_error(e)


@tx_app.command("decode")
@async_command
async def tx_decode(
    raw_hex: Annotated[str, typer.Argument(help="Raw transaction hex")],
) -> None:
    """Decode and display a raw transaction."""
    from fluxwallet.transactions import FluxTransaction

    try:
        tx = FluxTransaction.parse(raw_hex)
        fee_str = Value.from_satoshi(tx.fee or 0, network="flux").format_unit()
        lines = [
            f"[bold]TxID:[/bold]    {tx.txid}",
            f"[bold]Size:[/bold]    {tx.size} bytes",
            f"[bold]Fee:[/bold]     {fee_str}",
            f"[bold]Inputs:[/bold]  {len(tx.inputs)}",
        ]
        for i, inp in enumerate(tx.inputs):
            lines.append(f"  [{i}] {inp.prev_txid.hex()[:16]}... vout={inp.output_n}")
        lines.append(f"[bold]Outputs:[/bold] {len(tx.outputs)}")
        for i, out in enumerate(tx.outputs):
            out_val = Value.from_satoshi(out.value, network="flux").format_unit()
            lines.append(f"  [{i}] {out.address or '(unknown)'} {out_val}")
        console.print(Panel("\n".join(lines), title="Transaction"))
    except Exception as e:
        _handle_error(e)


@tx_app.command("broadcast")
@async_command
async def tx_broadcast(
    raw_hex: Annotated[str, typer.Argument(help="Raw transaction hex")],
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip confirmation")] = False,
) -> None:
    """Broadcast a raw transaction to the network."""
    try:
        if not yes:
            _confirm("Broadcast this transaction?")

        srv = Service(network="flux")
        with console.status("Broadcasting..."):
            result = await srv.sendrawtransaction(raw_hex)
        console.print(
            Panel(
                f"[bold]TxID:[/bold] {result.txid}",
                title="Transaction Broadcast",
            )
        )
    except Exception as e:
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


@db_app.command("export-key")
@async_command
async def db_export_key() -> None:
    """Export the master encryption key for use with --key-file or stdin."""
    from fluxwallet.wallet_file import unwrap_master_key

    wallet_path = str(DEFAULT_WALLET_FILE)
    if not Path(wallet_path).exists():
        console.print("No wallet file found.")
        raise typer.Exit(1)

    _confirm(
        "This will display your master encryption key. "
        "Anyone with this key can decrypt your wallet."
    )

    password = typer.prompt("Wallet password", hide_input=True)
    try:
        mk = unwrap_master_key(wallet_path, password)
        console.print(Panel(mk.hex(), title="Master Key", border_style="red"))
    except Exception:
        _handle_error(Exception("Wrong password or corrupted wallet file."))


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


FLUX_COIN_TYPE = 19167


async def _broadcast_raw_tx(raw_tx: bytes) -> str:
    """Broadcast a raw transaction and return the txid."""
    srv = Service(network="flux")
    result = await srv.sendrawtransaction(raw_tx.hex())
    return result.txid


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
    try:
        w = await Wallet.open(wallet)
        z_address = await w.z_address()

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
) -> None:
    """Show shielded balance for this wallet."""
    try:
        w = await Wallet.open(wallet)
        sw = await w.open_shielded()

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
    up_to: Annotated[int | None, typer.Option("--up-to", help="Scan up to this block height")] = None,
) -> None:
    """Scan the blockchain for shielded notes belonging to this wallet."""
    try:
        w = await Wallet.open(wallet)
        sw = await w.open_shielded()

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
    amount: Annotated[
        str, typer.Argument(help="Amount in FLUX (e.g. 1.5) or satoshis with --sat")
    ],
    fee: Annotated[int, typer.Option("--fee", help="Fee in satoshis")] = 10000,
    sat: Annotated[bool, typer.Option("--sat", help="Amount is in satoshis")] = False,
) -> None:
    """Shield transparent funds (t->z transaction)."""
    console.print(
        "[bold red]Error:[/bold red] Shielding (t→z) is not supported on the Flux network.\n"
        "Flux consensus rules do not allow transparent inputs and shielded outputs in the same transaction."
    )
    raise typer.Exit(1)


@shielded_app.command("send")
@async_command
async def shielded_send(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    address: Annotated[str, typer.Argument(help="Destination z-address")],
    amount: Annotated[
        str, typer.Argument(help="Amount in FLUX (e.g. 1.5) or satoshis with --sat")
    ],
    memo: Annotated[
        str, typer.Option("--memo", help="Encrypted memo (max 512 bytes)")
    ] = "",
    fee: Annotated[int, typer.Option("--fee", help="Fee in satoshis")] = 10000,
    sat: Annotated[bool, typer.Option("--sat", help="Amount is in satoshis")] = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip confirmation")] = False,
    broadcast: Annotated[bool, typer.Option("--broadcast", "-b", help="Broadcast transaction")] = False,
    decode: Annotated[bool, typer.Option("--decode", "-d", help="Show decoded transaction")] = False,
) -> None:
    """Create a shielded transaction (z->z). Outputs raw hex by default."""
    from fluxwallet.sapling.keys import SaplingPaymentAddress

    try:
        amount_sat = int(amount) if sat else value_to_satoshi(amount)

        w = await Wallet.open(wallet)
        sw = await w.open_shielded()

        addr_bytes = bech32_decode(address, prefix="za")
        dest = SaplingPaymentAddress(addr_bytes)
        amt_str = Value.from_satoshi(amount_sat, network="flux").format_unit()
        if not yes:
            _confirm(f"Send {amt_str} to {address[:20]}...?")

        srv = Service(network="flux")
        chain_height = await srv.blockcount()

        with console.status("Building shielded transaction..."):
            raw_tx = await sw.send(dest, amount_sat, chain_height, fee=fee, memo=memo.encode())

        if decode:
            _print_decoded_raw(raw_tx)
        elif broadcast:
            with console.status("Broadcasting..."):
                txid = await _broadcast_raw_tx(raw_tx)
            console.print(
                Panel(
                    f"[bold]txid:[/bold] {txid}",
                    title="Shielded Transaction Sent",
                )
            )
        else:
            console.print(raw_tx.hex())
    except Exception as e:
        _handle_error(e)


@shielded_app.command("deshield")
@async_command
async def shielded_deshield(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
    address: Annotated[str, typer.Argument(help="Destination t-address")],
    amount: Annotated[
        str, typer.Argument(help="Amount in FLUX (e.g. 1.5) or satoshis with --sat")
    ],
    fee: Annotated[int, typer.Option("--fee", help="Fee in satoshis")] = 10000,
    sat: Annotated[bool, typer.Option("--sat", help="Amount is in satoshis")] = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip confirmation")] = False,
    broadcast: Annotated[bool, typer.Option("--broadcast", "-b", help="Broadcast transaction")] = False,
    decode: Annotated[bool, typer.Option("--decode", "-d", help="Show decoded transaction")] = False,
) -> None:
    """Create a deshielding transaction (z->t). Outputs raw hex by default."""
    try:
        amount_sat = int(amount) if sat else value_to_satoshi(amount)

        w = await Wallet.open(wallet)
        sw = await w.open_shielded()

        amt_str = Value.from_satoshi(amount_sat, network="flux").format_unit()
        if not yes:
            _confirm(f"Deshield {amt_str} to {address}?")

        srv = Service(network="flux")
        chain_height = await srv.blockcount()

        with console.status("Building deshielding transaction..."):
            raw_tx = await sw.deshield(address, amount_sat, chain_height, fee=fee)

        if decode:
            _print_decoded_raw(raw_tx)
        elif broadcast:
            with console.status("Broadcasting..."):
                txid = await _broadcast_raw_tx(raw_tx)
            console.print(
                Panel(
                    f"[bold]txid:[/bold] {txid}",
                    title="Deshielding Transaction Sent",
                )
            )
        else:
            console.print(raw_tx.hex())
    except Exception as e:
        _handle_error(e)


@shielded_app.command("notes")
@async_command
async def shielded_notes(
    wallet: Annotated[str, typer.Argument(help="Wallet name")],
) -> None:
    """List unspent shielded notes."""
    try:
        w = await Wallet.open(wallet)
        sw = await w.open_shielded()

        notes = sw.unspent_notes()
        if not notes:
            console.print("No unspent shielded notes.")
            return

        table = Table(title=f"Shielded Notes — {wallet}")
        table.add_column("Index", justify="right", style="dim")
        table.add_column("Value", justify="right")

        total = 0
        for i, note in enumerate(notes):
            val = Value.from_satoshi(note.value, network="flux").format_unit()
            table.add_row(str(i), val)
            total += note.value

        console.print(table)
        total_str = Value.from_satoshi(total, network="flux").format_unit()
        console.print(f"[bold]Total:[/bold] {total_str} ({len(notes)} notes)")
    except Exception as e:
        _handle_error(e)


# ---------------------------------------------------------------------------
# top-level commands
# ---------------------------------------------------------------------------


@app.command("network")
@async_command
async def network_info(
    network: Annotated[
        str, typer.Option("--network", "-n", help="Network name")
    ] = "flux",
) -> None:
    """Show blockchain network status."""
    try:
        srv = Service(network=network)
        with console.status("Querying network..."):
            height = await srv.blockcount()
            fee = await srv.estimatefee()

        fee_str = Value.from_satoshi(fee, network=network).format_unit()
        console.print(
            Panel(
                f"[bold]Network:[/bold]  {network}\n"
                f"[bold]Height:[/bold]   {height}\n"
                f"[bold]Fee:[/bold]      {fee_str}/KB",
                title="Network Status",
            )
        )
    except Exception as e:
        _handle_error(e)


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
