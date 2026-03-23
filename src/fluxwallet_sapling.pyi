"""Type stubs for the fluxwallet_sapling C extension (PyO3)."""

from typing import TypedDict

class SpendDescription(TypedDict):
    cv: bytes
    anchor: bytes
    nullifier: bytes
    rk: bytes
    zkproof: bytes
    spend_auth_sig: bytes

class OutputDescription(TypedDict):
    cv: bytes
    cmu: bytes
    ephemeral_key: bytes
    enc_ciphertext: bytes
    out_ciphertext: bytes
    zkproof: bytes

class ShieldedTransactionResult(TypedDict):
    raw_tx: bytes
    spends: list[SpendDescription]
    outputs: list[OutputDescription]

def sapling_key_from_seed(seed: bytes, coin_type: int, account: int) -> dict[str, bytes]: ...
def sapling_derive_address(fvk: bytes, diversifier_index: int) -> dict[str, bytes]: ...
def sapling_incoming_viewing_key(fvk: bytes) -> bytes: ...
def derive_ivk(fvk: bytes) -> bytes: ...
def derive_address(fvk: bytes, diversifier_index: int) -> bytes: ...
def try_decrypt_note(ivk: bytes, cmu: bytes, ephemeral_key: bytes, enc_ciphertext: bytes) -> dict[str, bytes | int] | None: ...
def try_sapling_note_decryption(ivk: bytes, cmu: bytes, epk: bytes, enc_ciphertext: bytes, height: int) -> dict[str, bytes | int] | None: ...
def compute_nullifier(note_data: bytes, position: int, nk: bytes) -> bytes: ...
def empty_sapling_tree() -> bytes: ...
def add_commitment(tree: bytes, cmu: bytes) -> bytes: ...
def tree_root(tree: bytes) -> bytes: ...
def witness_at_position(tree: bytes, position: int) -> bytes: ...
def load_sapling_params() -> None: ...
def fetch_sapling_params(params_dir: str | None = None) -> None: ...
def params_loaded() -> bool: ...
def create_sapling_spend(
    spending_key_bytes: bytes,
    fvk_bytes: bytes,
    note_value: int,
    rcm_bytes: bytes,
    address_bytes: bytes,
    witness_bytes: bytes,
    anchor_bytes: bytes,
) -> dict[str, bytes]: ...
def create_sapling_output(
    ovk_bytes: bytes | None,
    address_bytes: bytes,
    value: int,
    memo: bytes,
) -> dict[str, bytes]: ...
def build_shielded_transaction(
    spending_key_bytes: bytes,
    spends: list[dict[str, bytes | int]],
    outputs: list[dict[str, bytes | int]],
    anchor_bytes: bytes,
    fee: int,
    transparent_inputs: list[dict[str, bytes | int]] | None = None,
    transparent_outputs: list[dict[str, bytes | int | str]] | None = None,
    sapling_activation_height: int = 558_000,
    target_height: int = 2_000_000,
    network: str = "mainnet",
) -> ShieldedTransactionResult: ...
