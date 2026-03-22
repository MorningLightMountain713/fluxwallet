import fluxwallet.config.config as _config_mod
import fluxwallet.config.opcodes
import fluxwallet.config.secp256k1

# Re-export constants directly
from fluxwallet.config.config import (
    FW_INSTALL_DIR,
    NETWORK_DENOMINATORS,
    SCRIPT_TYPES_LOCKING,
    SCRIPT_TYPES_UNLOCKING,
    SEQUENCE_ENABLE_LOCKTIME,
    SEQUENCE_LOCKTIME_GRANULARITY,
    SEQUENCE_LOCKTIME_MASK,
    SEQUENCE_LOCKTIME_TYPE_FLAG,
    SEQUENCE_REPLACE_BY_FEE,
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    SIGHASH_NONE,
    SIGHASH_SINGLE,
    SIGNATURE_VERSION_STANDARD,
    SUPPORTED_ADDRESS_ENCODINGS,
    TYPE_INT,
    TYPE_TEXT,
    WALLET_KEY_STRUCTURES,
    read_config,
)

# Dynamic config values — delegate to config module's __getattr__
def __getattr__(name):
    return getattr(_config_mod, name)
