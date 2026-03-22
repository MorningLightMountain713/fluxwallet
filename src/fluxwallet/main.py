# -*- coding: utf-8 -*-
#
#    fluxwallet - Python Cryptocurrency Library
#    MAIN - Load configs, initialize logging and database
#    © 2017 - 2022 October - 1200 Web Development <http://1200wd.com/>
#
#    This program is free software: you can redistribute it and/or modify
#    it under the terms of the GNU Affero General Public License as
#    published by the Free Software Foundation, either version 3 of the
#    License, or (at your option) any later version.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU Affero General Public License for more details.
#
#    You should have received a copy of the GNU Affero General Public License
#    along with this program.  If not, see <http://www.gnu.org/licenses/>.
#

import functools
import logging

# Do not remove any of the imports below, used by other files
import os
import sys
from logging.handlers import RotatingFileHandler

from fluxwallet.config.config import (
    DEFAULT_DATABASE,
    DEFAULT_DATABASE_CACHE,
    DEFAULT_LANGUAGE,
    DEFAULT_NETWORK,
    DEFAULT_WITNESS_TYPE,
    ENABLE_fluxwallet_LOGGING,
    FW_CONFIG_FILE,
    FW_DATA_DIR,
    FW_DATABASE_DIR,
    FW_INSTALL_DIR,
    FW_LOG_FILE,
    LOGLEVEL,
    MAX_TRANSACTIONS,
    NETWORK_DENOMINATORS,
    SCRIPT_TYPES_LOCKING,
    SCRIPT_TYPES_UNLOCKING,
    SEQUENCE_ENABLE_LOCKTIME,
    SEQUENCE_LOCKTIME_GRANULARITY,
    SEQUENCE_LOCKTIME_MASK,
    SEQUENCE_LOCKTIME_TYPE_FLAG,
    SEQUENCE_REPLACE_BY_FEE,
    SERVICE_CACHING_ENABLED,
    SERVICE_MAX_ERRORS,
    SIGNATURE_VERSION_STANDARD,
    SUPPORTED_ADDRESS_ENCODINGS,
    TIMEOUT_REQUESTS,
    TYPE_TEXT,
    UNITTESTS_FULL_DATABASE_TEST,
    FLUXWALLET_VERSION,
    WALLET_KEY_STRUCTURES,
    read_config,
)

# Initialize logging
logger = logging.getLogger("fluxwallet")
logger.setLevel(LOGLEVEL)

if ENABLE_fluxwallet_LOGGING:
    handler = RotatingFileHandler(
        str(FW_LOG_FILE), maxBytes=100 * 1024 * 1024, backupCount=2
    )
    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s %(funcName)s(%(lineno)d) %(message)s",
        datefmt="%Y/%m/%d %H:%M:%S",
    )
    handler.setFormatter(formatter)
    handler.setLevel(LOGLEVEL)
    logger.addHandler(handler)

    _logger = logging.getLogger(__name__)
    logger.info("WELCOME TO fluxwallet - CRYPTOCURRENCY LIBRARY")
    logger.info("Version: %s" % FLUXWALLET_VERSION)
    logger.info("Logger name: %s" % logging.__name__)
    logger.info("Read config from: %s" % FW_CONFIG_FILE)
    logger.debug("Directory databases: %s" % FW_DATABASE_DIR)
    logger.debug("Default database: %s" % DEFAULT_DATABASE)
    logger.debug("Logging to: %s" % FW_LOG_FILE)
    logger.info("Directory for data files: %s" % FW_DATA_DIR)


def script_type_default(witness_type=None, multisig=False, locking_script=False):
    """
    Determine default script type for witness type and key type combination.

    :param witness_type: Witness type, only 'legacy' is supported for Flux
    :type witness_type: str
    :param multisig: Multi-signature key or not, default is False
    :type multisig: bool
    :param locking_script: True for locking scripts, False for unlocking scripts
    :type locking_script: bool

    :return str: Default script type
    """

    if not witness_type:
        return None
    if witness_type == "legacy" and not multisig:
        return "p2pkh" if locking_script else "sig_pubkey"
    elif witness_type == "legacy" and multisig:
        return "p2sh" if locking_script else "p2sh_multisig"
    else:
        raise ValueError(
            "Only legacy witness type is supported. Got: %s" % witness_type
        )


def get_encoding_from_witness(witness_type=None):
    """
    Derive address encoding from witness type. Flux only supports base58.

    :param witness_type: Witness type
    :type witness_type: str

    :return str:
    """
    return "base58"
