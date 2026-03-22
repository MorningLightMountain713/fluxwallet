from __future__ import annotations

import logging

_logger = logging.getLogger(__name__)


class WalletError(Exception):
    """
    Handle Wallet class Exceptions

    """

    def __init__(self, msg: str = "") -> None:
        self.msg: str = msg
        _logger.error(msg)

    def __str__(self) -> str:
        return self.msg
