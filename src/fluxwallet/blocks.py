#
#    fluxwallet - Python Cryptocurrency Library
#    BLOCK parsing and construction
#    © 2022 October - 1200 Web Development <http://1200wd.com/>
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

from __future__ import annotations

from copy import deepcopy
from io import BytesIO

from fluxwallet.config import DEFAULT_NETWORK
from fluxwallet.encoding import (
    double_sha256,
    int_to_varbyteint,
    read_varbyteint,
    read_varbyteint_return,
    to_bytes,
)
from fluxwallet.networks import Network
from fluxwallet.transactions import FluxTransaction
from fluxwallet.type_guards import is_network


class Block:
    def __init__(
        self,
        block_hash: bytes | str,
        version: int | bytes | str,
        prev_block: bytes | str,
        merkle_root: bytes | str,
        time: int | bytes,
        bits: int | bytes | str,
        nonce: int | bytes | str,
        transactions: list[FluxTransaction] | list[str] | None = None,
        height: int | None = None,
        confirmations: int | None = None,
        network: str | Network = DEFAULT_NETWORK,
    ) -> None:
        """
        Create a new Block object with provided parameters.

        >>> b = Block('0000000000000000000154ba9d02ddd6cee0d71d1ea232753e02c9ac6affd709', version=0x20000000, prev_block='0000000000000000000f9578cda278ae7a2002e50d8e6079d11e2ea1f672b483', merkle_root='20e86f03c24c53c12014264d0e405e014e15a02ad02c174f017ee040750f8d9d', time=1592848036, bits=387044594, nonce=791719079)
        >>> b
        <Block(0000000000000000000154ba9d02ddd6cee0d71d1ea232753e02c9ac6affd709, None, transactions: 0)>

        :param block_hash: Hash value of serialized block
        :type block_hash: bytes, str
        :param version: Block version to indicate which software / BIPs are used to create block
        :type version: bytes, str, in
        :param prev_block: Hash of previous block in blockchain
        :type prev_block: bytes, str
        :param merkle_root: Merkle root. Top item merkle chain tree to validate transactions.
        :type merkle_root: bytes, str
        :param time: Timestamp of time when block was included in blockchain
        :type time: int, bytes
        :param bits: Bits are used to indicate target / difficulty
        :type bits: bytes, str, int
        :param nonce: Number used once, n-once is used to create randomness for miners to find a suitable block hash
        :type nonce: bytes, str, int
        :param transactions: List of transaction included in this block. As list of transaction objects or list of transaction IDs strings
        :type transactions: list of FluxTransaction, list of str
        :param height: Height of this block in the Blockchain
        :type height: int
        :param confirmations: Number of confirmations for this block, or depth. Increased when new blocks are found
        :type confirmations: int
        :param network: Network, leave empty for default network
        :type network: str, Network
        """

        self.block_hash: bytes = to_bytes(block_hash)
        if isinstance(version, int):
            self.version: bytes = version.to_bytes(4, byteorder="big")
            self.version_int: int = version
        else:
            self.version = to_bytes(version)
            self.version_int = (
                0 if not self.version else int.from_bytes(self.version, "big")
            )
        self.prev_block: bytes = to_bytes(prev_block)
        self.merkle_root: bytes = to_bytes(merkle_root)
        if not isinstance(time, int):
            self.time: int = int.from_bytes(time, "big")
        else:
            self.time = time
        if isinstance(bits, int):
            self.bits: bytes = bits.to_bytes(4, "big")
            self.bits_int: int = bits
        else:
            self.bits = to_bytes(bits)
            self.bits_int = 0 if not self.bits else int.from_bytes(self.bits, "big")
        if isinstance(nonce, int):
            self.nonce: bytes = nonce.to_bytes(4, "big")
            self.nonce_int: int = nonce
        else:
            self.nonce = to_bytes(nonce)
            self.nonce_int = 0 if not self.nonce else int.from_bytes(self.nonce, "big")
        self.transactions: list[FluxTransaction | str] = (
            list(transactions) if transactions is not None else []
        )
        self.transactions_dict: list[
            dict[
                str,
                bytes
                | int
                | bool
                | str
                | None
                | list[dict[str, bytes | int | str | list[bytes]]],
            ]
        ] = []
        self.txs_data: BytesIO | None = None
        self.confirmations: int | None = confirmations
        if is_network(network):
            self.network: Network = network
        else:
            self.network = Network(network)
        self.tx_count: int = 0
        self.page: int = 1
        self.limit: int = 0
        self.height: int | None = height
        self.total_in: int = 0
        self.total_out: int = 0
        self.size: int = 0
        if (
            self.transactions
            and len(self.transactions)
            and not isinstance(self.transactions[0], str)
            and self.version_int > 1
        ):
            # first bytes of unlocking script of coinbase transaction contains block height (BIP0034)
            if (
                self.transactions[0].coinbase
                and self.transactions[0].inputs[0].unlocking_script
            ):
                calc_height: int = int.from_bytes(
                    self.transactions[0].inputs[0].unlocking_script[1:4] + b"\x00",
                    "little",
                )
                if height and calc_height != height and height > 227835:
                    raise ValueError(
                        "Specified block height %d is different than calculated block height according to "
                        "BIP0034" % height
                    )
                self.height = calc_height

    def check_proof_of_work(self) -> bool:
        """
        Check proof of work for this block. Block hash must be below target.

        This library is not optimised for mining, but you can use this for testing or learning purposes.

        >>> b = Block('0000000000000000000154ba9d02ddd6cee0d71d1ea232753e02c9ac6affd709', version=0x20000000, prev_block='0000000000000000000f9578cda278ae7a2002e50d8e6079d11e2ea1f672b483', merkle_root='20e86f03c24c53c12014264d0e405e014e15a02ad02c174f017ee040750f8d9d', time=1592848036, bits=387044594, nonce=791719079)
        >>> b.check_proof_of_work()
        True

        :return bool:
        """
        if not self.block_hash or not self.bits:
            return False
        return int.from_bytes(self.block_hash, "big") < self.target

    def __repr__(self) -> str:
        return f"<Block({self.block_hash.hex()}, {self.height}, transactions: {self.tx_count})>"

    @classmethod
    def parse(
        cls,
        raw: bytes | BytesIO,
        block_hash: bytes | None = None,
        height: int | None = None,
        parse_transactions: bool = False,
        limit: int = 0,
        network: str = DEFAULT_NETWORK,
    ) -> Block:
        """
        Create Block object from raw serialized block in bytes or BytesIO format. Wrapper for :func:`parse_bytesio`

        Get genesis block:

        >>> from fluxwallet.services.services import Service
        >>> srv = Service()
        >>> b = srv.getblock(0)
        >>> b.block_hash.hex()
        '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f'

        :param raw: Raw serialize block
        :type raw: BytesIO, bytes
        :param block_hash: Specify block hash if known to verify raw block. Value error will be raised if calculated block hash is different than specified.
        :type block_hash: bytes
        :param height: Specify height if known. Will be derived from coinbase transaction if not provided.
        :type height: int
        :param parse_transactions: Indicate if transactions in raw block need to be parsed and converted to FluxTransaction objects. Default is False
        :type parse_transactions: bool
        :param limit: Maximum number of transactions to parse. Default is 0: parse all transactions. Only used if parse_transaction is set to True
        :type limit: int
        :param network: Name of network
        :type network: str

        :return Block:
        """

        if isinstance(raw, bytes):
            b: Block = cls.parse_bytesio(
                BytesIO(raw), block_hash, height, parse_transactions, limit, network
            )
            b.size = len(raw)
            return b
        return cls.parse_bytesio(
            raw, block_hash, height, parse_transactions, limit, network
        )

    @classmethod
    def parse_bytes(
        cls,
        raw_bytes: bytes,
        block_hash: bytes | None = None,
        height: int | None = None,
        parse_transactions: bool = False,
        limit: int = 0,
        network: str = DEFAULT_NETWORK,
    ) -> Block:
        """
        Create Block object from raw serialized block in bytes or BytesIO format. Wrapper for :func:`parse_bytesio`

        Get genesis block:

        >>> from fluxwallet.services.services import Service
        >>> srv = Service()
        >>> b = srv.getblock(0)
        >>> b.block_hash.hex()
        '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f'

        :param raw_bytes: Raw serialize block
        :type raw_bytes: bytes
        :param block_hash: Specify block hash if known to verify raw block. Value error will be raised if calculated block hash is different than specified.
        :type block_hash: bytes
        :param height: Specify height if known. Will be derived from coinbase transaction if not provided.
        :type height: int
        :param parse_transactions: Indicate if transactions in raw block need to be parsed and converted to FluxTransaction objects. Default is False
        :type parse_transactions: bool
        :param limit: Maximum number of transactions to parse. Default is 0: parse all transactions. Only used if parse_transaction is set to True
        :type limit: int
        :param network: Name of network
        :type network: str

        :return Block:
        """

        raw_bytesio: BytesIO = BytesIO(raw_bytes)
        b: Block = cls.parse_bytesio(
            raw_bytesio, block_hash, height, parse_transactions, limit, network
        )
        b.size = len(raw_bytes)
        return b

    @classmethod
    def parse_bytesio(
        cls,
        raw: BytesIO,
        block_hash: bytes | None = None,
        height: int | None = None,
        parse_transactions: bool = False,
        limit: int = 0,
        network: str = DEFAULT_NETWORK,
    ) -> Block:
        """
        Create Block object from raw serialized block in BytesIO format

        Get genesis block:

        >>> from fluxwallet.services.services import Service
        >>> srv = Service()
        >>> b = srv.getblock(0)
        >>> b.block_hash.hex()
        '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f'

        :param raw: Raw serialize block
        :type raw: BytesIO
        :param block_hash: Specify block hash if known to verify raw block. Value error will be raised if calculated block hash is different than specified.
        :type block_hash: bytes
        :param height: Specify height if known. Will be derived from coinbase transaction if not provided.
        :type height: int
        :param parse_transactions: Indicate if transactions in raw block need to be parsed and converted to FluxTransaction objects. Default is False
        :type parse_transactions: bool
        :param limit: Maximum number of transactions to parse. Default is 0: parse all transactions. Only used if parse_transaction is set to True
        :type limit: int
        :param network: Name of network
        :type network: str

        :return Block:
        """
        block_header: bytes = raw.read(80)
        _hash_result = double_sha256(block_header)
        if not isinstance(_hash_result, bytes):
            _hash_result = _hash_result.encode()
        block_hash_calc: bytes = _hash_result[::-1]
        if not block_hash:
            block_hash = block_hash_calc
        elif block_hash != block_hash_calc:
            raise ValueError(
                f"Provided block hash does not correspond to calculated block hash {block_hash_calc.hex()}"
            )

        raw.seek(0)
        version: bytes = raw.read(4)[::-1]
        prev_block: bytes = raw.read(32)[::-1]
        merkle_root: bytes = raw.read(32)[::-1]
        time: bytes = raw.read(4)[::-1]
        bits: bytes = raw.read(4)[::-1]
        nonce: bytes = raw.read(4)[::-1]
        tx_count: int = read_varbyteint(raw)
        tx_start_pos: int = raw.tell()
        txs_data_size: int = raw.seek(0, 2)
        raw.seek(tx_start_pos)
        transactions: list[FluxTransaction] = []

        while parse_transactions and raw.tell() < txs_data_size:
            if limit != 0 and len(transactions) >= limit:
                break
            t: FluxTransaction = FluxTransaction.parse_bytesio(raw, strict=False)
            transactions.append(t)
            # TODO: verify transactions, need input value from previous txs
            # if verify and not t.verify():
            #     raise ValueError("Could not verify transaction %s in block %s" % (t.txid, block_hash))

        if parse_transactions and limit == 0 and tx_count != len(transactions):
            raise ValueError(
                "Number of found transactions %d is not equal to expected number %d"
                % (len(transactions), tx_count)
            )

        block: Block = cls(
            block_hash,
            version,
            prev_block,
            merkle_root,
            time,
            bits,
            nonce,
            transactions,
            height,
            network=network,
        )
        block.txs_data = raw
        block.tx_count = tx_count
        return block

    def parse_transactions(self, limit: int = 0) -> None:
        """
        Parse raw transactions from Block, if transaction data is available in txs_data attribute. Creates
        FluxTransaction objects in Block.

        :param limit: Maximum number of transactions to parse
        :type limit: int

        :return:
        """
        n: int = 0
        while (
            self.txs_data
            and (limit == 0 or n < limit)
            and len(self.transactions) < self.tx_count
        ):
            t: FluxTransaction = FluxTransaction.parse_bytesio(
                self.txs_data, strict=False, network=self.network
            )  # , check_size=False
            self.transactions.append(t)
            n += 1

    def parse_transactions_dict(
        self,
    ) -> list[
        dict[
            str,
            bytes
            | int
            | bool
            | str
            | None
            | list[dict[str, bytes | int | str | list[bytes]]],
        ]
    ]:
        """
        Parse raw transactions from Block, if transaction data is available in txs_data attribute. Returns a list of
        transactions dictionaries.

        Only works if transactions are not parsed yet with :func:`parse_transactions` or parse_transactions=True when
        creating a new block object.

        :return:
        """
        transactions_dict: list[
            dict[
                str,
                bytes
                | int
                | bool
                | str
                | None
                | list[dict[str, bytes | int | str | list[bytes]]],
            ]
        ] = []
        txs_data_orig: BytesIO | None = deepcopy(self.txs_data)
        while self.txs_data and len(self.transactions) < self.tx_count:
            tx: (
                dict[
                    str,
                    bytes
                    | int
                    | bool
                    | str
                    | None
                    | list[dict[str, bytes | int | str | list[bytes]]],
                ]
                | bool
            ) = self.parse_transaction_dict()
            if not tx or isinstance(tx, bool):
                break
            transactions_dict.append(tx)
        self.txs_data = txs_data_orig
        return transactions_dict

    def parse_transaction(self) -> FluxTransaction | None:
        """
        Parse a single transaction from Block, if transaction data is available in txs_data attribute. Add
        FluxTransaction object in Block and return the transaction

        :return FluxTransaction | None:
        """
        if self.txs_data and len(self.transactions) < self.tx_count:
            t: FluxTransaction = FluxTransaction.parse_bytesio(
                self.txs_data, strict=False, network=self.network
            )  # , check_size=False
            self.transactions.append(t)
            return t
        return None

    def parse_transaction_dict(
        self,
    ) -> (
        dict[
            str,
            bytes
            | int
            | bool
            | str
            | None
            | list[dict[str, bytes | int | str | list[bytes]]],
        ]
        | bool
    ):
        """
        Parse a single transaction from Block, if transaction data is available in txs_data attribute. Add
        FluxTransaction object in Block and return the transaction

        :return FluxTransaction:
        """
        if self.txs_data and len(self.transactions) < self.tx_count:
            tx: dict[
                str,
                bytes
                | int
                | bool
                | str
                | None
                | list[dict[str, bytes | int | str | list[bytes]]],
            ] = {
                "height": self.height,
                "coinbase": False,
                "flag": None,
                "witness_type": "legacy",
                "version": self.txs_data.read(4)[::-1],
            }
            if not tx["version"]:
                return False
            raw_flag: bytes = b""
            if self.txs_data.read(1) == b"\0":
                flag: bytes = self.txs_data.read(1)
                if flag == b"\1":
                    tx["witness_type"] = "segwit"
                raw_flag += b"\0\1"
            else:
                self.txs_data.seek(-1, 1)

            n_inputs: int
            raw_n_inputs: bytes
            n_inputs, raw_n_inputs = read_varbyteint_return(self.txs_data)

            inputs: list[dict[str, bytes | int | str | list[bytes]]] = []
            inputs_raw: bytes = b""
            for n in range(0, n_inputs):
                inp: dict[str, bytes | int | str | list[bytes]] = {
                    "prev_txid": self.txs_data.read(32)[::-1]
                }
                if len(inp["prev_txid"]) != 32:
                    raise Exception(
                        "Input transaction hash not found. Probably malformed self.txs_data transaction"
                    )
                inp["output_n"] = self.txs_data.read(4)[::-1]
                unlocking_script_size: int
                unlocking_script_size_raw: bytes
                (
                    unlocking_script_size,
                    unlocking_script_size_raw,
                ) = read_varbyteint_return(self.txs_data)
                inp["unlocking_script"] = self.txs_data.read(unlocking_script_size)
                inp["inp_type"] = "legacy"
                if tx["witness_type"] == "segwit" and not unlocking_script_size:
                    inp["inp_type"] = "segwit"
                inp["sequence_number"] = self.txs_data.read(4)
                tx["coinbase"] = False
                if inp["prev_txid"] == 32 * b"\0":
                    tx["coinbase"] = True
                inputs.append(inp)
                inputs_raw += (
                    inp["prev_txid"][::-1]
                    + inp["output_n"][::-1]
                    + unlocking_script_size_raw
                    + inp["unlocking_script"]
                    + inp["sequence_number"]
                )
            tx["inputs"] = inputs

            outputs: list[dict[str, bytes | int | str | list[bytes]]] = []
            outputs_raw: bytes = b""
            n_outputs: int
            raw_n_outputs: bytes
            n_outputs, raw_n_outputs = read_varbyteint_return(self.txs_data)
            tx["output_total"] = 0
            for n in range(0, n_outputs):
                outp: dict[str, bytes | int | str | list[bytes]] = {}
                outp_value: bytes = self.txs_data.read(8)
                outp["value"] = int.from_bytes(outp_value[::-1], "big")
                lock_script_size: int
                lock_script_size_raw: bytes
                lock_script_size, lock_script_size_raw = read_varbyteint_return(
                    self.txs_data
                )
                outp["lock_script"] = self.txs_data.read(lock_script_size)
                outputs.append(outp)
                outp["output_n"] = n
                tx["output_total"] += outp["value"]
                outputs_raw += outp_value + lock_script_size_raw + outp["lock_script"]
            if not outputs:
                raise Exception("Error no outputs found in this transaction")
            tx["outputs"] = outputs

            witnesses_raw: bytes = b""
            if tx["witness_type"] == "segwit":
                for n in range(0, len(inputs)):
                    n_items: int
                    raw_n_items: bytes
                    n_items, raw_n_items = read_varbyteint_return(self.txs_data)
                    witnesses_raw += raw_n_items
                    if not n_items:
                        continue
                    # script = Script()
                    witness_list: list[bytes] = []
                    inputs[n]["witnesses"] = witness_list
                    for _m in range(0, n_items):
                        item_size: int
                        raw_item_size: bytes
                        item_size, raw_item_size = read_varbyteint_return(self.txs_data)
                        witnesses_raw += raw_item_size
                        witness: bytes = self.txs_data.read(item_size)
                        witnesses_raw += witness
                        witness_list.append(witness)

            tx_locktime: bytes = self.txs_data.read(4)
            tx["locktime"] = int.from_bytes(tx_locktime[::-1], "big")
            tx["rawtx"] = (
                tx["version"][::-1]
                + raw_flag
                + raw_n_inputs
                + inputs_raw
                + raw_n_outputs
                + outputs_raw
                + witnesses_raw
                + tx_locktime
            )
            tx["txid"] = double_sha256(
                tx["version"][::-1]
                + raw_n_inputs
                + inputs_raw
                + raw_n_outputs
                + outputs_raw
                + tx_locktime
            )[::-1]
            tx["size"] = len(tx["rawtx"])
            # TODO: tx['vsize'] = len(tx['rawtx'])
            return tx
        return False

    def as_dict(
        self,
    ) -> dict[str, str | int | float | None | list[FluxTransaction | str]]:
        """
        Get representation of current Block as dictionary.

        :return dict:
        """
        return {
            "block_hash": self.block_hash.hex(),
            "height": self.height,
            "version": self.version_int,
            "prev_block": None if not self.prev_block else self.prev_block.hex(),
            "merkle_root": self.merkle_root.hex(),
            "timestamp": self.time,
            "bits": self.bits_int,
            "nonce": self.nonce_int,
            "target": self.target_hex,
            "difficulty": self.difficulty,
            "tx_count": self.tx_count,
            "transactions": self.transactions,
            "confirmations": self.confirmations,
        }

    @property
    def target(self) -> int:
        """
        Block target calculated from block's bits. Block hash must be below this target. Used to calculate
        block difficulty.

        :return int:
        """
        if not self.bits:
            return 0
        exponent: int = self.bits[0]
        coefficient: int = int.from_bytes(b"\x00" + self.bits[1:], "big")
        return coefficient * 256 ** (exponent - 3)

    @property
    def target_hex(self) -> str:
        """
        Block target in hexadecimal string of 64 characters.

        :return str:
        """
        if not self.bits:
            return ""
        return hex(int(self.target))[2:].zfill(64)

    @property
    def difficulty(self) -> float | int:
        """
        Block difficulty calculated from bits / target. Human readable representation of block's target.

        Genesis block has difficulty of 1.0

        >>> from fluxwallet.services.services import Service
        >>> srv = Service()
        >>> b = srv.getblock(0)
        >>> b.difficulty
        1.0

        :return float:
        """
        if not self.bits:
            return 0
        return 0xFFFF * 256 ** (0x1D - 3) / self.target

    def serialize(self) -> bytes:
        """
        Serialize raw block in bytes.

        A block consists of a 80 bytes header:
        * version - 4 bytes
        * previous block - 32 bytes
        * merkle root - 32 bytes
        * timestamp - 4 bytes
        * bits - 4 bytes
        * nonce - 4 bytes

        Followed by a list of raw serialized transactions.

        Method will raise an error if one of the header fields is missing or has an incorrect size.

        :return bytes:
        """
        if len(self.transactions) != self.tx_count or len(self.transactions) < 1:
            raise ValueError(
                "Block contains incorrect number of transactions, can not serialize"
            )
        rb: bytes = self.version[::-1]
        rb += self.prev_block[::-1]
        rb += self.merkle_root[::-1]
        rb += self.time.to_bytes(4, "little")
        rb += self.bits[::-1]
        rb += self.nonce[::-1]
        if len(rb) != 80:
            raise ValueError(
                "Missing or incorrect length of 1 of the block header variables: version, prev_block, "
                "merkle_root, time, bits or nonce."
            )
        rb += int_to_varbyteint(len(self.transactions))
        for t in self.transactions:
            if isinstance(t, str):
                raise ValueError("Cannot serialize block with unparsed transaction IDs")
            rb += t.raw()
        return rb

    @property
    def version_bin(self) -> str:
        """
        Get the block version as binary string. Since BIP9 protocol changes are signaled by changing one of the 29
        last bits of the version number.

        >>> from fluxwallet.services.services import Service
        >>> srv = Service()
        >>> b = srv.getblock(450001)
        >>> print(b.version_bin)
        00100000000000000000000000000010

        :return str:
        """
        return bin(self.version_int)[2:].zfill(32)

    def version_bips(self) -> list[str]:
        """
        Extract version signaling information from the block's version number.

        The block version shows which software the miner used to create the block. Changes to the bitcoin
        protocol are described in Bitcoin Improvement Proposals (BIPs) and a miner shows which BIPs it supports
        in the block version number.

        This method returns a list of BIP version number as string.

        Example: This block uses the BIP9 versioning system and signals BIP141 (segwit)
        >>> from fluxwallet.services.services import Service
        >>> srv = Service()
        >>> b = srv.getblock(450001)
        >>> print(b.version_bips())
        ['BIP9', 'BIP141']

        :return list of str:
        """
        bips: list[str] = []
        if (
            self.version_int >> 29 == 0b001
            and self.height is not None
            and self.height >= 407021
        ):
            bips.append("BIP9")
            if self.version_int >> 0 & 1 == 1:
                bips.append(
                    "BIP68"
                )  # BIP112 (CHECKSEQUENCEVERIFY), BIP113 - Relative lock-time using consensus-enforced sequence numbers
            if self.version_int >> 1 & 1 == 1:
                bips.append("BIP141")  # BIP143, BIP147 (Segwit)
            if self.version_int >> 4 & 1 == 1:
                bips.append("BIP91")  # Segwit?
            if self.version_int == 0x30000000:
                bips.append("BIP109")  # Increase block size 2MB (rejected)
            mask: int = 0x1FFFE000
            if (
                self.version_int & mask
                and self.height is not None
                and self.height >= 500000
            ):
                bips.append("BIP310")  # version-rolling
        elif self.height is not None and self.height < 500000:
            if self.version_int == 2:
                bips.append("BIP34")  # Version 2: Block Height in Coinbase
            if self.version_int == 3:
                bips.append("BIP66")  # Version 3: Strict DER signatures
            if self.version_int == 4:
                bips.append("BIP65")  # Version 4: Introduce CHECKLOCKTIMEVERIFY
            if self.version_int == 0x30000000:
                bips.append("BIP109")  # Increase block size 2MB (rejected)
            if self.version_int == 0x20000007:
                bips.append("BIP101")  # Increase block size 8MB (rejected)

        return bips

    def update_totals(self) -> None:
        self.total_in = 0
        self.total_out = 0
        for t in self.transactions:
            if isinstance(t, str):
                continue
            self.total_in += sum([i.value for i in t.inputs])
            self.total_out += sum([o.value for o in t.outputs])
