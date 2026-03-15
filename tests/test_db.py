# -*- coding: utf-8 -*-
#
#    fluxwallet - Python Cryptocurrency Library
#    Unit Tests for Database
#    © 2019 December - 1200 Web Development <http://1200wd.com/>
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

import os
import unittest

from sqlalchemy.exc import OperationalError

from fluxwallet.config.config import FW_DATABASE_DIR
from fluxwallet.db import Db
from fluxwallet.db_cache import DbCache
from fluxwallet.services.services import Service
from fluxwallet.wallet import Wallet, WalletError

DATABASEFILE_UNITTESTS = os.path.join(
    str(FW_DATABASE_DIR), "fluxwallet.unittest.sqlite"
)
DATABASEFILE_TMP = os.path.join(str(FW_DATABASE_DIR), "fluxwallet.tmp.sqlite")
DATABASEFILE_CACHE_TMP = os.path.join(
    str(FW_DATABASE_DIR), "fluxwallet_cache.tmp.sqlite"
)


class TestDb(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.path.isfile(DATABASEFILE_TMP):
            os.remove(DATABASEFILE_TMP)
        if os.path.isfile(DATABASEFILE_CACHE_TMP):
            os.remove(DATABASEFILE_CACHE_TMP)

    def test_database_create_drop(self):
        dbtmp = Db(DATABASEFILE_TMP)
        Wallet.create("tmpwallet", db_uri=DATABASEFILE_TMP)
        self.assertRaisesRegex(
            WalletError,
            "Wallet with name 'tmpwallet' already exists",
            Wallet.create,
            "tmpwallet",
            db_uri=DATABASEFILE_TMP,
        )
        dbtmp.drop_db(yes_i_am_sure=True)
        Wallet.create("tmpwallet", db_uri=DATABASEFILE_TMP)

    def test_database_cache_create_drop(self):
        dbtmp = DbCache(DATABASEFILE_CACHE_TMP)
        srv = Service(
            cache_uri=DATABASEFILE_CACHE_TMP, exclude_providers=["bitaps", "bitgo"]
        )
        t = srv.gettransaction(
            "68104dbd6819375e7bdf96562f89290b41598df7b002089ecdd3c8d999025b13"
        )
        if t:
            self.assertGreaterEqual(srv.results_cache_n, 0)
            srv.gettransaction(
                "68104dbd6819375e7bdf96562f89290b41598df7b002089ecdd3c8d999025b13"
            )
            self.assertGreaterEqual(srv.results_cache_n, 1)
            dbtmp.drop_db()
            self.assertRaisesRegex(
                OperationalError,
                "",
                srv.gettransaction,
                "68104dbd6819375e7bdf96562f89290b41598df7b002089ecdd3c8d999025b13",
            )


if __name__ == "__main__":
    unittest.main()
