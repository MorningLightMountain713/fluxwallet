import unittest

from fluxwallet.keys import HDKey, create_multisig_address, BKeyError
from fluxwallet.encoding import hash160
from fluxwallet.scripts import Script


class TestMultisigAddress(unittest.TestCase):
    """Test t3 (P2SH multisig) address generation for Flux."""

    # Well-known secp256k1 public keys (generator point and 2*G)
    PK1 = bytes.fromhex(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    )
    PK2 = bytes.fromhex(
        "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    )

    def test_multisig_address_starts_with_t3(self):
        addr, _ = create_multisig_address([self.PK1, self.PK2], 2)
        self.assertTrue(addr.startswith("t3"))

    def test_multisig_address_deterministic(self):
        addr1, rs1 = create_multisig_address([self.PK1, self.PK2], 2)
        addr2, rs2 = create_multisig_address([self.PK1, self.PK2], 2)
        self.assertEqual(addr1, addr2)
        self.assertEqual(rs1, rs2)

    def test_multisig_address_key_order_independent(self):
        """BIP67: keys should be sorted, so order shouldn't matter."""
        addr1, rs1 = create_multisig_address([self.PK1, self.PK2], 2)
        addr2, rs2 = create_multisig_address([self.PK2, self.PK1], 2)
        self.assertEqual(addr1, addr2)
        self.assertEqual(rs1, rs2)

    def test_multisig_redeemscript_structure(self):
        _, rs = create_multisig_address([self.PK1, self.PK2], 2)
        # OP_2 <pubkey1> <pubkey2> OP_2 OP_CHECKMULTISIG
        self.assertEqual(rs[0], 0x52)  # OP_2
        self.assertEqual(rs[-1], 0xAE)  # OP_CHECKMULTISIG
        self.assertEqual(rs[-2], 0x52)  # OP_2 (N keys)
        # Each key is 33 bytes compressed + 1 byte push length
        self.assertEqual(len(rs), 1 + (1 + 33) * 2 + 1 + 1)  # 71 bytes

    def test_multisig_address_matches_p2sh_hash(self):
        """Address should encode hash160(redeemscript) with p2sh prefix."""
        addr, rs = create_multisig_address([self.PK1, self.PK2], 2)
        script_hash = hash160(rs)
        # Verify by re-encoding
        from fluxwallet.encoding import pubkeyhash_to_addr_base58
        from fluxwallet.networks import Network

        net = Network("flux")
        expected_addr = pubkeyhash_to_addr_base58(
            script_hash, prefix=net.prefix_address_p2sh
        )
        self.assertEqual(addr, expected_addr)

    def test_multisig_address_known_value(self):
        """Verify a specific address for known keys."""
        addr, rs = create_multisig_address([self.PK1, self.PK2], 2)
        self.assertEqual(addr, "t3LJ1nKETfXtFfXQjr9EChrJ1t5eCSZqHyL")
        self.assertEqual(
            rs.hex(),
            "52210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            "2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee552ae",
        )

    def test_multisig_n_exceeds_keys_raises(self):
        with self.assertRaises(BKeyError):
            create_multisig_address([self.PK1], 2)

    def test_multisig_1_of_2(self):
        addr, rs = create_multisig_address([self.PK1, self.PK2], 1)
        self.assertTrue(addr.startswith("t3"))
        self.assertEqual(rs[0], 0x51)  # OP_1
        self.assertEqual(rs[-2], 0x52)  # OP_2 (N keys)

    def test_multisig_with_random_keys(self):
        k1 = HDKey(network="flux")
        k2 = HDKey(network="flux")
        assert k1.public_byte is not None and k2.public_byte is not None
        addr, rs = create_multisig_address(
            [k1.public_byte, k2.public_byte], 2, "flux"
        )
        self.assertTrue(addr.startswith("t3"))
        self.assertEqual(len(addr), 35)


class TestMultisigRedeemscriptViaScript(unittest.TestCase):
    """Test that the Script class generates identical redeemscripts."""

    PK1 = bytes.fromhex(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    )
    PK2 = bytes.fromhex(
        "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    )

    def test_script_class_matches_manual(self):
        """Script class redeemscript should match create_multisig_address."""
        _, manual_rs = create_multisig_address([self.PK1, self.PK2], 2)

        script_rs = Script(
            script_types=["multisig"],
            keys=sorted([self.PK1, self.PK2]),
            sigs_required=2,
        ).serialize()

        self.assertEqual(manual_rs, script_rs)


if __name__ == "__main__":
    unittest.main()
