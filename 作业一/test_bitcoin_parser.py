import struct
import unittest

from bitcoin_parser import hash256, parse_block, parse_transaction


LEGACY_TX = bytes.fromhex(
    "01000000"
    "01"
    + "00" * 32
    + "ffffffff"
    "03"
    "010203"
    "ffffffff"
    "01"
    "00f2052a01000000"
    "01"
    "51"
    "00000000"
)

SEGWIT_TX = bytes.fromhex(
    "02000000"
    "0001"
    "01"
    + "11" * 32
    + "00000000"
    "00"
    "ffffffff"
    "01"
    "0100000000000000"
    "00"
    "02"
    "01aa"
    "02bbcc"
    "00000000"
)


class BitcoinParserTests(unittest.TestCase):
    def test_legacy_transaction(self):
        tx = parse_transaction(LEGACY_TX)
        self.assertEqual(tx["end"], len(LEGACY_TX))
        self.assertFalse(tx["segwit"])
        self.assertTrue(tx["inputs"][0]["coinbase"])
        self.assertEqual(tx["outputs"][0]["value"], 5_000_000_000)
        self.assertEqual(tx["txid"], tx["wtxid"])

    def test_segwit_txid_excludes_witness(self):
        tx = parse_transaction(SEGWIT_TX)
        self.assertTrue(tx["segwit"])
        self.assertEqual(tx["witnesses"], [["aa", "bbcc"]])
        self.assertNotEqual(tx["txid"], tx["wtxid"])

    def test_complete_block_and_merkle(self):
        tx_hash = hash256(LEGACY_TX)
        bits = 0x207FFFFF  # regtest-style easy target
        prefix = (
            struct.pack("<i", 1)
            + bytes(32)
            + tx_hash
            + struct.pack("<I", 1_700_000_000)
            + struct.pack("<I", bits)
        )
        nonce = 0
        while True:
            header = prefix + struct.pack("<I", nonce)
            if int.from_bytes(hash256(header), "little") <= 0x7FFFFF << (8 * 29):
                break
            nonce += 1
        block = parse_block(header + b"\x01" + LEGACY_TX)
        self.assertEqual(block["transaction_count"], 1)
        self.assertTrue(block["merkle_valid"])
        self.assertTrue(block["pow_valid"])


if __name__ == "__main__":
    unittest.main()
