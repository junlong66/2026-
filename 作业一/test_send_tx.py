import unittest

from step4_send_tx import broadcast_transaction, utxo_value


class FakeTransaction:
    def __init__(self, pushed: bool, error: str | None = None):
        self.pushed = pushed
        self.error = error


class FakeWallet:
    def __init__(self, transaction: FakeTransaction):
        self.transaction = transaction
        self.call = None

    def send_to(self, *args, **kwargs):
        self.call = (args, kwargs)
        return self.transaction


class SendTransactionTests(unittest.TestCase):
    def test_utxo_value_supports_current_dict_format(self):
        self.assertEqual(1234, utxo_value({"value": 1234}))

    def test_broadcast_flag_is_forwarded_to_bitcoinlib(self):
        wallet = FakeWallet(FakeTransaction(pushed=True))
        transaction = broadcast_transaction(wallet, "test-address", 1000)
        self.assertIs(transaction, wallet.transaction)
        self.assertTrue(wallet.call[1]["broadcast"])
        self.assertEqual("testnet", wallet.call[1]["network"])

    def test_failed_push_is_not_reported_as_success(self):
        wallet = FakeWallet(FakeTransaction(pushed=False, error="provider rejected"))
        with self.assertRaisesRegex(RuntimeError, "provider rejected"):
            broadcast_transaction(wallet, "test-address", 1000)


if __name__ == "__main__":
    unittest.main()
