"""查询 Bitcoin Testnet 地址余额。"""

import argparse
import os
from pathlib import Path

os.environ.setdefault("BCL_DATA_DIR", str(Path(__file__).with_name(".bitcoinlib")))
from bitcoinlib.services.services import Service


# 当前实验使用的测试网地址（由 step2_gen_address.py 生成）。
DEFAULT_ADDRESS = "mgpHL36GdbfuHWeeZWGq5KL7Fgb1THidS3"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("address", nargs="?", default=DEFAULT_ADDRESS)
    args = parser.parse_args()
    balance = Service(network="testnet").getbalance(args.address)
    print("=== 余额查询 ===")
    print(f"地址: {args.address}")
    print(f"余额: {balance} satoshi ({balance / 1e8:.8f} BTC)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
