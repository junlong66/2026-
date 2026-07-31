"""生成 Bitcoin Testnet 地址；默认不把私钥打印到终端。"""

import argparse
import os
from pathlib import Path

# Keep bitcoinlib's log/database inside the assignment folder.
os.environ.setdefault("BCL_DATA_DIR", str(Path(__file__).with_name(".bitcoinlib")))
from bitcoinlib.keys import Key


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--show-private",
        action="store_true",
        help="显示 WIF 私钥（只应在测试网且确认终端不会被记录时使用）",
    )
    args = parser.parse_args()
    key = Key(network="testnet")
    print("=== 测试网地址生成结果 ===")
    print(f"地址: {key.address()}")
    print(f"公钥: {key.public_hex}")
    if args.show_private:
        print(f"私钥 WIF: {key.wif()}")
        print("警告：不要把这个 WIF 用于主网，也不要提交含真实资产的私钥。")
    else:
        print("私钥 WIF: [已隐藏；需要时使用 --show-private]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
