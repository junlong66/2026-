"""获取并完整解析一笔 Bitcoin Testnet 交易。"""

from __future__ import annotations

import argparse
from pathlib import Path

import requests

from bitcoin_parser import format_bits, format_fields, parse_transaction


DEFAULT_TXID = "c1b03cda7ea30238dec63623e1dcf2523c5fe9ef49cd87d44d62d0c6024297a2"


def load_raw(args: argparse.Namespace) -> bytes:
    if args.raw_hex:
        return bytes.fromhex(args.raw_hex)
    if args.raw_file:
        text = Path(args.raw_file).read_text(encoding="ascii").strip()
        return bytes.fromhex(text)
    response = requests.get(
        f"https://blockstream.info/testnet/api/tx/{args.txid}/hex", timeout=20
    )
    response.raise_for_status()
    return bytes.fromhex(response.text.strip())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--txid", default=DEFAULT_TXID)
    parser.add_argument("--raw-hex", help="离线解析：直接传入 raw transaction hex")
    parser.add_argument("--raw-file", help="离线解析：读取只包含 hex 的文本文件")
    parser.add_argument("--bits", action="store_true", help="输出每个字节的 8 个 bit")
    args = parser.parse_args()

    raw = load_raw(args)
    tx = parse_transaction(raw)
    if tx["end"] != len(raw):
        raise ValueError(f"交易末尾多出 {len(raw) - tx['end']} 字节")

    print("=== Bitcoin 交易二进制解析 ===")
    print(f"txid : {tx['txid']}")
    print(f"wtxid: {tx['wtxid']}")
    print(f"大小: {tx['size']} B（去 witness 后 {tx['stripped_size']} B）")
    print(f"SegWit: {tx['segwit']}，输入 {len(tx['inputs'])}，输出 {len(tx['outputs'])}")
    print("\n--- 字段与精确字节范围 ---")
    print(format_fields(tx["fields"]))
    if args.bits:
        print("\n--- 逐字节 / 逐 bit ---")
        print(format_bits(raw, tx["fields"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
