"""从 raw block 连续解析区块头及全部交易，并验证 PoW 与 Merkle Root。"""

from __future__ import annotations

import argparse
from pathlib import Path

import requests

from bitcoin_parser import format_fields, parse_block


def get_text(url: str) -> str:
    response = requests.get(url, timeout=20)
    response.raise_for_status()
    return response.text.strip()


def load_block(args: argparse.Namespace) -> tuple[bytes, str | None]:
    if args.raw_file:
        path = Path(args.raw_file)
        raw = path.read_bytes() if args.binary else bytes.fromhex(path.read_text("ascii").strip())
        return raw, args.block_hash
    block_hash = args.block_hash or get_text(
        "https://blockstream.info/testnet/api/blocks/tip/hash"
    )
    response = requests.get(
        f"https://blockstream.info/testnet/api/block/{block_hash}/raw", timeout=30
    )
    response.raise_for_status()
    return response.content, block_hash


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--block-hash")
    parser.add_argument("--raw-file", help="离线 raw block 文件（默认按 hex 文本读取）")
    parser.add_argument("--binary", action="store_true", help="--raw-file 是二进制文件")
    parser.add_argument("--all-fields", action="store_true", help="输出全部交易的每个字段")
    args = parser.parse_args()

    raw, expected_hash = load_block(args)
    block = parse_block(raw)
    hash_ok = expected_hash is None or block["block_hash"] == expected_hash

    print("=== Bitcoin Testnet 完整 raw block 解析 ===")
    print(f"区块 Hash: {block['block_hash']}")
    print(f"Hash 与请求值一致: {hash_ok}")
    print(f"区块大小: {block['size']} B")
    print(f"交易数量: {block['transaction_count']}")
    print(f"PoW hash <= target: {block['pow_valid']}")
    print(f"Merkle Root: {block['merkle_root']}")
    print(f"Merkle Root 验证: {block['merkle_valid']}")
    print("\n--- 80 字节区块头与交易计数 ---")
    print(format_fields(block["fields"][:7]))
    print("\n--- 全部交易摘要 ---")
    for index, tx in enumerate(block["transactions"]):
        kind = "coinbase" if tx["inputs"][0]["coinbase"] else "regular"
        print(
            f"tx[{index:4d}] {kind:8s} {tx['size']:6d} B "
            f"vin={len(tx['inputs'])} vout={len(tx['outputs'])} txid={tx['txid']}"
        )
    if args.all_fields:
        print("\n--- 全部字段 ---")
        print(format_fields(block["fields"]))
    return 0 if hash_ok and block["pow_valid"] and block["merkle_valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
