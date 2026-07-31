"""逐字节、逐 bit 输出一个 raw block，并标注每字节所属字段。"""

from __future__ import annotations

import argparse
from pathlib import Path

from bitcoin_parser import format_bits, parse_block


def main() -> int:
    parser = argparse.ArgumentParser(
        description="为避免一次输出数 MB，本脚本要求显式提供已下载的 raw block"
    )
    parser.add_argument("raw_file", help="raw block 文件")
    parser.add_argument("--binary", action="store_true", help="输入是二进制而不是 hex 文本")
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--end", type=int, help="结束字节（默认整个区块）")
    args = parser.parse_args()

    path = Path(args.raw_file)
    raw = path.read_bytes() if args.binary else bytes.fromhex(path.read_text("ascii").strip())
    block = parse_block(raw)
    start = max(0, args.start)
    end = len(raw) if args.end is None else min(len(raw), args.end)
    if start >= end:
        raise ValueError("必须满足 0 <= start < end <= block_size")

    # format_bits 使用绝对 offset；先生成完整映射再截取所需行。
    rows = format_bits(raw, block["fields"]).splitlines()
    print(f"block={block['block_hash']} bytes=[{start}, {end}) / {len(raw)}")
    print("\n".join(rows[start:end]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
