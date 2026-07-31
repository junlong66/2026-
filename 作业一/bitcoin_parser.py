"""Bitcoin 交易/区块的无依赖二进制解析器。

解析位置统一采用 [start, end) 字节区间；所有多字节整数均显式处理端序。
支持 legacy 与 SegWit 交易，并分别计算 txid/wtxid。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Iterable


def hash256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


@dataclass
class Cursor:
    data: bytes
    pos: int = 0

    def take(self, size: int, name: str) -> tuple[int, bytes]:
        if size < 0 or self.pos + size > len(self.data):
            raise ValueError(
                f"{name}: 需要 {size} 字节，但 offset={self.pos}、总长={len(self.data)}"
            )
        start = self.pos
        self.pos += size
        return start, self.data[start : self.pos]


def read_varint(cursor: Cursor, name: str) -> tuple[int, int, bytes]:
    start, prefix_raw = cursor.take(1, name)
    prefix = prefix_raw[0]
    if prefix < 0xFD:
        return prefix, start, prefix_raw
    widths = {0xFD: 2, 0xFE: 4, 0xFF: 8}
    _, tail = cursor.take(widths[prefix], name)
    raw = prefix_raw + tail
    value = int.from_bytes(tail, "little")
    minimum = {0xFD: 0xFD, 0xFE: 0x10000, 0xFF: 0x100000000}[prefix]
    if value < minimum:
        raise ValueError(f"{name}: 非规范 CompactSize 编码 {raw.hex()}")
    return value, start, raw


def _field(fields: list[dict[str, Any]], name: str, start: int, raw: bytes, value: Any) -> None:
    fields.append(
        {"name": name, "start": start, "end": start + len(raw), "raw": raw, "value": value}
    )


def parse_transaction(data: bytes, offset: int = 0) -> dict[str, Any]:
    cursor = Cursor(data, offset)
    fields: list[dict[str, Any]] = []
    tx_start = offset

    start, version_raw = cursor.take(4, "version")
    version = int.from_bytes(version_raw, "little", signed=True)
    _field(fields, "version", start, version_raw, version)
    stripped = bytearray(version_raw)

    segwit = (
        cursor.pos + 2 <= len(data)
        and data[cursor.pos] == 0
        and data[cursor.pos + 1] != 0
    )
    if segwit:
        start, marker_flag = cursor.take(2, "segwit marker/flag")
        _field(fields, "segwit_marker_flag", start, marker_flag, marker_flag.hex())

    input_count, start, raw = read_varint(cursor, "input_count")
    _field(fields, "input_count", start, raw, input_count)
    stripped.extend(raw)
    inputs = []
    for index in range(input_count):
        input_start = cursor.pos
        start, prev_hash_raw = cursor.take(32, f"vin[{index}].prev_txid")
        _field(fields, f"vin[{index}].prev_txid", start, prev_hash_raw, prev_hash_raw[::-1].hex())
        start, prev_index_raw = cursor.take(4, f"vin[{index}].prev_index")
        prev_index = int.from_bytes(prev_index_raw, "little")
        _field(fields, f"vin[{index}].prev_index", start, prev_index_raw, prev_index)
        script_len, start, script_len_raw = read_varint(cursor, f"vin[{index}].script_sig_len")
        _field(fields, f"vin[{index}].script_sig_len", start, script_len_raw, script_len)
        start, script = cursor.take(script_len, f"vin[{index}].script_sig")
        _field(fields, f"vin[{index}].script_sig", start, script, script.hex())
        start, sequence_raw = cursor.take(4, f"vin[{index}].sequence")
        sequence = int.from_bytes(sequence_raw, "little")
        _field(fields, f"vin[{index}].sequence", start, sequence_raw, f"0x{sequence:08x}")
        stripped.extend(data[input_start : cursor.pos])
        inputs.append(
            {
                "prev_txid": prev_hash_raw[::-1].hex(),
                "prev_index": prev_index,
                "script_sig": script.hex(),
                "sequence": sequence,
                "coinbase": prev_hash_raw == bytes(32) and prev_index == 0xFFFFFFFF,
            }
        )

    output_count, start, raw = read_varint(cursor, "output_count")
    _field(fields, "output_count", start, raw, output_count)
    stripped.extend(raw)
    outputs = []
    for index in range(output_count):
        output_start = cursor.pos
        start, value_raw = cursor.take(8, f"vout[{index}].value")
        value = int.from_bytes(value_raw, "little")
        _field(fields, f"vout[{index}].value", start, value_raw, f"{value} sat")
        script_len, start, script_len_raw = read_varint(cursor, f"vout[{index}].script_pubkey_len")
        _field(fields, f"vout[{index}].script_pubkey_len", start, script_len_raw, script_len)
        start, script = cursor.take(script_len, f"vout[{index}].script_pubkey")
        _field(fields, f"vout[{index}].script_pubkey", start, script, script.hex())
        stripped.extend(data[output_start : cursor.pos])
        outputs.append({"value": value, "script_pubkey": script.hex()})

    witnesses: list[list[str]] = []
    if segwit:
        for input_index in range(input_count):
            item_count, start, raw = read_varint(cursor, f"witness[{input_index}].item_count")
            _field(fields, f"witness[{input_index}].item_count", start, raw, item_count)
            stack = []
            for item_index in range(item_count):
                item_len, start, raw = read_varint(
                    cursor, f"witness[{input_index}][{item_index}].length"
                )
                _field(
                    fields,
                    f"witness[{input_index}][{item_index}].length",
                    start,
                    raw,
                    item_len,
                )
                start, item = cursor.take(
                    item_len, f"witness[{input_index}][{item_index}].data"
                )
                _field(
                    fields,
                    f"witness[{input_index}][{item_index}].data",
                    start,
                    item,
                    item.hex(),
                )
                stack.append(item.hex())
            witnesses.append(stack)

    start, locktime_raw = cursor.take(4, "locktime")
    locktime = int.from_bytes(locktime_raw, "little")
    _field(fields, "locktime", start, locktime_raw, locktime)
    stripped.extend(locktime_raw)

    raw_tx = data[tx_start : cursor.pos]
    tx_hash = hash256(bytes(stripped))
    witness_hash = hash256(raw_tx)
    return {
        "start": tx_start,
        "end": cursor.pos,
        "size": len(raw_tx),
        "stripped_size": len(stripped),
        "version": version,
        "segwit": segwit,
        "inputs": inputs,
        "outputs": outputs,
        "witnesses": witnesses,
        "locktime": locktime,
        "fields": fields,
        "txid": tx_hash[::-1].hex(),
        "wtxid": witness_hash[::-1].hex(),
        "_tx_hash": tx_hash,
    }


def merkle_root(tx_hashes: list[bytes]) -> bytes:
    if not tx_hashes:
        raise ValueError("区块不能没有交易")
    level = list(tx_hashes)
    while len(level) > 1:
        if len(level) & 1:
            level.append(level[-1])
        level = [hash256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def compact_target(bits: int) -> int:
    exponent = bits >> 24
    coefficient = bits & 0x007FFFFF
    if bits & 0x00800000:
        raise ValueError("负 compact target 非法")
    return coefficient >> (8 * (3 - exponent)) if exponent <= 3 else coefficient << (8 * (exponent - 3))


def parse_block(data: bytes) -> dict[str, Any]:
    if len(data) < 81:
        raise ValueError("raw block 至少应包含 80 字节区块头和交易计数")
    cursor = Cursor(data)
    fields: list[dict[str, Any]] = []
    header_fields = [
        ("header.version", 4, lambda b: int.from_bytes(b, "little", signed=True)),
        ("header.previous_hash", 32, lambda b: b[::-1].hex()),
        ("header.merkle_root", 32, lambda b: b[::-1].hex()),
        ("header.timestamp", 4, lambda b: int.from_bytes(b, "little")),
        ("header.bits", 4, lambda b: f"0x{int.from_bytes(b, 'little'):08x}"),
        ("header.nonce", 4, lambda b: int.from_bytes(b, "little")),
    ]
    values: dict[str, Any] = {}
    for name, size, decode in header_fields:
        start, raw = cursor.take(size, name)
        value = decode(raw)
        _field(fields, name, start, raw, value)
        values[name] = value

    tx_count, start, raw = read_varint(cursor, "transaction_count")
    _field(fields, "transaction_count", start, raw, tx_count)
    transactions = []
    for index in range(tx_count):
        tx = parse_transaction(data, cursor.pos)
        cursor.pos = tx["end"]
        for field in tx["fields"]:
            field["name"] = f"tx[{index}].{field['name']}"
        fields.extend(tx["fields"])
        transactions.append(tx)
    if cursor.pos != len(data):
        raise ValueError(f"区块解析后剩余 {len(data) - cursor.pos} 字节")

    header = data[:80]
    bits = int.from_bytes(header[72:76], "little")
    target = compact_target(bits)
    block_hash_raw = hash256(header)
    calculated_merkle = merkle_root([tx["_tx_hash"] for tx in transactions])
    header_merkle = header[36:68]
    return {
        "size": len(data),
        "header": values,
        "transaction_count": tx_count,
        "transactions": transactions,
        "fields": fields,
        "block_hash": block_hash_raw[::-1].hex(),
        "target": target,
        "pow_valid": int.from_bytes(block_hash_raw, "little") <= target,
        "merkle_root": calculated_merkle[::-1].hex(),
        "merkle_valid": calculated_merkle == header_merkle,
    }


def format_fields(fields: Iterable[dict[str, Any]]) -> str:
    rows = []
    for field in fields:
        size = field["end"] - field["start"]
        rows.append(
            f"[{field['start']:6d}:{field['end']:6d}) {size:4d} B  "
            f"{field['name']}: {field['value']}"
        )
    return "\n".join(rows)


def format_bits(data: bytes, fields: Iterable[dict[str, Any]]) -> str:
    """逐字节给出 8 个 bit，并标注该字节所属的最细字段。"""
    labels = ["unclassified"] * len(data)
    for field in fields:
        for index in range(field["start"], field["end"]):
            if 0 <= index < len(labels):
                labels[index] = field["name"]
    return "\n".join(
        f"byte[{index:6d}] = 0x{byte:02x} = {byte:08b}  {labels[index]}"
        for index, byte in enumerate(data)
    )
