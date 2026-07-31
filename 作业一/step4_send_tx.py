"""使用 bitcoinlib 构造并广播 Testnet 交易。

私钥从环境变量 BITCOIN_TESTNET_WIF 读取，避免写进源码。
默认只检查余额；必须显式添加 --broadcast 才会产生链上操作。
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
from typing import Any

import requests

os.environ.setdefault("BCL_DATA_DIR", str(Path(__file__).with_name(".bitcoinlib")))

def open_wallet(wif: str, requested_name: str | None) -> Any:
    from bitcoinlib.keys import Key
    from bitcoinlib.wallets import Wallet
    from bitcoinlib.wallets import wallet_delete_if_exists

    suffix = hashlib.sha256(wif.encode("ascii")).hexdigest()[:10]
    name = requested_name or f"testnet_assignment_{suffix}"
    expected_address = Key(import_key=wif, network="testnet").address()
    try:
        wallet = Wallet(name)
        # A WIF is one private key, not an HD seed. Rebuild old wallets
        # created by the previous implementation if their address differs.
        if wallet.get_key().address == expected_address:
            return wallet
        wallet_delete_if_exists(name, force=True)
    except Exception:
        pass
    return Wallet.create(
        name,
        keys=wif,
        network="testnet",
        scheme="single",
        witness_type="legacy",
    )


def utxo_value(utxo: object) -> int:
    """兼容 bitcoinlib 当前的字典返回值和旧版对象返回值。"""
    if isinstance(utxo, dict):
        return int(utxo["value"])
    return int(getattr(utxo, "value"))


def broadcast_transaction(wallet: Any, to_address: str, amount: int) -> Any:
    transaction = wallet.send_to(
        to_address,
        amount,
        network="testnet",
        fee=None,
        broadcast=True,
    )
    if not getattr(transaction, "pushed", False):
        error = getattr(transaction, "error", None) or "服务端未确认交易已推送"
        raise RuntimeError(f"交易已构造并签名，但广播失败: {error}")
    return transaction


def refresh_wallet(wallet: Any, address: str) -> None:
    """Scan through bitcoinlib, falling back to Blockstream for service outages."""
    try:
        wallet.scan()
        return
    except Exception as scan_error:
        print(f"bitcoinlib 扫描失败，改用 Blockstream API: {scan_error}")
    try:
        response = requests.get(
            f"https://blockstream.info/testnet/api/address/{address}/utxo", timeout=20
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        raise RuntimeError(
            "无法查询测试网 UTXO，请检查网络后重试（bitcoinlib 和 Blockstream 均不可用）"
        ) from exc
    for item in response.json():
        wallet.utxo_add(address, item["value"], item["txid"], item["vout"])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--to", help="收款测试网地址")
    parser.add_argument("--amount", type=int, default=1000, help="发送 satoshi 数")
    parser.add_argument("--wallet-name")
    parser.add_argument(
        "--broadcast", action="store_true", help="确认构造、签名并广播真实 Testnet 交易"
    )
    args = parser.parse_args()

    wif = os.environ.get("BITCOIN_TESTNET_WIF")
    if not wif:
        raise SystemExit(
            "请先设置环境变量 BITCOIN_TESTNET_WIF；不要把 WIF 私钥写回源码。"
        )
    if args.amount <= 0:
        raise SystemExit("--amount 必须是正整数")

    wallet = open_wallet(wif, args.wallet_name)
    address = wallet.get_key().address
    try:
        refresh_wallet(wallet, address)
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc
    utxos = wallet.utxos()
    total = sum(utxo_value(item) for item in utxos)
    print(f"钱包地址: {address}")
    print(f"可用 UTXO: {len(utxos)} 个，共 {total} sat")

    if not args.broadcast:
        print("未广播。确认收款地址后加 --to ADDRESS --broadcast。")
        return 0
    if not args.to:
        raise SystemExit("--broadcast 时必须提供 --to 测试网地址")
    if total < args.amount:
        raise SystemExit("余额不足（还需预留矿工费）")

    try:
        transaction = broadcast_transaction(wallet, args.to, args.amount)
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc

    print("交易广播成功")
    print(f"TxID: {transaction.txid}")
    print(f"Raw Hex: {transaction.raw_hex()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
