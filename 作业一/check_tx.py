"""通过 Blockstream Testnet API 查询交易确认状态。"""

import argparse

import requests


DEFAULT_TXID = "c1b03cda7ea30238dec63623e1dcf2523c5fe9ef49cd87d44d62d0c6024297a2"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("txid", nargs="?", default=DEFAULT_TXID)
    args = parser.parse_args()
    urls = [
        f"https://blockstream.info/testnet/api/tx/{args.txid}",
        f"https://mempool.space/testnet/api/tx/{args.txid}",
    ]
    response = None
    last_error = None
    for url in urls:
        try:
            candidate = requests.get(url, timeout=20)
            candidate.raise_for_status()
            response = candidate
            break
        except requests.RequestException as exc:
            last_error = exc
    if response is None:
        raise SystemExit(f"两个测试网浏览器都暂时查不到该交易，请稍后重试: {last_error}")
    transaction = response.json()
    status = transaction.get("status", {})
    print("=== Testnet 交易详情 ===")
    print(f"TxID: {transaction['txid']}")
    print(
        "确认状态: "
        + (
            f"已确认（区块 {status.get('block_height')}）"
            if status.get("confirmed")
            else "未确认（mempool）"
        )
    )
    print(f"输入: {len(transaction['vin'])}，输出: {len(transaction['vout'])}")
    print(f"大小: {transaction['size']} bytes")
    for index, output in enumerate(transaction["vout"]):
        address = output.get("scriptpubkey_address", "无标准地址")
        print(f"Output[{index}]: {output['value']} sat -> {address}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
