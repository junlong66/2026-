"""作业 5/6：CKKS 密文卷积与旋转次数优化。

实现两条可核验路径：
- direct：通用“每个非零卷积偏移一次旋转”，本 Sobel 核需要 5 次。
- separable：利用 rank(K)=1，先横向再纵向，本 Sobel 核只需要 3 次。

`--simulate` 只验证槽位布局与计数；默认路径才会调用 Pyfhel 执行真实密文运算。
"""

from __future__ import annotations

import argparse
import time
from dataclasses import dataclass
from typing import Any

import numpy as np


INPUT = np.arange(1, 17, dtype=np.float64).reshape(4, 4)
KERNEL = np.array(
    [[1.0, 0.0, -1.0], [2.0, 0.0, -2.0], [1.0, 0.0, -1.0]],
    dtype=np.float64,
)
OUTPUT_SLOTS = np.array([0, 1, 4, 5])
ROW_VALID_SLOTS = np.array([0, 1, 4, 5, 8, 9, 12, 13])


@dataclass
class ConvResult:
    slots: Any
    rotations: int
    multiplies: int


def plaintext_conv2d(x: np.ndarray, kernel: np.ndarray) -> np.ndarray:
    out_h = x.shape[0] - kernel.shape[0] + 1
    out_w = x.shape[1] - kernel.shape[1] + 1
    return np.array(
        [
            [np.sum(x[i : i + 3, j : j + 3] * kernel) for j in range(out_w)]
            for i in range(out_h)
        ],
        dtype=np.float64,
    )


def rotate_left(slots: np.ndarray, offset: int) -> np.ndarray:
    return np.roll(slots, -offset)


def direct_rotation_lower_bound(kernel: np.ndarray) -> int:
    nonzero_offsets = int(np.count_nonzero(kernel))
    return nonzero_offsets - int(kernel[0, 0] != 0)


def factor_rank_one(kernel: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    if np.linalg.matrix_rank(kernel) != 1:
        raise ValueError("separable 策略只适用于 rank(K)=1 的卷积核")
    pivot_i, pivot_j = np.argwhere(kernel != 0)[0]
    row = kernel[pivot_i].copy()
    column = kernel[:, pivot_j] / kernel[pivot_i, pivot_j]
    if not np.allclose(np.outer(column, row), kernel):
        raise ValueError("卷积核数值上不可分离")
    return column, row


def separable_rotation_lower_bound(kernel: np.ndarray) -> int:
    column, row = factor_rank_one(kernel)
    return (
        int(np.count_nonzero(row)) - int(row[0] != 0)
        + int(np.count_nonzero(column)) - int(column[0] != 0)
    )


def simulate_direct(x: np.ndarray, kernel: np.ndarray) -> ConvResult:
    source = x.reshape(-1)
    result = np.zeros_like(source)
    rotations = 0
    multiplies = 0
    for di in range(3):
        for dj in range(3):
            weight = kernel[di, dj]
            if weight == 0:
                continue
            offset = di * x.shape[1] + dj
            result[OUTPUT_SLOTS] += rotate_left(source, offset)[OUTPUT_SLOTS] * weight
            rotations += int(offset != 0)
            multiplies += 1
    return ConvResult(result, rotations, multiplies)


def simulate_separable(x: np.ndarray, kernel: np.ndarray) -> ConvResult:
    column, row = factor_rank_one(kernel)
    source = x.reshape(-1)
    horizontal = np.zeros_like(source)
    rotations = 0
    multiplies = 0
    for dj, weight in enumerate(row):
        if weight == 0:
            continue
        horizontal[ROW_VALID_SLOTS] += rotate_left(source, dj)[ROW_VALID_SLOTS] * weight
        rotations += int(dj != 0)
        multiplies += 1
    result = np.zeros_like(source)
    for di, weight in enumerate(column):
        if weight == 0:
            continue
        offset = di * x.shape[1]
        result[OUTPUT_SLOTS] += rotate_left(horizontal, offset)[OUTPUT_SLOTS] * weight
        rotations += int(offset != 0)
        multiplies += 1
    return ConvResult(result, rotations, multiplies)


def mask(size: int, positions: np.ndarray, weight: float) -> np.ndarray:
    result = np.zeros(size, dtype=np.float64)
    result[positions] = weight
    return result


def multiply_plain(he: Any, ciphertext: Any, values: np.ndarray) -> Any:
    product = ciphertext * he.encodeFrac(values)
    he.rescale_to_next(product)
    return product


def rotate_left_encrypted(he: Any, ciphertext: Any, offset: int) -> Any:
    """按槽位下标左移；Pyfhel 的正 k 对应槽位左移。"""
    if offset < 0:
        raise ValueError("left-rotation offset must be non-negative")
    if offset == 0:
        return ciphertext.copy()
    return he.rotate(ciphertext, int(offset), in_new_ctxt=True)


def encrypted_direct(he: Any, encrypted_x: Any, kernel: np.ndarray) -> ConvResult:
    terms = []
    rotations = 0
    for di in range(3):
        for dj in range(3):
            weight = float(kernel[di, dj])
            if weight == 0:
                continue
            offset = di * 4 + dj
            shifted = rotate_left_encrypted(he, encrypted_x, offset)
            rotations += int(offset != 0)
            terms.append(multiply_plain(he, shifted, mask(16, OUTPUT_SLOTS, weight)))
    result = terms[0]
    for term in terms[1:]:
        result = he.add(result, term, in_new_ctxt=True)
    return ConvResult(result, rotations, len(terms))


def encrypted_separable(he: Any, encrypted_x: Any, kernel: np.ndarray) -> ConvResult:
    column, row = factor_rank_one(kernel)
    row_terms = []
    rotations = 0
    multiplies = 0
    for dj, weight in enumerate(row):
        if weight == 0:
            continue
        shifted = rotate_left_encrypted(he, encrypted_x, int(dj))
        rotations += int(dj != 0)
        row_terms.append(
            multiply_plain(he, shifted, mask(16, ROW_VALID_SLOTS, float(weight)))
        )
        multiplies += 1
    horizontal = row_terms[0]
    for term in row_terms[1:]:
        horizontal = he.add(horizontal, term, in_new_ctxt=True)

    column_terms = []
    for di, weight in enumerate(column):
        if weight == 0:
            continue
        offset = int(di * 4)
        shifted = rotate_left_encrypted(he, horizontal, offset)
        rotations += int(offset != 0)
        column_terms.append(
            multiply_plain(he, shifted, mask(16, OUTPUT_SLOTS, float(weight)))
        )
        multiplies += 1
    result = column_terms[0]
    for term in column_terms[1:]:
        result = he.add(result, term, in_new_ctxt=True)
    return ConvResult(result, rotations, multiplies)


def extract_output(slots: np.ndarray) -> np.ndarray:
    return np.asarray(slots, dtype=np.float64)[OUTPUT_SLOTS].reshape(2, 2)


def verify_result(name: str, actual: np.ndarray, expected: np.ndarray, rotations: int, lower: int) -> None:
    max_error = float(np.max(np.abs(actual - expected)))
    print(f"\n{name}:")
    print(actual)
    print(f"旋转次数: {rotations}，该策略理论下界: {lower}")
    print(f"最大绝对误差: {max_error:.6g}")
    if rotations != lower:
        raise AssertionError(f"{name} 未达到旋转次数下界")
    if not np.allclose(actual, expected, atol=1e-3, rtol=1e-4):
        raise AssertionError(f"{name} 结果不正确")


def run_simulation(strategy: str) -> int:
    expected = plaintext_conv2d(INPUT, KERNEL)
    print("=== 槽位布局模拟（不代替 FHE 实验）===")
    print(f"明文结果:\n{expected}")
    if strategy in ("direct", "both"):
        result = simulate_direct(INPUT, KERNEL)
        verify_result(
            "direct",
            extract_output(result.slots),
            expected,
            result.rotations,
            direct_rotation_lower_bound(KERNEL),
        )
    if strategy in ("separable", "both"):
        result = simulate_separable(INPUT, KERNEL)
        verify_result(
            "separable",
            extract_output(result.slots),
            expected,
            result.rotations,
            separable_rotation_lower_bound(KERNEL),
        )
    return 0


def run_fhe(strategy: str) -> int:
    try:
        from Pyfhel import Pyfhel
    except ImportError as exc:
        raise SystemExit(
            "缺少 Pyfhel。请先安装与当前 Python 兼容的 Pyfhel，"
            "或用 --simulate 仅验证槽位布局。"
        ) from exc

    expected = plaintext_conv2d(INPUT, KERNEL)
    he = Pyfhel()
    he.contextGen(
        scheme="CKKS",
        n=2**14,
        scale=2**40,
        qi_sizes=[60, 40, 40, 40, 60],
    )
    he.keyGen()
    he.rotateKeyGen()
    start = time.perf_counter()
    encrypted_x = he.encryptFrac(INPUT.reshape(-1))
    encryption_time = time.perf_counter() - start

    implementations = []
    if strategy in ("direct", "both"):
        implementations.append(
            ("direct", encrypted_direct, direct_rotation_lower_bound(KERNEL))
        )
    if strategy in ("separable", "both"):
        implementations.append(
            ("separable", encrypted_separable, separable_rotation_lower_bound(KERNEL))
        )

    print("=== Pyfhel CKKS 密文卷积 ===")
    print(f"明文结果:\n{expected}")
    print(f"加密耗时: {encryption_time:.4f}s")
    for name, implementation, lower_bound in implementations:
        start = time.perf_counter()
        result = implementation(he, encrypted_x, KERNEL)
        evaluation_time = time.perf_counter() - start
        start = time.perf_counter()
        decrypted = he.decryptFrac(result.slots)
        decryption_time = time.perf_counter() - start
        verify_result(
            name,
            extract_output(decrypted),
            expected,
            result.rotations,
            lower_bound,
        )
        print(
            f"明文乘法: {result.multiplies}，"
            f"同态计算: {evaluation_time:.4f}s，解密: {decryption_time:.4f}s"
        )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--strategy", choices=("direct", "separable", "both"), default="both"
    )
    parser.add_argument(
        "--simulate", action="store_true", help="不用 Pyfhel，仅验证布局、结果和旋转计数"
    )
    args = parser.parse_args()
    return run_simulation(args.strategy) if args.simulate else run_fhe(args.strategy)


if __name__ == "__main__":
    raise SystemExit(main())
