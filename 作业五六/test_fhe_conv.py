import unittest

import numpy as np

from fhe_conv_task5 import (
    INPUT,
    KERNEL,
    encrypted_direct,
    encrypted_separable,
    extract_output,
    plaintext_conv2d,
    rotate_left_encrypted,
)


class FakePyfhel:
    """只模拟本实验使用的 API；正 k 与 Pyfhel 一样表示左旋。"""

    def encodeFrac(self, values):
        return np.asarray(values, dtype=np.float64)

    def rotate(self, ciphertext, k, in_new_ctxt=False):
        assert in_new_ctxt
        return np.roll(ciphertext, -k)

    def rescale_to_next(self, ciphertext):
        return None

    def add(self, ciphertext, ciphertext_other, in_new_ctxt=False):
        assert in_new_ctxt
        return ciphertext + ciphertext_other


class EncryptedLayoutTests(unittest.TestCase):
    def setUp(self):
        self.he = FakePyfhel()
        self.source = INPUT.reshape(-1)
        self.expected = plaintext_conv2d(INPUT, KERNEL)

    def test_left_rotation_uses_positive_pyfhel_step(self):
        got = rotate_left_encrypted(self.he, self.source, 3)
        np.testing.assert_array_equal(got, np.roll(self.source, -3))

    def test_direct_path_uses_correct_rotation_direction(self):
        result = encrypted_direct(self.he, self.source, KERNEL)
        np.testing.assert_allclose(extract_output(result.slots), self.expected)
        self.assertEqual(5, result.rotations)

    def test_separable_path_uses_correct_rotation_direction(self):
        result = encrypted_separable(self.he, self.source, KERNEL)
        np.testing.assert_allclose(extract_output(result.slots), self.expected)
        self.assertEqual(3, result.rotations)


if __name__ == "__main__":
    unittest.main()
