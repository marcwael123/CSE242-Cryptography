"""Validate multiplication and inversion in the AES field."""

import pytest

from cse242crypto.gf256 import gf_inv, gf_mul


def _reference_mul(a: int, b: int) -> int:
    """Multiply polynomials without reduction, then divide by the AES modulus."""
    product = 0
    for degree in range(8):
        if b & (1 << degree):
            product ^= a << degree

    while product.bit_length() > 8:
        degree_difference = product.bit_length() - 9
        product ^= 0x11B << degree_difference

    return product


def test_fips_197_multiplication_example():
    # FIPS 197 §4.2, equation (4.7).
    assert gf_mul(0x57, 0x13) == 0xFE
#Official multiplication test (V1)

def test_zero_and_one_identities():
    for value in range(256):
        assert gf_mul(value, 0) == gf_mul(0, value) == 0
        assert gf_mul(value, 1) == gf_mul(1, value) == value
    assert gf_inv(0) == 0
    assert gf_inv(1) == 1


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [(0x7F, 0x02, 0xFE), (0x80, 0x02, 0x1B), (0xFF, 0x02, 0xE5)],
)
def test_reduction_at_byte_boundaries(a, b, expected):
    assert gf_mul(a, b) == expected
    assert gf_mul(b, a) == expected
#Reduction boundary test (V4)

def test_all_nonzero_inverses():
    for value in range(1, 256):
        inverse = gf_inv(value)
        assert 1 <= inverse <= 0xFF
        assert _reference_mul(value, inverse) == 1, f"{value:#04x}"


def test_all_products_against_polynomial_reference():
    for a in range(256):
        for b in range(256):
            assert gf_mul(a, b) == _reference_mul(a, b), f"{a:#04x}, {b:#04x}"
#Independent reference test (V2)

@pytest.mark.parametrize("value", [-1, 256, 1024])
def test_rejects_out_of_range_integers(value):
    with pytest.raises(ValueError):
        gf_mul(value, 0)
    with pytest.raises(ValueError):
        gf_mul(0, value)
    with pytest.raises(ValueError):
        gf_inv(value)
#Invalid integer test (V4)


@pytest.mark.parametrize("value", [True, 1.0, "1", b"\x01", None])
def test_rejects_non_byte_types(value):
    with pytest.raises(TypeError):
        gf_mul(value, 0)
    with pytest.raises(TypeError):
        gf_mul(0, value)
    with pytest.raises(TypeError):
        gf_inv(value)
#Invalid data type test (V4)