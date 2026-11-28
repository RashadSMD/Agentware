"""Unit tests for the sample calculator module."""

import pytest

from sample_app.calculator import add, divide, multiply, subtract


def test_add() -> None:
    """Addition should sum positive and negative numbers."""
    assert add(2, 3) == 5
    assert add(-1, 1) == 0


def test_subtract() -> None:
    """Subtraction should compute a - b."""
    assert subtract(10, 4) == 6
    assert subtract(0, 5) == -5


def test_multiply() -> None:
    """Multiplication should compute a * b."""
    assert multiply(3, 4) == 12
    assert multiply(-2, 5) == -10


def test_divide() -> None:
    """Division should return the quotient for non-zero divisors."""
    assert divide(10, 2) == 5.0
    assert divide(7, 2) == 3.5


def test_divide_by_zero() -> None:
    """Division by zero should raise ZeroDivisionError."""
    with pytest.raises(ZeroDivisionError, match="Cannot divide by zero"):
        divide(10, 0)
