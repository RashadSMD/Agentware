import pytest

from sample_app.shopping_cart import calculate_total


def test_empty_cart() -> None:
    assert calculate_total([]) == 0


def test_one_item() -> None:
    items = [{"name": "Apple", "price": 1.50, "quantity": 2}]
    assert calculate_total(items) == 3.0


def test_multiple_items() -> None:
    items = [
        {"name": "Apple", "price": 1.50, "quantity": 2},
        {"name": "Book", "price": 10.00, "quantity": 1},
    ]
    assert calculate_total(items) == 13.0


def test_discount() -> None:
    items = [{"name": "Book", "price": 10.00, "quantity": 2}]
    assert calculate_total(items, discount_percent=10) == 18.0


def test_negative_price() -> None:
    items = [{"name": "Apple", "price": -1, "quantity": 2}]

    with pytest.raises(ValueError, match="Price cannot be negative"):
        calculate_total(items)


def test_negative_quantity() -> None:
    items = [{"name": "Apple", "price": 1.50, "quantity": -1}]

    with pytest.raises(ValueError, match="Quantity cannot be negative"):
        calculate_total(items)


def test_invalid_discount() -> None:
    with pytest.raises(ValueError, match="Discount must be from 0 to 100"):
        calculate_total([], discount_percent=150)
