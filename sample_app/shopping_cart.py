"""A simple shopping-cart example for testing."""


def calculate_total(items: list[dict], discount_percent: float = 0) -> float:
    """Calculate the cart total after an optional percentage discount."""

    total = 0.0

    for item in items:
        name = item["name"]
        price = item["price"]
        quantity = item["quantity"]

        if not isinstance(name, str) or not name.strip():
            raise ValueError("Name must be a non-empty string.")

        if price < 0:
            raise ValueError("Price cannot be negative.")

        if quantity < 0:
            raise ValueError("Quantity cannot be negative.")

        total += price * quantity

    if discount_percent < 0 or discount_percent > 100:
        raise ValueError("Discount must be from 0 to 100.")

    discounted = total * (1 - discount_percent / 100)
    return round(discounted, 2)
