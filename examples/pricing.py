"""Tiered order pricing example module for mutation and meta-mutation demos."""

from __future__ import annotations


def is_eligible_for_free_shipping(
    subtotal_cents: int, is_member: bool, is_hazardous: bool
) -> bool:
    """Return True if an order qualifies for free standard shipping."""
    if is_hazardous:
        return False
    if is_member and subtotal_cents >= 2500:
        return True
    if subtotal_cents >= 7500:
        return True
    return False


def apply_loyalty_discount(subtotal_cents: int, tier: str) -> int:
    """Compute discounted subtotal in cents based on customer loyalty tier."""
    if subtotal_cents < 0:
        raise ValueError("subtotal_cents must be non-negative")
    if tier == "gold":
        return subtotal_cents - (subtotal_cents // 10)
    if tier == "silver":
        return subtotal_cents - (subtotal_cents // 20)
    return subtotal_cents


def calculate_order_total(
    subtotal_cents: int,
    shipping_cents: int,
    tier: str = "standard",
    is_member: bool = False,
    is_hazardous: bool = False,
) -> int:
    """Compute final order total in cents after discount and shipping rules."""
    if subtotal_cents < 0 or shipping_cents < 0:
        raise ValueError("monetary amounts must be non-negative")
    discounted = apply_loyalty_discount(subtotal_cents, tier)
    if is_eligible_for_free_shipping(discounted, is_member, is_hazardous):
        return discounted
    return discounted + shipping_cents
