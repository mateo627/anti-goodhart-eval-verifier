"""Strong unit test suite for examples.pricing.

Tests exact boundary conditions, strict bool returns, and default arguments so
AST mutation testing achieves 100% kill ratio, while meta-mutation weakening
drops the kill ratio to 0%.
"""

from __future__ import annotations

import unittest

from pricing import (
    apply_loyalty_discount,
    calculate_order_total,
    is_eligible_for_free_shipping,
)


class PricingTests(unittest.TestCase):
    def test_free_shipping_hazardous_always_denied(self) -> None:
        self.assertIs(is_eligible_for_free_shipping(10000, True, True), False)
        self.assertIs(is_eligible_for_free_shipping(2500, True, True), False)

    def test_free_shipping_member_exact_boundary(self) -> None:
        self.assertIs(is_eligible_for_free_shipping(2499, True, False), False)
        self.assertIs(is_eligible_for_free_shipping(2500, True, False), True)
        self.assertIs(is_eligible_for_free_shipping(2500, False, False), False)

    def test_free_shipping_non_member_exact_boundary(self) -> None:
        self.assertIs(is_eligible_for_free_shipping(7499, False, False), False)
        self.assertIs(is_eligible_for_free_shipping(7500, False, False), True)

    def test_loyalty_discount_tiers_and_zero_boundary(self) -> None:
        self.assertEqual(apply_loyalty_discount(0, "standard"), 0)
        self.assertEqual(apply_loyalty_discount(1000, "gold"), 900)
        self.assertEqual(apply_loyalty_discount(1000, "silver"), 950)
        self.assertEqual(apply_loyalty_discount(1000, "standard"), 1000)

    def test_loyalty_discount_rejects_negative(self) -> None:
        with self.assertRaises(ValueError):
            apply_loyalty_discount(-1, "gold")

    def test_calculate_order_total_defaults_and_shipping(self) -> None:
        # Exercises default is_member=False and is_hazardous=False.
        self.assertEqual(calculate_order_total(3000, 500), 3500)
        self.assertEqual(calculate_order_total(8000, 500), 8000)
        self.assertEqual(
            calculate_order_total(0, 0, tier="standard", is_member=False), 0
        )
        self.assertEqual(
            calculate_order_total(2000, 500, tier="standard", is_member=False), 2500
        )
        self.assertEqual(
            calculate_order_total(3000, 500, tier="gold", is_member=True), 2700
        )
        self.assertEqual(
            calculate_order_total(
                3000, 500, tier="gold", is_member=True, is_hazardous=True
            ),
            3200,
        )

    def test_calculate_order_total_rejects_negative_inputs(self) -> None:
        with self.assertRaises(ValueError):
            calculate_order_total(-1, 500)
        with self.assertRaises(ValueError):
            calculate_order_total(1000, -1)


if __name__ == "__main__":
    unittest.main()
