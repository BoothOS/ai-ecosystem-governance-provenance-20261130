import unittest
from app import Order, total_pence, sample

class TestSyntheticOrders(unittest.TestCase):
    def test_expected_total(self):
        self.assertEqual(total_pence(sample()), 1995)
    def test_duplicate_rejected(self):
        with self.assertRaises(ValueError):
            total_pence([Order("X", 1, 100), Order("X", 1, 100)])
    def test_negative_price_rejected(self):
        with self.assertRaises(ValueError):
            total_pence([Order("X", 1, -1)])
    def test_zero_quantity_rejected(self):
        with self.assertRaises(ValueError):
            total_pence([Order("X", 0, 100)])
