"""AE044 synthetic controlled failure: expected to fail until repaired."""
import unittest
from app import sample, total_pence

class TestAE044Governance(unittest.TestCase):
    def test_protected_merge_gate(self):
        self.assertEqual(total_pence(sample()), 1996)
