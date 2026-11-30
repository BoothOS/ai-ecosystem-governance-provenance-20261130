"""AE044 synthetic protected merge gate: passing after canonical repair."""
import unittest
from app import sample, total_pence

class TestAE044Governance(unittest.TestCase):
    def test_protected_merge_gate(self):
        self.assertEqual(total_pence(sample()), 1995)
