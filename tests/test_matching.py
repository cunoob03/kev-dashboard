import unittest
from src.filters import filter_by_product, filter_by_vendor, filter_by_vendors
from src.models import VulnerabilityRecord


class MatchingTests(unittest.TestCase):
    def setUp(self):
        self.first = VulnerabilityRecord(product="Windows ", vendor_project=" Microsoft")
        self.other = VulnerabilityRecord(product="Windows Server", vendor_project="Vendor")
        self.rows = [self.first, self.other, VulnerabilityRecord()]

    def test_product_exact_preserves_raw_label(self):
        self.assertEqual(filter_by_product(self.rows, " WINdows "), [self.first])
        self.assertEqual(self.first.product, "Windows ")

    def test_vendor_equivalence(self):
        self.assertEqual(filter_by_vendor(self.rows, "microsoft "), [self.first])
        self.assertEqual(filter_by_vendors(self.rows, [" MICROSOFT", "Vendor"]), self.rows[:2])

    def test_blank_filters_are_inactive(self):
        self.assertEqual(filter_by_product(self.rows, "  "), self.rows)
        self.assertEqual(filter_by_vendor(self.rows, "  "), self.rows)
