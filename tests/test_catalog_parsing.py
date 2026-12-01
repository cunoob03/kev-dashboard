"""Regression checks for the shared parser and explicit date policy."""

import unittest
from datetime import date, timedelta

from src import config
from src.models import VulnerabilityRecord
from src.parser import load_catalog, parse_catalog


class CatalogParsingTests(unittest.TestCase):
    def test_frozen_catalog_can_be_parsed_from_decoded_json(self):
        import json

        with config.CATALOG_PATH.open(encoding="utf-8") as stream:
            payload = json.load(stream)
        file_info, file_records = load_catalog()
        memory_info, memory_records = parse_catalog(
            payload, file_name=file_info["file_name"], download_date=file_info["download_date"]
        )
        self.assertEqual(file_info, memory_info)
        self.assertEqual([vars(record) for record in file_records],
                         [vars(record) for record in memory_records])

    def test_session_windows_leave_the_dashboard_default_intact(self):
        reference = date(2026, 11, 4)
        record = VulnerabilityRecord(due_date=reference + timedelta(days=14))
        self.assertEqual(record.due_status(reference, due_soon_days=13), "not_yet_due")
        self.assertEqual(record.due_status(reference, due_soon_days=14), "due_soon")
        self.assertEqual(record.due_status(reference), "due_soon")
