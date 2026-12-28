"""Streamlit regressions using the frozen catalog and mocked HTTP responses."""

import csv
import io
import json
import unittest
from datetime import date
from unittest.mock import Mock, patch

from streamlit.testing.v1 import AppTest

from src import config


class AppTests(unittest.TestCase):
    def run_app(self):
        app = AppTest.from_file(str(config.PROJECT_ROOT / "app.py"), default_timeout=25).run()
        self.assertFalse(app.exception)
        return app

    def test_literal_search_and_downloads_use_the_visible_selection(self):
        with patch("streamlit.download_button") as download:
            app = self.run_app()
            app.text_input(key="worklist_search").set_value("[").run()
            self.assertFalse(app.exception)

            cve = "CVE-2026-0300"
            download.reset_mock()
            app.text_input(key="worklist_search").set_value(cve).run()
            self.assertFalse(app.exception)
            self.assertEqual(list(app.dataframe[0].value["CVE ID"]), [cve])
            csv_bytes, json_bytes = [call.kwargs["data"] for call in download.call_args_list]
            stream = io.StringIO(csv_bytes.decode())
            self.assertIn("Download date: 2026-11-04", stream.readline())
            rows = list(csv.DictReader(stream))
            payload = json.loads(json_bytes)
            self.assertEqual(payload["catalog"]["catalog_version"], "2026.11.03")
            self.assertEqual([r["cve_id"] for r in rows], [cve])
            self.assertEqual([r["cve_id"] for r in payload["records"]], [cve])
            self.assertTrue(rows[0]["required_action"])

    def test_vendor_drilldown_and_search_reset(self):
        app = self.run_app()
        vendor = next(field for field in app.selectbox if field.label == "Explore products by vendor")
        vendor.set_value("Microsoft").run()
        self.assertFalse(app.exception)
        self.assertTrue(any("390 entries for Microsoft" in item.value for item in app.caption))
        app.text_input(key="worklist_search").set_value("CVE-2026-0300").run()
        self.assertEqual(len(app.dataframe[0].value), 1)
        next(button for button in app.button if button.label == "Clear filters and search").click().run()
        self.assertFalse(app.exception)
        self.assertEqual(len(app.dataframe[0].value), 1767)

    def test_deadline_shortcut_opens_the_matching_worklist(self):
        app = self.run_app()
        app.text_input(key="worklist_search").set_value("CVE-2026-41709").run()
        due_vendor = app.dataframe[0].value.iloc[0]["Vendor"]
        app.multiselect(key="vendors").set_value([due_vendor]).run()
        next(b for b in app.button if "due within" in b.label).click().run()
        self.assertFalse(app.exception)
        self.assertEqual(list(app.dataframe[0].value["CVE ID"]), ["CVE-2026-41709"])
        self.assertEqual(app.session_state["catalog_tab"], "Worklist")
        self.assertEqual(app.session_state["worklist_search"], "CVE-2026-41709")
        self.assertEqual(app.session_state["vendors"], [due_vendor])

    def test_reversed_range_stops_with_actionable_error(self):
        app = self.run_app()
        fields = {widget.label: widget for widget in app.date_input}
        fields["From"].set_value(date(2026, 11, 4))
        fields["To"].set_value(date(2026, 11, 3)).run()
        self.assertFalse(app.exception)
        self.assertIn("Choose a From date", app.error[0].value)

    def test_view_order_changes_the_table_and_keeps_every_row(self):
        app = self.run_app()
        priority = list(app.dataframe[0].value["CVE ID"])
        app.radio(key="view_order").set_value("Upcoming first").run()
        self.assertFalse(app.exception)
        upcoming = app.dataframe[0].value
        self.assertEqual(upcoming.iloc[0]["CVE ID"], "CVE-2026-119977")
        self.assertEqual(sorted(upcoming["CVE ID"]), sorted(priority))
        app.radio(key="view_order").set_value("Recently added").run()
        self.assertFalse(app.exception)
        ages = list(app.dataframe[0].value["Age (days)"])
        self.assertEqual(ages, sorted(ages))

    def test_session_window_does_not_change_the_default(self):
        app = self.run_app()
        app.slider[0].set_value(1).run()
        self.assertFalse(app.exception)
        self.assertEqual(app.metric[2].value, "0")
        self.assertEqual(config.DUE_SOON_DAYS, 14)
        second_app = self.run_app()
        self.assertEqual(second_app.slider[0].value, 14)
        self.assertEqual(second_app.metric[2].value, "5")

    def test_failed_live_load_keeps_frozen_then_mirror_can_load_and_reset(self):
        with config.CATALOG_PATH.open(encoding="utf-8") as stream:
            payload = json.load(stream)
        payload["vulnerabilities"] = payload["vulnerabilities"][:1]
        payload["count"] = 1
        forbidden = Mock(status_code=403)
        invalid = Mock(status_code=200)
        invalid.json.return_value = {**payload, "count": 0}
        valid = Mock(status_code=200)
        valid.json.return_value = payload

        app = self.run_app()
        with patch("requests.get", side_effect=[forbidden, invalid, forbidden, valid]) as request:
            next(b for b in app.button if b.label == "Fetch Live").click().run()
            self.assertFalse(app.exception)
            self.assertIn("Still using the bundled snapshot", app.error[0].value)
            self.assertEqual(app.metric[0].value, "1,767")
            next(b for b in app.button if b.label == "Fetch Live").click().run()
            self.assertFalse(app.exception)
            self.assertEqual(app.metric[0].value, "1")
            self.assertTrue(any("GitHub mirror" in message.value for message in app.success))
            self.assertEqual(request.call_count, 4)
            self.assertEqual(app.date_input(key="reference_date_live").value, date.today())
        next(b for b in app.button if b.label == "Reset Frozen").click().run()
        self.assertFalse(app.exception)
        self.assertEqual(app.date_input(key="reference_date_frozen").value,
                         config.DEFAULT_REFERENCE_DATE)
        self.assertEqual(app.metric[0].value, "1,767")
