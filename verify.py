"""Run from the evidence root with python verify.py after generating outputs."""
import csv
import hashlib
import io
import json
import platform
import subprocess
import sys
from collections import Counter
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

def read_csv(path):
    with path.open(encoding="utf8") as stream:
        assert "2026.11.03" in next(stream)
        return list(csv.DictReader(stream))

def cli(*args):
    with TemporaryDirectory() as directory:
        subprocess.run([sys.executable, "-m", "src.dashboard", "--output-dir",
                        directory, *args], check=True, stdout=subprocess.DEVNULL)
        return read_csv(next(Path(directory).glob("*.csv")))

source = next(Path("data").glob("*.json"))
assert hashlib.sha256(source.read_bytes()).hexdigest() == "0e7e91681f2207c7920a338f0d2b14c67933473ecf9550153627efaaba8d2e4c"
catalog = json.loads(source.read_text(encoding="utf8"))
records = catalog["vulnerabilities"]
assert len(records) == catalog["count"] == 1767
print("Python", platform.python_version(), "catalog", catalog["catalogVersion"])
work = read_csv(next(Path("outputs").glob("prioritized*.csv")))
assert len(work) == len(records)
reference = date(2026, 11, 4)
for raw, row in zip(sorted(records, key=lambda r: (r["dueDate"], r["dateAdded"])), work):
    for key, col in zip(("cveID","vendorProject","product","dateAdded","dueDate","requiredAction","knownRansomwareCampaignUse"),
                        ("cve_id","vendor","product","date_added","due_date","required_action","ransomware_use")):
        assert raw[key] == row[col], (raw["cveID"], key)
    assert (reference-date.fromisoformat(raw["dateAdded"])).days == int(row["age_days"])
    offset = (date.fromisoformat(raw["dueDate"])-reference).days
    assert offset == int(row["days_until_due"]) and str(offset < 0) == row["is_overdue"]
print("Full CSV: all fields and order matched for", len(work), "records")
for key in ("vendorProject", "product"):
    print(key, "outer whitespace", sum(r[key]!=r[key].strip() for r in records))
print("Ransomware", Counter(r["knownRansomwareCampaignUse"] for r in records))
print("Top months", Counter(r["dateAdded"][:7] for r in records).most_common(3))
print("Added 2021-11-03", sum(r["dateAdded"]=="2021-11-03" for r in records))
with patch("streamlit.download_button") as download:
    app = AppTest.from_file("app.py", default_timeout=40).run()
    for day, window, expected in [(4,7,(1762,4,1)), (6,14,(1762,5,0)), (7,14,(1763,4,0)), (4,14,(1762,5,0))]:
        app.date_input[0].set_value(date(2026,11,day))
        app.slider[0].set_value(window).run()
        assert not app.exception
        total, overdue, soon = [int(m.value.replace(",","")) for m in app.metric[:3]]
        assert total == 1767 and (overdue,soon,total-overdue-soon)==expected
        payload = json.loads(download.call_args_list[-1].kwargs["data"])
        statuses = Counter(r["due_status"] for r in payload["records"])
        assert tuple(statuses[k] for k in ["overdue","due_soon","not_yet_due"]) == expected
        print("App", day, "Nov, window", window, statuses)
    next(b for b in app.button if "due within" in b.label).click().run()
    csv_bytes, data = [item.kwargs["data"] for item in download.call_args_list[-2:]]
    Path("checks/due-soon.csv").write_bytes(csv_bytes)
    Path("checks/due-soon.json").write_bytes(data if isinstance(data,bytes) else data.encode())
    ids = [r["cve_id"] for r in work[-5:]]
    assert list(app.dataframe[0].value["CVE ID"]) == ids
    assert [r["cve_id"] for r in read_csv(Path("checks/due-soon.csv"))] == ids
    assert [r["cve_id"] for r in json.loads(data)["records"]] == ids
    print("Table and both download payloads", ids)
    app.selectbox(key="deadline").set_value("All")
    app.text_input(key="product").set_value("Windows").run()
    plain = cli("--product","Windows")
    assert len(plain)==175
    assert list(app.dataframe[0].value["CVE ID"]) == [r["cve_id"] for r in plain]
    assert sum(r["product"]=="Windows " for r in plain)==2
    app.text_input(key="product").set_value(" wInDoWs ").run()
    app.multiselect(key="vendors").set_value(["Microsoft"])
    app.selectbox(key="ransomware").set_value("Known")
    app.selectbox(key="deadline").set_value("overdue").run()
    subset = cli("--vendor","Microsoft","--product","Windows","--ransomware","Known","--due-status","overdue")
    assert len(subset)==49
    assert list(app.dataframe[0].value["CVE ID"]) == [r["cve_id"] for r in subset]
    assert any(r["cve_id"]=="CVE-2024-30088" and r["product"]=="Windows " for r in subset)
    print("Windows CLI/web: 175/175. Combined CLI/web: 49/49. Same IDs and order. Raw trailing spaces preserved.")
interval=cli("--start-date","2026-10-27","--end-date","2026-11-03")
assert {r["cve_id"] for r in interval}=={r["cveID"] for r in records if "2026-10-27"<=r["dateAdded"]<="2026-11-03"}
print("Inclusive date-added range 27 Oct to 3 Nov 2026:",len(interval))
print("PASS")
