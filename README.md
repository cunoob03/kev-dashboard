# KEV Prioritization Dashboard

**[Open the live dashboard](https://kev-dashboard.streamlit.app/)**

Explore CISA’s Known Exploited Vulnerabilities (KEV) catalog, see which catalog
deadlines are overdue, and export a prioritized worklist. The browser dashboard
requires no local installation. The Python CLI generates a reproducible report,
CSV, and four charts from the bundled catalog.

## Use the dashboard

1. Open the hosted app. It starts with the bundled snapshot. Select **Fetch
   Live** for the current CISA feed or **Reset Frozen** to return to the
   bundled data. If CISA’s primary feed returns HTTP 403, the app tries CISA’s
   GitHub mirror.
2. The **Reference Date** defaults to 4 November 2026 for the bundled snapshot
   and to today for a live catalog. Set it and filter by vendor, full product name, ransomware
   campaign use, deadline status, or date added. The **Due-Soon Window** applies
   to the current session.
3. Search **Worklist** and select a row to read CISA’s recommended action
   beside the table. CSV and JSON include every matching row in priority order.
4. **Analytics** summarizes the catalog selection from **Filters and data source**.
   **Data quality** checks the full catalog. **Sorting rules** explains the order.

## Project at a glance

The bundled [CISA KEV snapshot](data/known_exploited_vulnerabilities_2026-11-04.json)
contains **1,767 records**. It was released on **2026-11-03** as version
**`2026.11.03`** and downloaded on **2026-11-04**, the default reference date.
With the default 14-day window, the snapshot yields **1,762 overdue** and
**5 due soon**. [Official CISA catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

The reference date controls age and deadline calculations. Changing it keeps
the selected catalog in place, including entries added after the new reference
date. Select the frozen snapshot to reproduce the figures above.

Bundled file SHA-256:

```text
0e7e91681f2207c7920a338f0d2b14c67933473ecf9550153627efaaba8d2e4c
```

Verify the checksum from the repository root. Use `python` in place of
`python3` on Windows.

```bash
python3 -c "import hashlib; from pathlib import Path; print(hashlib.sha256(Path('data/known_exploited_vulnerabilities_2026-11-04.json').read_bytes()).hexdigest())"
```

## Run locally

Use Python 3.11 or newer. Clone the repository and install the dependencies.

```bash
git clone https://github.com/cunoob03/kev-dashboard.git
cd kev-dashboard
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows PowerShell, use `py -3 -m venv .venv` and
`.\.venv\Scripts\Activate.ps1`, then run the same install command.

Start the browser dashboard or generate the offline report from the repository root.

```bash
python -m streamlit run app.py
python -m src.dashboard --output-dir outputs/demo
```

The local app opens at [localhost:8501](http://localhost:8501/). The CLI prints
the report and writes its files to the output directory. Omit `--output-dir` to
write directly to `outputs/`. Reuse an output directory only when you want to
replace the previous charts.

The repository also includes a Python 3.11 dev container. In GitHub Codespaces,
it installs the dependencies and opens a preview on port 8501.
[Dev container configuration](https://github.com/cunoob03/kev-dashboard/blob/main/.devcontainer/devcontainer.json)

### CLI examples

```bash
python -m src.dashboard --vendor Microsoft --product Windows --ransomware Known --due-status overdue --output-dir outputs/windows
python -m src.dashboard --start-date 2026-01-01 --end-date 2026-11-04 --output-dir outputs/recent
python -m src.dashboard --reference-date 2026-11-07 --output-dir outputs/nov-07
python -m src.dashboard --help
```

CLI and web vendor and product filters compare whole names after trimming
outer whitespace and folding case. Raw labels remain intact in exports and
summary counts. Use the worklist search for partial text. Date ranges
include both endpoints, and filters combine with AND. To use another local KEV
JSON file, pass `--catalog path/to/catalog.json`. Use `--download-date YYYY-MM-DD`
when you have the download date. The CLI reports unknown download dates as
`Unknown`.

### Example outputs

- [Text report](outputs/dashboard_report_2026-11-04.txt) — Source metadata,
  metrics, data-quality findings, and vendor and product summaries.
- [Prioritized worklist CSV](outputs/prioritized_worklist_2026-11-04.csv) —
  Deadlines, days remaining, catalog age, ransomware use, and required action.
  The first line begins with `#` and records the catalog provenance. Skip it
  when passing the file to `csv.DictReader` or importing it into a spreadsheet.
- **Four CLI charts** — [Top vendors](outputs/plot_top_vendors.png),
  [deadline status](outputs/plot_due_status.png),
  [monthly additions](outputs/plot_monthly_trend.png), and
  [ransomware use by vendor](outputs/plot_ransomware_by_vendor.png).

## How priority works

1. Overdue entries come first, in earliest-deadline order.
2. Entries due on or after the reference date follow, in earliest-deadline order.
3. Entries without a usable due date come last.
4. Within each group, deadline ties use the oldest date added first. Complete
   ties preserve the catalog order.

The default **due soon** window includes the reference date plus the next 14
days. Earlier deadlines are **overdue**. Later deadlines are **not yet due**.
The worklist uses catalog deadlines without assigning severity scores.
Vendor and product counts show catalog presence. Ransomware use marked
`Unknown` is unconfirmed. An overdue deadline alone cannot establish whether
an organization has applied a fix.
[Prioritization rules](docs/prioritization_rules.md)

## Tests and validation

```bash
python -m unittest discover -s tests -v
python -m src.sample_check
python -m src.verification --output-dir outputs/demo
```

The suite covers parsing, date boundaries, prioritization, exports, chart
generation, and Streamlit workflows. The sample checker and verification
export select the same 30 source rows using seed 42. The
[generated sample](outputs/verification_sample_2026-11-04.csv) compares two
automated date calculations. The [manual review worksheet](docs/manual_review_2026-11-04.csv)
records a team-reported pass for all 30 rows. The review date, fields checked,
and handwritten calculations are unrecorded. Phúc also checked
AI-prepared date calculations for five of the rows. [Validation procedure](docs/validation.md)

## Project layout

- [`app.py`](app.py) serves the Streamlit interface.
- [`src/`](src/) contains catalog parsing, date calculations, filtering,
  prioritization, analytics, exports, and CLI commands.
- [`data/`](data/) contains the frozen input. [`outputs/`](outputs/) contains
  reference reports, charts, and verification artifacts.
- [`tests/`](tests/) contains unit and integration tests. [`docs/`](docs/) contains
  the [parser and dashboard interface](docs/interface_contract.md), validation
  procedure, and [prioritization rules](docs/prioritization_rules.md).

The application uses public catalog data for defensive planning. It does not
scan or test systems. The code is available under the [MIT License](LICENSE).
