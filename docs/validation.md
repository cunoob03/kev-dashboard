# Validation and grading evidence

The grading input is the bundled CISA KEV version `2026.11.03`, downloaded
2026-11-04. The default reference date is 2026-11-04 and the due-soon window is
14 days inclusive. The [README checksum](../README.md#project-at-a-glance) can
be used to verify that everyone is reviewing the same file.

## Reproduce the automated checks

From the repository root, with the dependencies installed:

```bash
python -m unittest discover -s tests -v
python -m src.dashboard --output-dir outputs/grading
python -m src.dashboard --vendor Microsoft --product Windows --ransomware Known --due-status overdue --output-dir outputs/grading-filtered
python -m src.dashboard --reference-date 2026-11-07 --output-dir outputs/grading-nov-07
python -m src.sample_check
python -m src.verification --output-dir outputs/grading
```

| Check | Expected |
| --- | ---: |
| Total entries | 1,767 |
| Overdue | 1,762 |
| Due soon | 5 |
| Not yet due or missing a deadline | 0 |
| Known ransomware use | 361 |
| Header findings and record flags | 0 |
| Microsoft entries | 390 |
| Microsoft + Windows + Known + overdue | 49 |
| Due soon at reference date 2026-11-07 | 4 |
| Sampled source rows | 30 |
| Automated date comparison mismatches | 0 |

The suite covers parser validation, duplicate IDs, missing fields, leap days,
deadline boundaries, filters, sorting ties, CSV quoting, and headless plots. The
Streamlit cases exercise literal search, consistent downloads, reversed dates,
session-specific deadline windows, and a mocked live-feed failure, mirror
fallback, and reset.

The console and CSV tools use seed 42 to select the same 30 distinct source
positions. The [generated worksheet](../outputs/verification_sample_2026-11-04.csv)
compares calendar-ordinal arithmetic to the record model's date subtraction.
The [five worked examples](../outputs/verification_math_2026-11-04.md) show what
the program calculated.

## Manual review for submission

**Result for this snapshot: pass (team-reported).** Duy confirmed that Phuc
completed the manual review and found no discrepancies. The
[30-row worksheet](manual_review_2026-11-04.csv) records Phuc as the reviewer and
the team-reported result for each sampled row. The review date, per-row fields
checked, and handwritten calculations have no recorded values in the worksheet.

Phúc has since confirmed the result. He also checked AI-prepared date
calculations for the five marked rows against the source.

The original log leaves the review date, checked fields and hand calculations blank. The reference date is an input to the analysis. The procedure below describes how to repeat the review.

### Review procedure

1. Open the [frozen JSON](../data/known_exploited_vulnerabilities_2026-11-04.json)
   and the default grading worklist. Each worksheet source position is
   one-based. For each of the 30 rows, confirm that position and check CVE ID,
   vendor, product, date added, due date, ransomware-use flag, and required
   action against the worklist. Put the fields checked, reviewer, review date,
   and result on each row. For a discrepancy, record the source value, observed
   value, and resolution or open issue.
2. Before opening the generated answers, use a calendar or spreadsheet to
   calculate age, days until due, overdue flag, and deadline status for the
   five marked rows. Use `reference date − date added` for age and
   `due date − reference date` for days until due. Record all four expected
   results in the worksheet and compare with the program output.
3. The seeded sample contains 30 overdue rows. As a separate boundary exercise,
   take source row 1, `CVE-2026-119977`, whose due date is 2026-11-06. Predict
   the age, due offset, overdue flag, and status using reference dates
   2026-11-07, 2026-11-06, 2026-10-23, and 2026-10-22. Then run each case and
   record the independent calculations and observations separately. Use a
   synthetic record with `due_date=None` to exercise the missing-date case.
   The two October references precede the row's addition, so its age is negative.
4. Record the Git commit reviewed and summarise any unresolved discrepancies in
   the submission. Keep the reviewer names and dates tied to the work each
   person actually performed.
