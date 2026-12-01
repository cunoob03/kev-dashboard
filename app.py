"""
CISA KEV Prioritization Dashboard & Remediation Hub
Interactive Streamlit Web Application for Defensive Vulnerability Prioritization.
"""

from collections import Counter
from html import escape
import hashlib
import json
from datetime import date, datetime
from pathlib import Path
import io

import pandas as pd
import requests
import streamlit as st
import matplotlib.pyplot as plt

from src import config
from src.counters import count_by_product, count_by_vendor
from src.export import write_worklist_csv
from src.filters import (
    filter_by_date_range, filter_by_due_status, filter_by_ransomware,
)
from src.parser import find_data_quality_issues, load_catalog, parse_catalog, parse_date
from src.plots import partial_month_note
from src.prioritizer import PrioritizedWorklist

# -----------------------------------------------------------------------------
# Streamlit Page Config
# -----------------------------------------------------------------------------
st.set_page_config(
    page_title="CISA KEV Prioritization Hub",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.markdown("""
<style>
.stMainBlockContainer {max-width: 1360px; padding-top: 3.7rem;}
.kev-hero {display:flex; align-items:center; justify-content:space-between; gap:1rem;
  background:linear-gradient(100deg,#102831 10%,transparent),repeating-linear-gradient(90deg,#203c43 0 1px,transparent 1px 28px),#11252d;
  border:1px solid #315057; border-left:4px solid #62dfcd; border-radius:12px; padding:1.35rem 1.65rem; color:#edf7f4;}
.kev-hero h1 {font:650 clamp(1.8rem,4vw,3.4rem)/1.05 system-ui; letter-spacing:-.055em; color:#edf7f4; padding:.2rem 0 .5rem;}
.kev-hero small,.kev-trend figcaption {font:600 .72rem/1.5 ui-monospace,monospace; color:#9ac9c2;}
.kev-hero p {margin:0; font-size:.85rem; color:#c4d7d5;}
.kev-trend {margin:0; min-width:160px;}
.kev-bars {height:45px; display:flex; gap:4px; align-items:flex-end; border-bottom:1px solid #73918d;}
.kev-bars i {flex:1; background:linear-gradient(#88ecdc,#287f82); border-radius:2px 2px 0 0;}
.kev-chip {display:inline-block; padding:.2rem .65rem; margin:0 .3rem .3rem 0; border:1px solid #44716e; border-radius:20px; font: .8rem/1.4 ui-monospace,monospace;}
[data-testid="stDataFrame"] button[aria-label="Download as CSV"] {display:none;}
[data-testid="stMetric"] {border-top:2px solid #478783; padding:.75rem 0;}
@media(prefers-reduced-motion:no-preference){.kev-bars i{transform-origin:bottom; animation:kev-rise .45s ease-out;} @keyframes kev-rise{from{transform:scaleY(.1)}to{transform:scaleY(1)}}}
.st-key-export_toolbar button[kind="primary"] p {color:#0b2524;font-weight:650;}
@media(max-width:700px){.st-key-export_toolbar [data-testid="stHorizontalBlock"]{display:grid;grid-template-columns:1fr auto;gap:.4rem}.st-key-export_toolbar [data-testid="stColumn"]{width:auto;min-width:0}.st-key-export_toolbar [data-testid="stColumn"]:first-child{grid-column:1/-1}.kev-trend{display:none}.kev-hero{padding:.8rem 1rem}.stMainBlockContainer{padding-top:3.4rem}}
</style>
""", unsafe_allow_html=True)

def deadline_label(days):
    if days is None:
        return "No deadline"
    if days < 0:
        return "1 day overdue" if days == -1 else f"{-days:,} days overdue"
    if days == 0:
        return "Due today"
    return "Due tomorrow" if days == 1 else f"Due in {days:,} days"


def show_chart(fig, ax):
    fig.set_facecolor("#14232b")
    ax.set_facecolor("#14232b")
    for spine in ax.spines.values():
        spine.set_color("#526971")
    ax.tick_params(colors="#c6d6d7")
    for label in [ax.xaxis.label, ax.yaxis.label, *ax.texts]:
        label.set_color("#e6f0ef")
    ax.set_axisbelow(True)
    ax.grid(axis="y", color="#344952", linewidth=.6)
    fig.tight_layout()
    st.pyplot(fig)
    plt.close(fig)


def clear_filters():
    st.session_state.update(vendors=[], product="", ransomware="All", deadline="All",
                            added_from=None, added_to=None, worklist_search="")


CISA_LIVE_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CISA_MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"


# -----------------------------------------------------------------------------
# Data Loading & Caching
# -----------------------------------------------------------------------------
@st.cache_data(show_spinner=False)
def get_catalog_from_file(catalog_path: Path, fingerprint):
    """Load the bundled snapshot, invalidating the cache when its file stat changes."""
    return load_catalog(catalog_path)


def fetch_live_catalog():
    """Download the latest official CISA KEV JSON catalog."""
    source = "CISA.gov"
    response = requests.get(CISA_LIVE_URL, timeout=15)
    if response.status_code == 403:
        source = "CISA GitHub mirror"
        response = requests.get(CISA_MIRROR_URL, timeout=15)
    response.raise_for_status()
    metadata, records = parse_catalog(
        response.json(),
        file_name="known_exploited_vulnerabilities.json",
        download_date=date.today().isoformat(),
    )
    if metadata["file_issues"] or not records:
        details = "; ".join(metadata["file_issues"]) or "No records."
        raise ValueError(f"{source} returned an incomplete KEV catalog. {details}")
    metadata["live_source"] = source
    return metadata, records


# -----------------------------------------------------------------------------
# App State Initialization
# -----------------------------------------------------------------------------
if "live_catalog" not in st.session_state:
    st.session_state.live_catalog = None


# -----------------------------------------------------------------------------
# Sidebar: Provenance & Filters
# -----------------------------------------------------------------------------
header = st.empty()
with st.expander("Filters and data source"):
    sync_col1, sync_col2 = st.columns([2, 1])
    with sync_col1:
        if st.session_state.live_catalog is not None:
            st.success(f"Live feed from {st.session_state.live_catalog[0]['live_source']}")
        else:
            st.info("Frozen CISA catalog")

    with sync_col2:
        if st.session_state.live_catalog is None:
            if st.button("Fetch Live", help="Download the current CISA catalog"):
                with st.spinner("Connecting to CISA..."):
                    try:
                        st.session_state.live_catalog = fetch_live_catalog()
                        st.rerun()
                    except (requests.RequestException, OSError, ValueError) as error:
                        st.error(f"Live feed unavailable. Still using the bundled snapshot. {error}")
        else:
            if st.button("Reset Frozen"):
                st.session_state.live_catalog = None
                st.rerun()

    if st.session_state.live_catalog is not None:
        raw_metadata, all_records = st.session_state.live_catalog
        catalog_source_label = raw_metadata["live_source"]
    else:
        try:
            stat = config.CATALOG_PATH.stat()
            fingerprint = (stat.st_mtime_ns, stat.st_size)
            raw_metadata, all_records = get_catalog_from_file(config.CATALOG_PATH, fingerprint)
        except OSError as error:
            st.error(f"Could not read the bundled snapshot. {error}")
            st.stop()
        catalog_source_label = f"Frozen snapshot ({config.CATALOG_PATH.name})"

    if not raw_metadata["load_succeeded"]:
        st.error("Could not load the catalog. " + "; ".join(raw_metadata["file_issues"]))
        st.stop()
    if not all_records:
        st.warning("The active catalog has no records.")
        for issue in raw_metadata["file_issues"]:
            st.warning(issue)
        st.stop()

    st.markdown("---")
    st.caption(f"Version {raw_metadata.get('catalog_version')} · Released {(raw_metadata.get('date_released') or 'Unknown')[:10]} · Downloaded {raw_metadata.get('download_date')}")
    st.caption(catalog_source_label)
    st.subheader("Filter Controls")

    # Reference Date Picker
    default_ref = config.DEFAULT_REFERENCE_DATE
    ref_date_input = st.date_input(
        "Reference Date",
        value=default_ref,
        help="Date against which age and deadline offsets are calculated."
    )
    if isinstance(ref_date_input, datetime):
        reference_date = ref_date_input.date()
    else:
        reference_date = ref_date_input

    # Due Soon Window Slider
    due_soon_window = st.slider(
        "Due-Soon Window (Days)",
        min_value=1,
        max_value=60,
        value=config.DUE_SOON_DAYS,
        help="Days from reference date considered 'Due Soon' (inclusive)."
    )

    # Unique Vendors & Products
    unique_vendors = sorted({r.vendor_project for r in all_records if r.vendor_project})
    selected_vendors = st.multiselect("Filter by Vendor(s)", options=unique_vendors, key="vendors")

    # Product Text Search
    product_query = st.text_input("Filter by Product", key="product", placeholder="Windows, iOS, Acrobat")

    # Ransomware Campaign Use
    ransomware_filter = st.selectbox(
        "Ransomware Campaign Use",
        key="ransomware", options=["All", "Known", "Unknown"],
        index=0
    )

    # Deadline Status Filter
    due_status_filter = st.selectbox(
        "Deadline Status",
        key="deadline", options=["All", "overdue", "due_soon", "not_yet_due", "no_due_date"],
        format_func=lambda s: {
            "All": "All Statuses",
            "overdue": "Overdue (< 0 days)",
            "due_soon": f"Due soon (0–{due_soon_window} days)",
            "not_yet_due": f"🟢 Not Yet Due (> {due_soon_window} days)",
            "no_due_date": "⚪ No Due Date Listed",
        }.get(s, s),
        index=0
    )

    # Date Added Range
    st.markdown("**Date Added Range**")
    date_col1, date_col2 = st.columns(2)
    with date_col1:
        start_date = st.date_input("From", value=None, key="added_from")
    with date_col2:
        end_date = st.date_input("To", value=None, key="added_to")


# -----------------------------------------------------------------------------
# Data Filtering & Prioritization Pipeline
# -----------------------------------------------------------------------------
selected = list(all_records)
applied_filters = []

# Apply Vendor Filter
if selected_vendors:
    selected = [r for r in selected if r.vendor_project and r.vendor_project in selected_vendors]
    applied_filters.append(f"Vendor · {', '.join(selected_vendors)}")

# Apply Product Filter
if product_query.strip():
    query = product_query.strip().casefold()
    selected = [r for r in selected if query in (r.product or "").casefold()]
    applied_filters.append(f"Product · {product_query.strip()}")

# Apply Ransomware Filter
if ransomware_filter != "All":
    selected = filter_by_ransomware(selected, ransomware_filter)
    applied_filters.append(f"Ransomware · {ransomware_filter}")

# Apply Deadline Status Filter
if due_status_filter != "All":
    selected = filter_by_due_status(
        selected, due_status_filter, reference_date, due_soon_days=due_soon_window
    )
    applied_filters.append(f"Deadline · {due_status_filter.replace('_', ' ')}")

# Apply Date Range Filter
if start_date and end_date and start_date > end_date:
    st.error("Choose a From date on or before the To date.")
    st.stop()
if start_date or end_date:
    selected = filter_by_date_range(selected, start_date, end_date)
    applied_filters.append(f"date_added between {start_date or 'any'} and {end_date or 'any'}")

# Build Prioritized Worklist Object
worklist_metadata = dict(raw_metadata)
worklist_metadata["reference_date"] = reference_date.isoformat()
worklist = PrioritizedWorklist(
    selected, worklist_metadata, applied_filters, reference_date=reference_date,
    due_soon_days=due_soon_window,
)
stats = worklist.summary_stats()
data_quality = find_data_quality_issues(all_records)


# -----------------------------------------------------------------------------
# Main Header & Provenance Status Bar
# -----------------------------------------------------------------------------
release = (raw_metadata.get("date_released") or "")[:10]
months = Counter(r.date_added.strftime("%Y-%m") for r in all_records if r.date_added)
end_month = release[:7] if parse_date(release) else max(months, default=reference_date.strftime("%Y-%m"))
year, month = map(int, end_month.split("-"))
bars = []
for offset in range(11, -1, -1):
    y, m = divmod(year * 12 + month - 1 - offset, 12)
    label = f"{y:04}-{m + 1:02}"
    bars.append((label, months[label]))
peak = max(1, max(value for _, value in bars))
spark = "".join(f'<i title="{label}: {value} entries" style="height:{max(2, value / peak * 100):.1f}%"></i>' for label, value in bars)
mode = "Live catalog" if st.session_state.live_catalog else "Frozen catalog"
header.markdown(f"""
<div class="kev-hero"><div><small>CISA / KNOWN EXPLOITED VULNERABILITIES</small>
<h1>KEV Worklist</h1><p>{mode} · Deadlines as of {reference_date}</p></div>
<figure class="kev-trend"><div class="kev-bars" aria-hidden="true">{spark}</div>
<figcaption>Catalog additions · 12 months</figcaption></figure></div>
""", unsafe_allow_html=True)

if applied_filters or st.session_state.get("worklist_search"):
    if applied_filters:
        st.markdown("".join(f'<span class="kev-chip">{escape(item)}</span>' for item in applied_filters), unsafe_allow_html=True)
    st.button("Clear filters and search", on_click=clear_filters)

tab_worklist, tab_charts, tab_quality, tab_docs = st.tabs(["Worklist", "Analytics", "Data quality", "Sorting rules"])
with tab_charts:
    st.subheader("Catalog overview")
    st.caption("Summary of records matching the filters above.")
    kpi1, kpi2, kpi3, kpi4, kpi5 = st.columns(5)
    with kpi1:
        st.metric(label="Filtered catalog", value=f"{stats['total']:,}", delta=f"of {len(all_records):,} Total")
    with kpi2:
        st.metric(label="Overdue", value=f"{stats['overdue_count']:,}", delta_color="inverse")
    with kpi3:
        st.metric(label="Due soon", value=f"{stats['due_soon_count']:,}", delta=f"0–{due_soon_window} days" if stats['due_soon_count'] else None)
    with kpi4:
        st.metric(label="Known ransomware use", value=f"{stats['ransomware_known_count']:,}")
    with kpi5:
        mean_age = f"{stats['mean_age_days']:.0f} d" if stats['mean_age_days'] is not None else "N/A"
        median_age = f"{stats['median_age_days']:.0f} d" if stats['median_age_days'] is not None else "N/A"
        st.metric(label="Median Catalog Age", value=median_age, delta=f"Mean: {mean_age}")

with tab_worklist:

    prioritized_records = worklist.get_records()

    matched = prioritized_records
    if not prioritized_records:
        st.warning("No vulnerability records match the selected filter criteria.")
    else:
        # Quick Search inside filtered table
        search_kw = st.text_input(
            "Quick search by CVE, vendor, product, or description",
            placeholder="Type a keyword",
            key="worklist_search",
        )
        if search_kw.strip():
            keyword = search_kw.strip().casefold()
            matched = [
                r for r in prioritized_records
                if any(keyword in (value or "").casefold() for value in (
                    r.cve_id, r.vendor_project, r.product, r.short_description,
                ))
            ]
            search_filter = [*applied_filters, f"quick search = {search_kw.strip()!r}"]
        else:
            matched = prioritized_records
            search_filter = applied_filters
        download_worklist = PrioritizedWorklist(
            matched, worklist_metadata, search_filter, reference_date=reference_date,
            due_soon_days=due_soon_window,
        )
        # Build pandas DataFrame for interactive display
        table_rows = []
        for r in matched:
            table_rows.append({
                "CVE ID": r.cve_id or "(missing)",
                "Product": r.product or "(missing)",
                "Deadline": deadline_label(r.days_until_due(reference_date)),
                "Vendor": r.vendor_project or "(missing)",
                "Due date": r.due_date,
                "Ransomware use": r.known_ransomware_campaign_use or "(missing)",
            })
        with st.container(key="export_toolbar"):
            export_col0, export_col1, export_col2 = st.columns([3, 2, 1])
        export_col0.markdown(f"**{len(matched):,} worklist results**")
        with export_col1:
            csv_buffer = io.StringIO()
            write_worklist_csv(download_worklist, csv_buffer)
            st.download_button(
                label=f"Download CSV · {len(matched):,} rows", type="primary",
                data=csv_buffer.getvalue().encode("utf-8"),
                file_name=f"prioritized_worklist_{reference_date}.csv",
                mime="text/csv",
                help="Includes CISA provenance header on line 1."
            )

        with export_col2:
            json_export = json.dumps(
                {
                    "catalog": download_worklist.catalog_info,
                    "reference_date": reference_date.isoformat(),
                    "due_soon_days": due_soon_window,
                    "applied_filters": download_worklist.applied_filters,
                    "records": [
                        {
                            **vars(record),
                            "age_days": record.age_in_days(reference_date),
                            "days_until_due": record.days_until_due(reference_date),
                            "due_status": record.due_status(reference_date, due_soon_days=due_soon_window),
                        }
                        for record in download_worklist.get_records()
                    ],
                },
                default=date.isoformat,
                indent=2
            )
            st.download_button(
                label="JSON",
                data=json_export.encode("utf-8"),
                file_name=f"prioritized_worklist_{reference_date}.json",
                mime="application/json"
            )


# -----------------------------------------------------------------------------
        if matched:
            st.caption("Earliest overdue deadlines first. Select a row to see the required action.")
            selection_id = hashlib.sha256(repr((catalog_source_label, raw_metadata.get("catalog_version"), search_filter, reference_date, due_soon_window)).encode()).hexdigest()
            selection = st.dataframe(
                pd.DataFrame(table_rows), hide_index=True, height=310,
                column_config={"CVE ID": st.column_config.TextColumn(width=130),
                               "Product": st.column_config.TextColumn(width=92),
                               "Deadline": st.column_config.TextColumn(width=140)},
                key=f"worklist_{selection_id}", on_select="rerun", selection_mode="single-row",
            )
            indices = selection.selection.rows
            record = matched[indices[0]] if indices and indices[0] < len(matched) else matched[0]
            with st.container(border=True):
                st.caption(f"{record.cve_id or 'Missing CVE'} · {deadline_label(record.days_until_due(reference_date))}")
                st.subheader(record.vulnerability_name or record.product or "Record details")
                st.write(f"{record.vendor_project or 'Unknown vendor'} · {record.product or 'Unknown product'}")
                st.markdown("**What CISA recommends**")
                st.write(record.required_action or "No required action recorded.")
                with st.expander("Technical details"):
                    st.write(record.short_description or "No description available.")
                    st.write(f"Added {record.date_added} · Due {record.due_date} · Ransomware use {record.known_ransomware_campaign_use or 'Unknown'}")
                    st.write("Weaknesses: " + (", ".join(record.cwes or []) or "Unspecified"))
                    if record.notes:
                        st.write(record.notes)
        else:
            st.info("No matches. Try a shorter search or clear the filters.")

# Tab 2: Visual Analytics
# -----------------------------------------------------------------------------
with tab_charts:
    st.caption("Counts describe catalog presence. Organizational risk also depends on the systems you use and their exposure.")

    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        st.markdown("##### Deadlines at Reference Date")
        st.caption(f"Records without a due date: {stats['no_due_date_count']}")
        fig1, ax1 = plt.subplots(figsize=(8, 5))
        counts = [stats["overdue_count"], stats["due_soon_count"], stats["not_yet_due_count"]]
        labels = ["Overdue (<0d)", f"Due Soon (0–{due_soon_window}d)", f"Not Yet Due (>{due_soon_window}d)"]
        colors = ["#ea8a77", "#eabe73", "#438b69"]
        bars = ax1.bar(labels, counts, color=colors)
        ax1.bar_label(bars, padding=3)
        ax1.spines[["top", "right"]].set_visible(False)
        ax1.set_ylabel("Records")
        st.caption(f"{counts[0]:,} catalog deadlines have passed. {counts[1]:,} fall within the due-soon window.")
        show_chart(fig1, ax1)

    with chart_col2:
        st.markdown("##### Top 10 Vendors by Catalog Presence")
        vendors = count_by_vendor(selected)
        fig2, ax2 = plt.subplots(figsize=(8, 5))
        top_items = sorted(vendors.items(), key=lambda item: (-item[1], item[0]))[:10]
        if top_items:
            names, counts_v = zip(*top_items)
            st.caption(f"{names[0]} leads this selection with {counts_v[0]:,} entries.")
            bars2 = ax2.barh(names, counts_v, color="#62c4b7")
            ax2.bar_label(bars2, padding=3)
            ax2.invert_yaxis()
            ax2.spines[["top", "right"]].set_visible(False)
            ax2.set_xlabel("Vulnerabilities")
        show_chart(fig2, ax2)

    chart_col3, chart_col4 = st.columns(2)

    with chart_col3:
        st.markdown("##### Monthly Addition Trend")
        if note := partial_month_note(raw_metadata):
            st.caption(note)
        fig3, ax3 = plt.subplots(figsize=(8, 5))
        dated_records = [r for r in selected if r.date_added]
        if dated_records:
            monthly_counts = {}
            for r in dated_records:
                month_key = r.date_added.strftime("%Y-%m")
                monthly_counts[month_key] = monthly_counts.get(month_key, 0) + 1
            sorted_months = sorted(monthly_counts.keys())
            busiest = max(sorted_months, key=monthly_counts.get)
            st.caption(f"The largest monthly count is {monthly_counts[busiest]:,} in {busiest}.")
            ax3.plot(sorted_months, [monthly_counts[m] for m in sorted_months], marker="o", color="#62c4b7", linewidth=2)
            ax3.spines[["top", "right"]].set_visible(False)
            ax3.set_xticks(range(0, len(sorted_months), max(1, len(sorted_months)//6)))
            ax3.tick_params(axis='x', rotation=35)
            ax3.set_ylabel("Additions")
        show_chart(fig3, ax3)

    with chart_col4:
        st.markdown("##### Known vs Unknown Ransomware Use")
        fig4, ax4 = plt.subplots(figsize=(8, 5))
        rw_known = sum(1 for r in selected if r.known_ransomware_campaign_use == "Known")
        rw_unknown = sum(1 for r in selected if r.known_ransomware_campaign_use == "Unknown")
        rw_other = len(selected) - rw_known - rw_unknown
        st.caption(f"{rw_known:,} entries have confirmed campaign use. Unknown means unconfirmed use. Missing or other values: {rw_other}.")
        rw_bars = ax4.bar(["Known Campaign Use", "Unknown / Unconfirmed"], [rw_known, rw_unknown], color=["#ea8a77", "#62c4b7"])
        ax4.bar_label(rw_bars, padding=3)
        ax4.spines[["top", "right"]].set_visible(False)
        ax4.set_ylabel("Records")
        show_chart(fig4, ax4)


    with st.expander("Vendor and product counts"):
        vendor_col, product_col = st.columns(2)
        for column, label, counts in (
            (vendor_col, "Vendor", count_by_vendor(selected)),
            (product_col, "Product", count_by_product(selected)),
        ):
            with column:
                if counts:
                    st.dataframe(
                        pd.DataFrame(counts.items(), columns=[label, "Catalog entries"]),
                        hide_index=True,
                    )
                else:
                    st.info(f"No {label.lower()} counts for this selection.")


# -----------------------------------------------------------------------------
# Tab 4: Data Quality & Audit Report
# -----------------------------------------------------------------------------
with tab_quality:
    st.subheader("Defensive Data-Quality Diagnostics")
    st.caption("Conducted on the full source catalog prior to filtering, ensuring data defects are never masked.")

    audit_col1, audit_col2, audit_col3, audit_col4 = st.columns(4)
    with audit_col1:
        st.metric("Total Quality Issues", data_quality["total_issues"])
    with audit_col2:
        st.metric("Affected Source Records", data_quality["affected_record_count"])
    with audit_col3:
        st.metric("Duplicate CVE IDs", len(data_quality["duplicate_cve_ids"]))
    with audit_col4:
        st.metric("Missing Due Dates", len(data_quality["missing_due_date"]))

    file_issues = raw_metadata["file_issues"]
    if file_issues:
        st.warning("Catalog header findings")
        for issue in file_issues:
            st.write(issue)
    if data_quality["total_issues"]:
        st.warning("Record-level findings")
        st.json(data_quality)
    if not file_issues and not data_quality["total_issues"]:
        st.success("No header or record issues found by the implemented checks.")


# -----------------------------------------------------------------------------
# Tab 5: Prioritization Policy & Documentation
# -----------------------------------------------------------------------------
with tab_docs:
    st.subheader("Auditable Prioritization Policy")
    st.markdown("""
    ### Why Transparent Ordering?
    In defensive vulnerability management, inventing arbitrary numeric threat scores or synthetic risk formulas absent from official catalogs can mislead operations teams. This platform implements strict, auditable sorting:

    1. **Overdue Records First**: Ranked from most negative deadline offset to least negative (most urgent first).
    2. **Valid Future Deadlines Next**: Sorted earliest due date first.
    3. **Records Without Usable Due Dates Last**: Retained safely without discarding.
    4. **Deterministic Tie-Breaking**: Oldest `date_added` first; completely tied entries preserve input order.

    ### Boundary & Interpretation Rules
    * **Defensive Scope Only**: Performs catalog modeling and prioritization; no target exploitation or network port scanning.
    * **Vendor Counts $\\neq$ Risk**: Vendor counts describe catalog presence and reporting maturity, not vendor security or organizational exposure.
    * **Ransomware Unknown**: Indicates unconfirmed campaign use, not confirmed absence of ransomware danger.
    """)
