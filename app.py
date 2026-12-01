"""
CISA KEV Prioritization Dashboard & Remediation Hub
Interactive Streamlit Web Application for Defensive Vulnerability Prioritization.
"""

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
from src.models import VulnerabilityRecord
from src.parser import find_data_quality_issues, load_catalog, parse_catalog
from src.plots import partial_month_note
from src.prioritizer import PrioritizedWorklist

# -----------------------------------------------------------------------------
# Streamlit Page Config
# -----------------------------------------------------------------------------
st.set_page_config(
    page_title="CISA KEV Prioritization Hub",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom Styling (Midnight Navy / Slate Blue / Crisp Cards)
st.markdown("""
<style>
    .metric-card {
        background-color: #F6F8FB;
        border: 1px solid #D8E0EB;
        border-radius: 8px;
        padding: 14px 18px;
        box-shadow: 0 2px 4px rgba(0,0,0,0.03);
    }
    .badge-overdue {
        color: #BF4545;
        font-weight: bold;
    }
    .badge-due-soon {
        color: #DD982D;
        font-weight: bold;
    }
    .badge-safe {
        color: #438B69;
        font-weight: bold;
    }
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
    }
    .stTabs [data-baseweb="tab"] {
        padding: 10px 20px;
        font-weight: 600;
    }
</style>
""", unsafe_allow_html=True)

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
with st.sidebar:
    st.title("🛡️ CISA KEV Hub")
    st.caption("Defensive Prioritization & Remediation Platform")

    st.markdown("---")
    st.subheader("Data Source Mode")

    sync_col1, sync_col2 = st.columns([2, 1])
    with sync_col1:
        if st.session_state.live_catalog is not None:
            st.success(f"Live feed from {st.session_state.live_catalog[0]['live_source']}")
        else:
            st.info("📦 Bundled Frozen Snapshot")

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
    selected_vendors = st.multiselect("Filter by Vendor(s)", options=unique_vendors)

    # Product Text Search
    product_query = st.text_input("Filter by Product", placeholder="e.g. Windows, IOS, Acrobat")

    # Ransomware Campaign Use
    ransomware_filter = st.selectbox(
        "Ransomware Campaign Use",
        options=["All", "Known", "Unknown"],
        index=0
    )

    # Deadline Status Filter
    due_status_filter = st.selectbox(
        "Deadline Status",
        options=["All", "overdue", "due_soon", "not_yet_due", "no_due_date"],
        format_func=lambda s: {
            "All": "All Statuses",
            "overdue": "🚨 Overdue (< 0 days)",
            "due_soon": f"⚠️ Due Soon (0–{due_soon_window} days)",
            "not_yet_due": f"🟢 Not Yet Due (> {due_soon_window} days)",
            "no_due_date": "⚪ No Due Date Listed",
        }.get(s, s),
        index=0
    )

    # Date Added Range
    st.markdown("**Date Added Range**")
    date_col1, date_col2 = st.columns(2)
    with date_col1:
        start_date = st.date_input("From", value=None)
    with date_col2:
        end_date = st.date_input("To", value=None)


# -----------------------------------------------------------------------------
# Data Filtering & Prioritization Pipeline
# -----------------------------------------------------------------------------
selected = list(all_records)
applied_filters = []

# Apply Vendor Filter
if selected_vendors:
    selected = [r for r in selected if r.vendor_project and r.vendor_project in selected_vendors]
    applied_filters.append(f"vendor in {selected_vendors}")

# Apply Product Filter
if product_query.strip():
    query = product_query.strip().casefold()
    selected = [r for r in selected if query in (r.product or "").casefold()]
    applied_filters.append(f"product contains {product_query.strip()!r}")

# Apply Ransomware Filter
if ransomware_filter != "All":
    selected = filter_by_ransomware(selected, ransomware_filter)
    applied_filters.append(f"ransomware = '{ransomware_filter}'")

# Apply Deadline Status Filter
if due_status_filter != "All":
    selected = filter_by_due_status(
        selected, due_status_filter, reference_date, due_soon_days=due_soon_window
    )
    applied_filters.append(f"due_status = '{due_status_filter}'")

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
st.title("🛡️ CISA KEV Prioritization Dashboard")
st.markdown("#### Defensive Vulnerability Prioritization & Audit Platform")

provenance_col1, provenance_col2, provenance_col3, provenance_col4 = st.columns(4)
with provenance_col1:
    st.caption(f"**Catalog Version:** `{raw_metadata.get('catalog_version') or 'Unknown'}`")
with provenance_col2:
    st.caption(f"**Catalog Release:** `{(raw_metadata.get('date_released') or 'Unknown')[:10]}`")
with provenance_col3:
    st.caption(f"**Reference Date:** `{reference_date.isoformat()}`")
with provenance_col4:
    st.caption(f"**Downloaded:** `{raw_metadata.get('download_date') or 'Unknown'}`")
    st.caption(f"**Data Mode:** `{catalog_source_label}`")

# -----------------------------------------------------------------------------
# Key Metric Cards (KPIs)
# -----------------------------------------------------------------------------
kpi1, kpi2, kpi3, kpi4, kpi5 = st.columns(5)
with kpi1:
    st.metric(label="Selected Records", value=f"{stats['total']:,}", delta=f"of {len(all_records):,} Total")
with kpi2:
    st.metric(label="🚨 Overdue", value=f"{stats['overdue_count']:,}", delta_color="inverse")
with kpi3:
    st.metric(label="⚠️ Due Soon", value=f"{stats['due_soon_count']:,}", delta=f"0–{due_soon_window} days" if stats['due_soon_count'] else None)
with kpi4:
    st.metric(label="🎯 Ransomware Known", value=f"{stats['ransomware_known_count']:,}")
with kpi5:
    mean_age = f"{stats['mean_age_days']:.0f} d" if stats['mean_age_days'] is not None else "N/A"
    median_age = f"{stats['median_age_days']:.0f} d" if stats['median_age_days'] is not None else "N/A"
    st.metric(label="Median Catalog Age", value=median_age, delta=f"Mean: {mean_age}")

st.markdown("---")

# -----------------------------------------------------------------------------
# Tabbed Navigation
# -----------------------------------------------------------------------------
tab_worklist, tab_charts, tab_inspector, tab_quality, tab_docs = st.tabs([
    "📋 Prioritized Worklist",
    "📊 Visual Analytics",
    "🔍 CVE Inspector",
    "🛡️ Data Quality & Audit",
    "📖 Prioritization Policy"
])


# -----------------------------------------------------------------------------
# Tab 1: Prioritized Worklist (Remediation Hub)
# -----------------------------------------------------------------------------
with tab_worklist:
    st.subheader("Deterministic Remediation Worklist")
    st.caption("Overdue first, then upcoming deadlines, then missing deadlines. Equal deadlines are ordered by oldest date added.")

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
        for rank, r in enumerate(matched, start=1):
            table_rows.append({
                "Priority": rank,
                "CVE ID": r.cve_id or "(missing)",
                "Vendor / Project": r.vendor_project or "(missing)",
                "Product": r.product or "(missing)",
                "Due Date": r.due_date.isoformat() if r.due_date else "None",
                "Days Until Due": r.days_until_due(reference_date),
                "Status": r.due_status(reference_date, due_soon_days=due_soon_window),
                "Date Added": r.date_added.isoformat() if r.date_added else "None",
                "Ransomware Use": r.known_ransomware_campaign_use or "(missing)",
            })

        df_worklist = pd.DataFrame(table_rows)
        st.caption(f"{len(matched):,} rows shown and included in both downloads.")

        # Interactive Dataframe
        if not matched:
            st.info("No records match the quick search.")
        else:
            st.dataframe(
                df_worklist,
                use_container_width=True,
                hide_index=True,
                column_config={
                    "Priority": st.column_config.NumberColumn("Priority", width="small"),
                    "CVE ID": st.column_config.TextColumn("CVE ID", width="medium"),
                    "Days Until Due": st.column_config.NumberColumn("Days Left", width="small"),
                    "Status": st.column_config.TextColumn("Deadline Status", width="small"),
                    "Ransomware Use": st.column_config.TextColumn("Ransomware", width="small"),
                }
            )

        # Export Worklist Section
        st.markdown("#### 📥 Export Prioritized Worklist")
        export_col1, export_col2 = st.columns(2)

        with export_col1:
            csv_buffer = io.StringIO()
            write_worklist_csv(download_worklist, csv_buffer)
            st.download_button(
                label="Download Prioritized Worklist (CSV)",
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
                label="Download Worklist (JSON)",
                data=json_export.encode("utf-8"),
                file_name=f"prioritized_worklist_{reference_date}.json",
                mime="application/json"
            )


# -----------------------------------------------------------------------------
# Tab 2: Visual Analytics
# -----------------------------------------------------------------------------
with tab_charts:
    st.subheader("Analytical Visualizations")
    st.caption("Charts and counts use the sidebar filters.")
    st.info("💡 **Defensive Security Principle: 'Counts ≠ Risk'**\n\nHigh vendor or product counts reflect broad catalog tracking, transparent vulnerability disclosure, and market adoption—not poor security posture or an organization's specific exposure.")

    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        st.markdown("##### 1. Deadlines at Reference Date")
        st.caption(f"Records without a due date: {stats['no_due_date_count']}")
        fig1, ax1 = plt.subplots(figsize=(8, 5))
        fig1.set_facecolor("#f6f8fb")
        ax1.set_facecolor("#f6f8fb")
        counts = [stats["overdue_count"], stats["due_soon_count"], stats["not_yet_due_count"]]
        labels = ["Overdue (<0d)", f"Due Soon (0–{due_soon_window}d)", f"Not Yet Due (>{due_soon_window}d)"]
        colors = ["#bf4545", "#dd982d", "#438b69"]
        bars = ax1.bar(labels, counts, color=colors)
        ax1.bar_label(bars, padding=3)
        ax1.spines[["top", "right"]].set_visible(False)
        ax1.set_ylabel("Records")
        ax1.set_title(f"Status at {reference_date}", fontweight="bold", loc="left")
        fig1.tight_layout()
        st.pyplot(fig1)
        plt.close(fig1)

    with chart_col2:
        st.markdown("##### 2. Top 10 Vendors by Catalog Presence")
        vendors = count_by_vendor(selected)
        fig2, ax2 = plt.subplots(figsize=(8, 5))
        fig2.set_facecolor("#f6f8fb")
        ax2.set_facecolor("#f6f8fb")
        top_items = sorted(vendors.items(), key=lambda item: (-item[1], item[0]))[:10]
        if top_items:
            names, counts_v = zip(*top_items)
            bars2 = ax2.barh(names, counts_v, color="#3979a6")
            ax2.bar_label(bars2, padding=3)
            ax2.invert_yaxis()
            ax2.spines[["top", "right"]].set_visible(False)
            ax2.set_xlabel("Vulnerabilities")
            ax2.set_title("Top Vendors (Counts != Risk)", fontweight="bold", loc="left")
        fig2.tight_layout()
        st.pyplot(fig2)
        plt.close(fig2)

    chart_col3, chart_col4 = st.columns(2)

    with chart_col3:
        st.markdown("##### 3. Monthly Addition Trend")
        if note := partial_month_note(raw_metadata):
            st.caption(note)
        fig3, ax3 = plt.subplots(figsize=(8, 5))
        fig3.set_facecolor("#f6f8fb")
        ax3.set_facecolor("#f6f8fb")
        dated_records = [r for r in selected if r.date_added]
        if dated_records:
            monthly_counts = {}
            for r in dated_records:
                month_key = r.date_added.strftime("%Y-%m")
                monthly_counts[month_key] = monthly_counts.get(month_key, 0) + 1
            sorted_months = sorted(monthly_counts.keys())
            ax3.plot(sorted_months, [monthly_counts[m] for m in sorted_months], marker="o", color="#3979a6", linewidth=2)
            ax3.spines[["top", "right"]].set_visible(False)
            ax3.set_xticks(range(0, len(sorted_months), max(1, len(sorted_months)//6)))
            ax3.tick_params(axis='x', rotation=35)
            ax3.set_ylabel("Additions")
            ax3.set_title("KEV Additions by Month", fontweight="bold", loc="left")
        fig3.tight_layout()
        st.pyplot(fig3)
        plt.close(fig3)

    with chart_col4:
        st.markdown("##### 4. Known vs Unknown Ransomware Use")
        fig4, ax4 = plt.subplots(figsize=(8, 5))
        fig4.set_facecolor("#f6f8fb")
        ax4.set_facecolor("#f6f8fb")
        rw_known = sum(1 for r in selected if r.known_ransomware_campaign_use == "Known")
        rw_unknown = sum(1 for r in selected if r.known_ransomware_campaign_use == "Unknown")
        rw_other = len(selected) - rw_known - rw_unknown
        st.caption(f"Unknown means unconfirmed use. Missing or other values: {rw_other}.")
        rw_bars = ax4.bar(["Known Campaign Use", "Unknown / Unconfirmed"], [rw_known, rw_unknown], color=["#bf4545", "#3979a6"])
        ax4.bar_label(rw_bars, padding=3)
        ax4.spines[["top", "right"]].set_visible(False)
        ax4.set_ylabel("Records")
        ax4.set_title("Ransomware Associations", fontweight="bold", loc="left")
        fig4.tight_layout()
        st.pyplot(fig4)
        plt.close(fig4)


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
# Tab 3: CVE Inspector
# -----------------------------------------------------------------------------
with tab_inspector:
    st.subheader("Individual Vulnerability Inspector")
    st.caption("Deep-dive into CISA's required remediation actions, technical notes, and CWE weakness classifications.")

    if not matched:
        st.info("No records to inspect.")
    else:
        if st.session_state.get("inspected_worklist_index", 0) >= len(matched):
            st.session_state.inspected_worklist_index = 0
        record_index = st.selectbox(
            "Select a record from the worklist",
            options=range(len(matched)),
            key="inspected_worklist_index",
            format_func=lambda i: (
                f"{i + 1}. {matched[i].cve_id or '(missing CVE ID)'} — "
                f"{matched[i].vendor_project or 'Unknown'} ({matched[i].product or 'Unknown'})"
            ),
        )
        inspected_record = matched[record_index]

        st.markdown(f"### {inspected_record.cve_id}: {inspected_record.vulnerability_name or 'No Title'}")

        detail_col1, detail_col2 = st.columns([2, 1])

        with detail_col1:
            st.markdown("**Vulnerability Description:**")
            st.write(inspected_record.short_description or "No description provided.")

            st.markdown("**🛡️ CISA Required Action (Remediation Mandate):**")
            st.success(inspected_record.required_action or "No action recorded.")

            if inspected_record.notes:
                st.markdown("**Technical Notes:**")
                st.info(inspected_record.notes)

        with detail_col2:
            st.markdown("##### Lifecycle & Status")
            st.write(f"**Vendor / Project:** `{inspected_record.vendor_project}`")
            st.write(f"**Affected Product:** `{inspected_record.product}`")
            st.write(f"**Date Added to KEV:** `{inspected_record.date_added}`")
            st.write(f"**CISA Due Date:** `{inspected_record.due_date}`")
            st.write(f"**Days Until Due:** `{inspected_record.days_until_due(reference_date)}`")
            st.write(f"**Current Status:** `{inspected_record.due_status(reference_date, due_soon_days=due_soon_window)}`")
            st.write(f"**Ransomware Use:** `{inspected_record.known_ransomware_campaign_use}`")
            st.write(f"**Weakness (CWEs):** `{', '.join(inspected_record.cwes) if inspected_record.cwes else 'None'}`")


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
