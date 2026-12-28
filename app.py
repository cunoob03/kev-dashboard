"""
CISA KEV Prioritization Dashboard & Remediation Hub
Interactive Streamlit Web Application for Defensive Vulnerability Prioritization.
"""

from collections import Counter
from html import escape
import hashlib
import json
import re
from datetime import date, datetime
from pathlib import Path
import io

import pandas as pd
import requests
import streamlit as st

from src import config
from src.counters import count_by_product, count_by_vendor
from src.export import write_worklist_csv
from src.filters import (
    filter_by_product, filter_by_vendors, label_key,
    filter_by_date_range, filter_by_due_status, filter_by_ransomware,
)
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
    initial_sidebar_state="collapsed",
)

# Custom colors for the header and controls, matched to the active theme.
THEME_COLORS = {
    "line": ("#39504f", "#c5d6d5"),
    "panel": ("#122428", "#eef6f5"),
    "stripe": ("#244043", "#dceae8"),
    "title": ("#f3f3e9", "#10262e"),
    "source": ("#a7d6ce", "#00665e"),
    "date": ("#c3d2d0", "#3f565c"),
    "focus-bg": ("#182b2c", "#fff6e3"),
    "focus-line": ("#877751", "#b8923d"),
    "focus-text": ("#ffcf83", "#7a5200"),
    "chip": ("#54706d", "#8aa8a5"),
    "metric": ("#526766", "#b7c9c8"),
    "muted": ("#b4c6c3", "#4a6065"),
}
# light-dark() follows the color scheme Streamlit sets on the page, so these
# change as soon as the viewer switches theme, without waiting for a rerun.
theme_variables = "<style>.stApp{" + "".join(
    f"--kev-{name}:light-dark({light},{dark});" for name, (dark, light) in THEME_COLORS.items()
) + "}</style>"

st.markdown(theme_variables + """
<style>
.stMainBlockContainer {max-width:1440px;padding-top:3.2rem}
.st-key-briefing {position:relative;isolation:isolate;overflow:hidden;padding:1.6rem 1.8rem;border:1px solid var(--kev-line);border-radius:1.1rem;
 background-color:var(--kev-panel);background-image:radial-gradient(ellipse at 100% 0%,var(--kev-stripe),transparent 60%);
 box-shadow:0 10px 30px -18px #0007}
.kev-stats {display:flex;flex-wrap:wrap;gap:.5rem;margin-top:.9rem}
.kev-stat {padding:.3rem .8rem;border:1px solid var(--kev-line);border-radius:2rem;font-size:.82rem;color:var(--kev-date)}
.kev-stat b {color:var(--kev-title);margin-right:.3rem}
.st-key-briefing h1 {font:620 clamp(1.7rem,3vw,2.9rem)/1.08 system-ui;letter-spacing:-.035em;color:var(--kev-title);padding:.22rem 0}
.kev-source {font:600 .72rem/1.4 ui-monospace,monospace;letter-spacing:.09em;color:var(--kev-source)}
@media(min-width:701px){.st-key-briefing [data-testid="stColumn"]:first-child{position:relative;top:-.45rem}}
.kev-date {font-size:.88rem;color:var(--kev-date)}
.st-key-deadline_focus button {border-radius:.9rem;transition:transform .15s,box-shadow .15s;background:var(--kev-focus-bg);border:1px solid var(--kev-focus-line);color:var(--kev-focus-text);width:100%;padding:.55rem 1rem}
.st-key-deadline_focus button p {font-weight:600}
.st-key-deadline_focus button strong {font:560 2.5rem/1 ui-monospace,monospace;vertical-align:middle;margin-right:.4rem}
.kev-chip {display:inline-block;padding:.2rem .6rem;margin:.2rem;border:1px solid var(--kev-chip);border-radius:4px}
[data-testid="stDataFrame"] button[aria-label="Download as CSV"] {display:none}
.st-key-mobile_records {display:none}
.st-key-deadline_focus button:hover {transform:translateY(-2px);box-shadow:0 8px 18px -10px #0008}
[data-testid="stMetric"] {border:1px solid var(--kev-line);border-radius:.8rem;padding:.8rem 1rem;background:var(--kev-panel)}
@media(prefers-reduced-motion:no-preference){
 .kev-entrance::after {content:"";position:absolute;inset:0;pointer-events:none;background:linear-gradient(100deg,transparent 34%,#94e8d21a 49%,transparent 64%);animation:kev-sweep .9s ease-out both}
 @keyframes kev-sweep {from{transform:translateX(-100%)}to{transform:translateX(100%);opacity:0}}
 .kev-record-title {animation:kev-detail .16s ease-out}
 @keyframes kev-detail {from{opacity:.65;transform:translateY(3px)}}
}
@media(max-width:700px){
 .st-key-desktop_records {display:none}
 .st-key-mobile_records {display:flex}
 .st-key-mobile_records summary em {display:block;font-style:normal;color:var(--kev-muted);font-size:.85rem}
 .st-key-mobile_records summary p {overflow-wrap:anywhere}
 .st-key-briefing {padding:.8rem 1rem}
 .st-key-deadline_focus button strong {font-size:1.45rem}
 .st-key-export_toolbar [data-testid="stHorizontalBlock"] {flex-wrap:nowrap;align-items:center}
 .st-key-export_toolbar [data-testid="stColumn"]:first-child {flex:1;min-width:0}
 .st-key-export_toolbar [data-testid="stColumn"]:last-child {flex:0 0 5.5rem;min-width:5.5rem}
}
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


def deadline_tint(text):
    """Translucent fills read well on both the light and dark themes."""
    if "overdue" in text:
        return "background-color: rgba(224, 90, 70, 0.16)"
    if text.startswith("Due"):
        return "background-color: rgba(232, 170, 40, 0.24)"
    return ""


VIEW_ORDERS = ["Priority", "Upcoming first", "Recently added"]


def reorder(records, view, reference_date):
    """Reorder the table only. Exports always keep the priority order."""
    if view == "Upcoming first":
        def upcoming(record):
            days = record.days_until_due(reference_date)
            if days is None:
                return (2, 0)
            return (0, days) if days >= 0 else (1, -days)
        return sorted(records, key=upcoming)
    if view == "Recently added":
        return sorted(records, key=lambda record: record.date_added or date.min, reverse=True)
    return list(records)


def ransomware_tint(text):
    return "background-color: rgba(150, 90, 220, 0.20); font-weight: 600" if text == "Known" else ""


def render_record(record, reference_date):
    st.caption(f"{record.cve_id or 'Missing CVE'} · {deadline_label(record.days_until_due(reference_date))}")
    title = escape(record.vulnerability_name or record.product or "Record details")
    st.markdown(f'<h3 class="kev-record-title">{title}</h3>', unsafe_allow_html=True)
    st.markdown("**What CISA recommends**")
    st.write(record.required_action or "No required action recorded.")
    with st.expander("Technical details"):
        st.write(record.short_description or "No description available.")
        st.write(f"Added {record.date_added} · Due {record.due_date} · Ransomware use {record.known_ransomware_campaign_use or 'Unknown'}")
        st.write("Weaknesses: " + (", ".join(record.cwes or []) or "Unspecified"))
        if record.notes:
            st.write(record.notes)


def count_chart(items, category, *, palette=None):
    """Keep category order explicit and expose exact counts on hover or tap."""
    rows = [{category: name, "Entries": count} for name, count in items]
    if not rows:
        st.caption("No entries in this selection.")
        return
    encoding = {
        "y": {"field": category, "type": "nominal", "sort": None, "title": None},
        "x": {"field": "Entries", "type": "quantitative", "axis": {"format": "~s"}},
        "tooltip": [{"field": category}, {"field": "Entries", "format": ","}],
    }
    if palette:
        encoding["color"] = {"field": category, "type": "nominal", "legend": None,
                             "scale": {"domain": [row[category] for row in rows], "range": palette}}
    st.vega_lite_chart(pd.DataFrame(rows), {
        "height": max(105, len(rows) * 24),
        "mark": {"type": "bar", "color": "#62c4b7", "cornerRadiusEnd": 3},
        "encoding": encoding,
    }, width="stretch")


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
header = st.container(key="briefing")
with st.expander("Filters and data source"):
    filter_fields = st.container()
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
    st.subheader("Deadline settings")

    # Reference Date Picker
    # Live data is judged against today; the frozen snapshot keeps its fixed date.
    # Separate keys stop a date chosen in one mode from carrying into the other.
    is_live = st.session_state.live_catalog is not None
    ref_date_input = st.date_input(
        "Reference Date",
        value=date.today() if is_live else config.DEFAULT_REFERENCE_DATE,
        key="reference_date_live" if is_live else "reference_date_frozen",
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

    with filter_fields:
        # Unique Vendors & Products
        unique_vendors = sorted({label_key(r.vendor_project): r.vendor_project.strip()
                                 for r in all_records if r.vendor_project}.values())
        selected_vendors = st.multiselect("Filter by Vendor(s)", options=unique_vendors, key="vendors")

        # Product Text Search
        product_query = st.text_input("Filter by Product", key="product", placeholder="Windows, iOS, Acrobat",
                                      help="Exact product name, ignoring case and outer spaces. Use worklist search for partial text.")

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
                "not_yet_due": f"Upcoming (> {due_soon_window} days)",
                "no_due_date": "Missing due date",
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
    selected = filter_by_vendors(selected, selected_vendors)
    applied_filters.append(f"Vendor · {', '.join(selected_vendors)}")

# Apply Product Filter
if product_query.strip():
    selected = filter_by_product(selected, product_query)
    applied_filters.append(f"Product · {product_query.strip()}")

# Apply Ransomware Filter
if ransomware_filter != "All":
    selected = filter_by_ransomware(selected, ransomware_filter)
    applied_filters.append(f"Ransomware · {ransomware_filter}")

# Apply Date Range Filter
if start_date and end_date and start_date > end_date:
    st.error("Choose a From date on or before the To date.")
    st.stop()
if start_date or end_date:
    selected = filter_by_date_range(selected, start_date, end_date)
    applied_filters.append(f"date_added between {start_date or 'any'} and {end_date or 'any'}")

def matches_search(record, keyword):
    return any(keyword in (value or "").casefold() for value in (
        record.cve_id, record.vendor_project, record.product, record.short_description,
    ))


keyword = st.session_state.get("worklist_search", "").strip().casefold()
due_soon_records = filter_by_due_status(selected, "due_soon", reference_date, due_soon_days=due_soon_window)
due_count = sum(matches_search(record, keyword) for record in due_soon_records) if keyword else len(due_soon_records)

# Apply Deadline Status Filter
if due_status_filter != "All":
    selected = filter_by_due_status(
        selected, due_status_filter, reference_date, due_soon_days=due_soon_window
    )
    applied_filters.append(f"Deadline · {due_status_filter.replace('_', ' ')}")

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
def show_due_soon():
    st.session_state.deadline = "due_soon"
    st.session_state.catalog_tab = "Worklist"


mode = "Live catalog" if st.session_state.live_catalog else "Frozen snapshot"
with header:
    title_col, focus_col = st.columns([3, 1.45], vertical_alignment="center")
    entrance = "" if st.session_state.get("briefing_seen") else '<span class="kev-entrance" aria-hidden="true"></span>'
    st.session_state.briefing_seen = True
    title_col.markdown(f"""
{entrance}<div class="kev-source">CISA / KEV CATALOG</div>
<h1>Known Exploited Vulnerabilities</h1>
<div class="kev-date">{mode} · Deadlines as of {reference_date:%d %b %Y}</div>
<div class="kev-date">Catalog v{escape(str(raw_metadata.get('catalog_version') or 'unknown'))} · Downloaded {escape(str(raw_metadata.get('download_date') or 'unknown'))}</div>
<div class="kev-stats">
<span class="kev-stat"><b>{stats['total']:,}</b>entries</span>
<span class="kev-stat"><b>{stats['overdue_count']:,}</b>overdue</span>
<span class="kev-stat"><b>{stats['ransomware_known_count']:,}</b>known ransomware use</span>
</div>
""", unsafe_allow_html=True)
    with focus_col.container(key="deadline_focus"):
        st.button(f"**{due_count:,}** due within {due_soon_window} days →", on_click=show_due_soon,
                  help="Show matching entries due in this window.")

if applied_filters or st.session_state.get("worklist_search"):
    if applied_filters:
        st.markdown("".join(f'<span class="kev-chip">{escape(item)}</span>' for item in applied_filters), unsafe_allow_html=True)
    st.button("Clear filters and search", on_click=clear_filters)

tab_worklist, tab_charts, tab_quality, tab_docs = st.tabs(["Worklist", "Analytics", "Data quality", "Sorting rules"], key="catalog_tab", on_change="rerun")
with tab_charts:
    st.subheader("Catalog overview")
    st.caption("Summary of records matching the filters above.")
    kpi1, kpi2, kpi3, kpi4, kpi5 = st.columns(5)
    with kpi1:
        st.metric(label="Filtered catalog", value=f"{stats['total']:,}", help=f"{len(all_records):,} rows in the active catalog.")
    with kpi2:
        st.metric(label="Overdue", value=f"{stats['overdue_count']:,}", delta_color="inverse")
    with kpi3:
        st.metric(label="Due soon", value=f"{stats['due_soon_count']:,}", help=f"Due in 0 through {due_soon_window} days.")
    with kpi4:
        st.metric(label="Known ransomware use", value=f"{stats['ransomware_known_count']:,}")
    with kpi5:
        mean_age = f"{stats['mean_age_days']:.0f} d" if stats['mean_age_days'] is not None else "N/A"
        median_age = f"{stats['median_age_days']:.0f} d" if stats['median_age_days'] is not None else "N/A"
        st.metric(label="Median catalog age", value=median_age, help=f"Mean age: {mean_age}")

with tab_worklist:

    prioritized_records = worklist.get_records()

    search_kw = st.text_input(
        "Search the worklist",
        placeholder="CVE ID, vendor, product, or description",
        key="worklist_search",
    )
    matched = prioritized_records
    if not prioritized_records:
        st.warning("No vulnerability records match the selected filter criteria.")
    else:
        # Quick Search inside filtered table
        if search_kw.strip():
            matched = [record for record in prioritized_records if matches_search(record, keyword)]
            search_filter = [*applied_filters, f"quick search = {search_kw.strip()!r}"]
        else:
            matched = prioritized_records
            search_filter = applied_filters
        download_worklist = PrioritizedWorklist(
            matched, worklist_metadata, search_filter, reference_date=reference_date,
            due_soon_days=due_soon_window,
        )
        view = st.radio(
            "Show first", VIEW_ORDERS, horizontal=True, key="view_order",
            help="Changes the table only. Downloads always use the priority order.",
        )
        st.caption("Priority order: overdue first, then earliest due date. Downloads always use it.")
        shown = reorder(matched, view, reference_date)
        # Build pandas DataFrame for interactive display
        table_rows = []
        for r in shown:
            table_rows.append({
                "CVE ID": r.cve_id or "(missing)",
                "Product": r.product or "(missing)",
                "Deadline": deadline_label(r.days_until_due(reference_date)),
                "Vendor": r.vendor_project or "(missing)",
                "Due date": r.due_date,
                "Age (days)": r.age_in_days(reference_date),
                "Ransomware use": r.known_ransomware_campaign_use or "(missing)",
            })
        with st.container(key="export_toolbar"):
            export_col0, export_col = st.columns([5, 1], vertical_alignment="center")
            with export_col.popover("Export", disabled=not matched):
                export_col1 = st.container()
                export_col2 = st.container()
        export_col0.markdown(f"**{len(matched):,} worklist results**")
        with export_col1:
            csv_buffer = io.StringIO()
            write_worklist_csv(download_worklist, csv_buffer)
            st.download_button(
                label=f"Download CSV · {len(matched):,} rows", type="secondary",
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
            selection_id = hashlib.sha256(repr((catalog_source_label, raw_metadata.get("catalog_version"), search_filter, reference_date, due_soon_window, view)).encode()).hexdigest()
            with st.container(key="desktop_records"):
                st.caption("Select a record for CISA’s action")
                grid, detail = st.columns([2.3, 1], gap="medium")
                selection = grid.dataframe(
                    pd.DataFrame(table_rows).style.map(deadline_tint, subset=["Deadline"])
                    .map(ransomware_tint, subset=["Ransomware use"]),
                    hide_index=True, height=min(420, 38 + 35 * len(shown)),
                    column_config={"CVE ID": st.column_config.TextColumn(width=130),
                                   "Product": st.column_config.TextColumn(width=170),
                                   "Deadline": st.column_config.TextColumn(width=140),
                                   "Ransomware use": st.column_config.TextColumn("Ransomware", width=100)},
                    key=f"worklist_{selection_id}", on_select="rerun", selection_mode="single-row",
                )
                indices = selection.selection.rows
                record = shown[indices[0]] if indices and indices[0] < len(shown) else shown[0]
                with detail.container(border=True):
                    render_record(record, reference_date)
            with st.container(key="mobile_records"):
                records_area = st.container()
                page_size = 8
                pages = (len(matched) + page_size - 1) // page_size
                page = 1
                if pages > 1:
                    page = st.number_input("Results page", 1, pages, key=f"page_{selection_id}_{search_kw}")
                start = (page - 1) * page_size
                for item in shown[start:start + page_size]:
                    vendor = item.vendor_project or "Unknown vendor"
                    product = item.product or "Unknown product"
                    # Escape Markdown punctuation from catalog names inside the subtitle.
                    subtitle = re.sub(r"([\\`*_{}\[\]()<>#+.!|~-])", r"\\\1", f"{vendor} · {product}")
                    label = f"{item.cve_id or 'Missing CVE'} · {deadline_label(item.days_until_due(reference_date))}"
                    with records_area.expander(f"{label} *{subtitle}*"):
                        render_record(item, reference_date)
        else:
            st.info("No matching entries.")
            st.button("Clear search", on_click=lambda: st.session_state.update(worklist_search=""))

# Tab 2: Visual Analytics
# -----------------------------------------------------------------------------
with tab_charts:
    st.caption("Counts describe catalog presence. Organizational risk also depends on the systems you use and their exposure.")

    left, right = st.columns(2)
    with left:
        st.subheader("Catalog deadlines")
        st.caption(f"{stats['overdue_count']:,} overdue · {stats['due_soon_count']:,} due within {due_soon_window} days · As of {reference_date}")
        count_chart([
            ("Overdue", stats["overdue_count"]), ("Due soon", stats["due_soon_count"]),
            ("Upcoming", stats["not_yet_due_count"]), ("Missing date", stats["no_due_date_count"]),
        ], "Deadline", palette=["#ed9988", "#edc685", "#69c9ba", "#84969b"])

    with right:
        st.subheader("Vendors and products")
        vendor_counts = count_by_vendor(selected)
        vendor = st.selectbox("Explore products by vendor", list(vendor_counts),
                              index=None, placeholder="Top vendors")
        if vendor is None:
            items = list(vendor_counts.items())[:10]
            if items:
                st.caption(f"{items[0][0]} has the most catalog entries ({items[0][1]:,}).")
            count_chart(items, "Vendor")
        else:
            records = [r for r in selected if (r.vendor_project or "(missing vendor)") == vendor]
            products = list(count_by_product(records).items())[:10]
            st.caption(f"{len(records):,} entries for {vendor}. Showing the top {len(products)} products.")
            count_chart(products, "Product")

    left, right = st.columns(2)
    with left:
        st.subheader("Catalog additions")
        monthly = Counter(r.date_added.strftime("%Y-%m") for r in selected if r.date_added)
        if monthly:
            busiest = max(sorted(monthly), key=monthly.get)
            st.caption(f"{busiest} had the most additions ({monthly[busiest]:,}). Scroll to zoom.")
            periods = pd.period_range(min(monthly), max(monthly), freq="M")
            trend = pd.DataFrame([{"Month": str(period) + "-01", "Entries": monthly[str(period)]}
                                  for period in periods])
            st.vega_lite_chart(trend, {
                "height": 210,
                "mark": {"type": "line", "color": "#62c4b7", "point": True},
                "params": [{"name": "time_range", "select": {"type": "interval", "encodings": ["x"]},
                            "bind": "scales"}],
                "encoding": {"x": {"field": "Month", "type": "temporal", "title": None},
                             "y": {"field": "Entries", "type": "quantitative"},
                             "tooltip": [{"field": "Month", "type": "temporal", "format": "%b %Y"},
                                         {"field": "Entries", "format": ","}]},
            }, width="stretch")
        else:
            st.caption("No dated entries in this selection.")
        if note := partial_month_note(raw_metadata):
            st.caption(note)

    with right:
        st.subheader("Ransomware campaign use")
        known = stats["ransomware_known_count"]
        unknown = sum(r.known_ransomware_campaign_use == "Unknown" for r in selected)
        st.caption(f"Campaign use is confirmed for {known:,} entries. Unknown means unconfirmed.")
        count_chart([("Confirmed", known), ("Unknown", unknown),
                     ("Other or missing", len(selected) - known - unknown)], "Campaign use")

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
    st.subheader("Catalog checks")
    st.caption("Checks cover every row in the active catalog, including rows outside your filters.")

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
        st.success("The catalog passed all header and record checks.")


# -----------------------------------------------------------------------------
# Tab 5: Prioritization Policy & Documentation
# -----------------------------------------------------------------------------
with tab_docs:
    st.subheader("How entries are ordered")
    st.markdown("""
1. Overdue entries appear first, earliest deadline first.
2. Entries due today or later follow in deadline order.
3. Entries without a usable deadline appear last.

For equal deadlines, the older catalog entry comes first. Complete ties keep
their source order. A passed deadline tells you when CISA required action.
Checking an individual system’s patch status requires separate evidence.
""")
