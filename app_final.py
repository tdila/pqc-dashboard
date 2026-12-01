"""PQC Security Monitor — "The Organization" (Sprint 2) · PATCHED STATE.

Demonstrates the state AFTER the liboqs-python timing-attack patch and
full long-term key rotation.

Run:  pip install streamlit plotly pandas
      streamlit run app_final.py
All data is synthetic.
"""
from datetime import date

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import streamlit as st

st.set_page_config(page_title="PQC Monitor – The Organization [Patched]",
                   page_icon="🔐", layout="wide")

CUSTOMER = "The Organization"
DEADLINE = date(2027, 12, 31)
PROGRAM_START = date(2026, 1, 1)
EXPOSED_THRESHOLD = 50

# ───────────────────── RESOLVED ADVISORY BANNER ───────────────────────────────
st.success(
    "✅ **Security Advisory Resolved — ML-KEM Timing Vulnerability Patched**  \n"
    "`liboqs-python==0.12.0` is **patched** with a constant-time ML-KEM decapsulation "
    "implementation. The timing side-channel is closed.  \n"
    "**100% of long-term keys have been rotated.** Sessions are no longer at risk from "
    "the previously exposed keys.",
    title="RESOLVED — liboqs-python==0.12.0 deployed, all keys rotated",
)

# Status box — library version & key status
with st.container(border=True):
    sb1, sb2 = st.columns(2)
    sb1.metric(
        label="Library version",
        value="0.12.0 (Patched)",
        delta="Constant-time fix applied",
        delta_color="normal",
    )
    sb2.metric(
        label="Key status",
        value="Fully rotated",
        delta="Rotation: 100 % complete",
        delta_color="normal",
    )

st.divider()

# ──────────────────────────────── Mock data ───────────────────────────────────
DEPARTMENTS = ["Finance", "HR", "R&D", "Legal", "Operations"]
RISK_LEVELS = ["Low", "Medium", "High", "Critical"]
DATA_CLASSES = ["Customer PII", "Payment Data", "Health Records",
                "Intellectual Property", "Legal & Contracts", "Operational Logs"]
RISK_COLORS = {"Low": "#2e9e6b", "Medium": "#e0b020", "High": "#e8742a", "Critical": "#d13438"}

assets = pd.DataFrame(
    [
        ("Customer PII Vault",    "Finance",    "Customer PII",         95, 25, 91, "Critical", 120),
        ("Payment Card Archive",  "Finance",    "Payment Data",         92, 10, 78, "High",     80),
        ("M&A Deal Documents",    "Finance",    "Legal & Contracts",    88, 15, 72, "High",     6),
        ("Employee Health Records","HR",         "Health Records",       90, 30, 87, "Critical", 45),
        ("Payroll & Tax Data",    "HR",         "Payment Data",         80, 10, 55, "Medium",   22),
        ("Background Checks",     "HR",         "Customer PII",         70,  7, 38, "Medium",   9),
        ("Chip Design IP",        "R&D",        "Intellectual Property", 98, 30, 95, "Critical", 60),
        ("Pharma Trial Data",     "R&D",        "Health Records",       94, 25, 84, "High",     150),
        ("Prototype Source Code", "R&D",        "Intellectual Property", 85, 12, 60, "Medium",   12),
        ("Contracts Repository",  "Legal",      "Legal & Contracts",    78, 15, 50, "Medium",   14),
        ("Litigation Strategy",   "Legal",      "Legal & Contracts",    86, 10, 66, "High",     3),
        ("Supply Chain Telemetry","Operations", "Operational Logs",     55,  3, 22, "Low",      300),
        ("Facility Access Logs",  "Operations", "Operational Logs",     48,  2, 15, "Low",      40),
        ("Vendor Credentials",    "Operations", "Operational Logs",     82,  5, 58, "Medium",   1),
    ],
    columns=["Asset", "Department", "Data Class", "Sensitivity", "Shelf Life (yrs)",
             "Exposure Risk", "Risk Level", "Volume (TB)"],
)

servers = pd.DataFrame(
    [
        ("Finance",    34, 22, 18, 46, 19),
        ("HR",         28, 15, 12, 20, 11),
        ("R&D",        22, 18, 25, 55, 14),
        ("Legal",      18, 10,  8, 14,  7),
        ("Operations", 40, 30, 20, 25, 24),
    ],
    columns=["Department", "RSA-2048", "ECC (P-256)", "ML-KEM-512", "ML-KEM-768", "Downgrade-Capable"],
)
ALGOS = ["RSA-2048", "ECC (P-256)", "ML-KEM-512", "ML-KEM-768"]
LEGACY = ALGOS[:2]
ALGO_COLORS = {"RSA-2048": "#d13438", "ECC (P-256)": "#e8742a",
               "ML-KEM-512": "#5aa6d6", "ML-KEM-768": "#1f6fb2"}

# ──────────────────────────────── Sidebar ─────────────────────────────────────
st.sidebar.header("🔎 Filters")
dept_sel  = st.sidebar.multiselect("Department", DEPARTMENTS, default=DEPARTMENTS)
risk_sel  = st.sidebar.multiselect("Risk level",  RISK_LEVELS,  default=RISK_LEVELS)
class_sel = st.sidebar.multiselect("Data Class",  DATA_CLASSES, default=DATA_CLASSES)
st.sidebar.caption("Synthetic data for demonstration only.")

f_assets  = assets[
    assets["Department"].isin(dept_sel)
    & assets["Risk Level"].isin(risk_sel)
    & assets["Data Class"].isin(class_sel)
]
f_servers = servers[servers["Department"].isin(dept_sel)]

# ──────────────────────────────── Metrics ─────────────────────────────────────
tot      = f_servers[ALGOS].sum().sum()
pq       = f_servers[["ML-KEM-512", "ML-KEM-768"]].sum().sum()
migrated = (pq / tot * 100) if tot else 0.0
legacy   = tot - pq
downgrade = int(f_servers["Downgrade-Capable"].sum())
crit      = int((f_assets["Risk Level"] == "Critical").sum())

today       = date.today()
months_left = max((DEADLINE - today).days / 30.44, 0)
plan_days   = (DEADLINE - PROGRAM_START).days
expected    = min(max((today - PROGRAM_START).days / plan_days * 100, 0), 100)
on_track    = migrated >= expected
pace_needed = (100 - migrated) / months_left if months_left else float("inf")

if months_left == 0 and migrated < 100:
    status, banner = "Critical", st.error
elif migrated < expected - 15:
    status, banner = "Critical", st.error
elif not on_track or crit >= 3:
    status, banner = "Warning", st.warning
elif crit > 0 or downgrade > 0:
    status, banner = "Warning", st.warning
else:
    status, banner = "Healthy", st.success

# ──────────────────────────────── Header ──────────────────────────────────────
st.title(f"🔐 {CUSTOMER}: Where They Stand Now")
st.caption(
    f"Post-quantum (ML-KEM) migration and data exposure for {CUSTOMER} · "
    f"compliance deadline {DEADLINE:%d %b %Y}"
)

if f_servers.empty:
    st.info("No data for the selected departments. Adjust the sidebar filters.")
    st.stop()

banner(
    f"**{CUSTOMER} — status: {status}.** {migrated:.0f}% of connections carrying their data use ML-KEM "
    f"({'on track' if on_track else 'behind plan'} for {DEADLINE:%d %b %Y}, {months_left:.1f} months left); "
    f"{crit} critical HNDL asset(s); {downgrade} server(s) can be downgraded to legacy crypto."
)

c1, c2 = st.columns([1.2, 2])
with c1:
    gauge = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=migrated,
            number={"suffix": "%"},
            title={"text": f"Migration Progress (target 100% by {DEADLINE:%d %b %Y})"},
            gauge={
                "axis": {"range": [0, 100]},
                "bar":  {"color": "#1f6fb2"},
                "steps": [
                    {"range": [0,            expected * 0.7], "color": "#f6d0d1"},
                    {"range": [expected * 0.7, expected],     "color": "#fbe9c2"},
                    {"range": [expected,       100],          "color": "#cdeedd"},
                ],
                "threshold": {"line": {"color": "#222", "width": 3}, "value": expected},
            },
        )
    )
    gauge.update_layout(height=300, margin=dict(l=20, r=20, t=70, b=10))
    st.plotly_chart(gauge, alt="Migration progress gauge")
    st.caption(
        f"The black marker is where a straight-line plan from {PROGRAM_START:%b %Y} to the deadline "
        f"says progress should be today ({expected:.0f}%). It counts synthetic endpoints using ML-KEM; "
        "it cannot tell whether those endpoints are configured correctly or whether data was already "
        "captured before migration."
    )
with c2:
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Endpoints tracked", f"{int(tot)}")
    k2.metric("Post-quantum",       f"{int(pq)}")
    k3.metric("Legacy (RSA/ECC)",   f"{int(legacy)}")
    k4.metric("Downgrade-capable",  downgrade)

    k5, k6, k7 = st.columns(3)
    k5.metric(f"Months to {DEADLINE:%d %b %Y}", f"{months_left:.1f}")
    k6.metric("Plan vs actual", f"{migrated - expected:+.0f} pts",
              "On track" if on_track else "Behind plan",
              delta_color="normal" if on_track else "inverse")
    k7.metric("Pace needed", f"{pace_needed:.1f} pts/month" if months_left else "—")
    st.progress(min(int(migrated), 100),
                text=f"{migrated:.0f}% migrated · target 100% by {DEADLINE:%d %b %Y}")
    st.caption(
        "On-track status compares current migration % with a simple linear plan. "
        "It cannot account for dependencies, vendor delays or change freezes that make real migrations non-linear."
    )

st.divider()

# ──────────────────────── HNDL risk ───────────────────────────────────────────
st.subheader("🕰️ Harvest-Now-Decrypt-Later (HNDL) Risk")
if f_assets.empty:
    st.info("No assets match the selected filters.")
else:
    d = f_assets.sort_values("Exposure Risk")
    fig = px.bar(
        d, x="Exposure Risk", y="Asset", orientation="h", color="Risk Level",
        color_discrete_map=RISK_COLORS, category_orders={"Risk Level": RISK_LEVELS},
        hover_data={"Sensitivity": True, "Shelf Life (yrs)": True,
                    "Department": True, "Data Class": True},
        text="Sensitivity",
    )
    fig.update_traces(texttemplate="Sensitivity %{text}", textposition="inside")
    fig.update_layout(
        height=max(320, 36 * len(d) + 120), xaxis_range=[0, 100],
        xaxis_title="Estimated exposure risk (0–100)", yaxis_title=None,
        margin=dict(l=10, r=10, t=10, b=10), legend_title="Risk level",
    )
    st.plotly_chart(fig, alt="Horizontal bar chart of HNDL exposure risk per asset")
    st.caption(
        "Exposure is a synthetic estimate built from data sensitivity and shelf life: it shows which long-lived data "
        "would hurt most if captured today and decrypted later. It cannot show whether anyone is actually "
        "harvesting this data, nor detect live intrusions or zero-day attacks."
    )

    st.markdown(f"#### Still exposed to HNDL, by Data Class (exposure risk ≥ {EXPOSED_THRESHOLD})")
    g = f_assets.groupby("Data Class").agg(
        Assets=("Asset", "count"),
        Avg_Risk=("Exposure Risk", "mean"),
    )
    exp = f_assets[f_assets["Exposure Risk"] >= EXPOSED_THRESHOLD].groupby("Data Class").agg(
        Exposed_Assets=("Asset", "count"),
        Exposed_TB=("Volume (TB)", "sum"),
    )
    cls = g.join(exp).fillna(0).reindex([c for c in DATA_CLASSES if c in g.index]).reset_index()
    cls["Avg_Risk"] = cls["Avg_Risk"].round(1)

    fig3 = make_subplots(specs=[[{"secondary_y": True}]])
    fig3.add_bar(x=cls["Data Class"], y=cls["Exposed_Assets"], name="Exposed assets",
                 marker_color="#d13438", customdata=cls["Exposed_TB"],
                 hovertemplate="%{x}<br>Exposed assets: %{y}<br>Exposed volume: %{customdata} TB<extra></extra>",
                 secondary_y=False)
    fig3.add_trace(go.Scatter(x=cls["Data Class"], y=cls["Avg_Risk"], name="Avg exposure risk",
                              mode="lines+markers", line=dict(color="#1f6fb2", width=3)),
                   secondary_y=True)
    fig3.update_yaxes(title_text="Exposed assets", rangemode="tozero", dtick=1, secondary_y=False)
    fig3.update_yaxes(title_text="Avg exposure risk (0–100)", range=[0, 100], secondary_y=True)
    fig3.update_layout(height=380, margin=dict(l=10, r=10, t=10, b=10),
                       legend=dict(orientation="h", y=1.12))
    st.plotly_chart(fig3, alt="Bar and line chart of HNDL exposure by data class")
    st.caption(
        f"Bars count assets scoring ≥ {EXPOSED_THRESHOLD} (volume in TB on hover); the line is the average score for all "
        "assets in that class. This is derived from asset metadata only. It cannot show what was actually copied "
        "by an attacker, and the threshold is a policy choice, not a measured breaking point."
    )

    show = cls.rename(columns={"Avg_Risk": "Avg Exposure Risk", "Exposed_Assets": "Exposed Assets",
                                "Exposed_TB": "Exposed Volume (TB)"})
    show[["Assets", "Exposed Assets", "Exposed Volume (TB)"]] = (
        show[["Assets", "Exposed Assets", "Exposed Volume (TB)"]].astype(int)
    )
    st.dataframe(
        show.style.background_gradient(subset=["Avg Exposure Risk"], cmap="OrRd")
            .format({"Avg Exposure Risk": "{:.1f}"}),
        hide_index=True, height=35 * (len(show) + 1) + 3,
        alt="Table of HNDL exposure by data class",
    )
    st.caption(
        "Volumes are synthetic round numbers. The table cannot tell you how much of each class is actually "
        "protected by ML-KEM today, only how much is estimated to remain at risk."
    )

st.divider()

# ──────────────────────── Downgrade / protocol usage ──────────────────────────
st.subheader("⬇️ Downgrade Risk & Protocol Usage")
long = f_servers.melt(id_vars="Department", value_vars=ALGOS,
                      var_name="Algorithm", value_name="Servers")
fig2 = px.bar(
    long, x="Department", y="Servers", color="Algorithm", barmode="stack",
    color_discrete_map=ALGO_COLORS, category_orders={"Algorithm": ALGOS},
)
fig2.update_layout(height=380, margin=dict(l=10, r=10, t=10, b=10), yaxis_title="Active servers")
st.plotly_chart(fig2, alt="Stacked bar chart of algorithm usage per department")
st.caption(
    "Shows which key-exchange algorithm each server is configured to use, from synthetic inventory data. "
    "It cannot reveal which algorithm real clients actually negotiate, nor certificate or signature weaknesses."
)

t = f_servers.copy()
t["Legacy"]           = t[LEGACY].sum(axis=1)
t["Post-Quantum"]     = t[["ML-KEM-512", "ML-KEM-768"]].sum(axis=1)
t["Downgrade Exposure %"] = (
    t["Downgrade-Capable"] / (t["Legacy"] + t["Post-Quantum"]) * 100
).round(1)
t["Risk"] = pd.cut(t["Downgrade Exposure %"], [-1, 15, 25, 1000],
                   labels=["Low", "Medium", "High"]).astype(str)
st.dataframe(
    t[["Department", "Legacy", "Post-Quantum", "Downgrade-Capable",
       "Downgrade Exposure %", "Risk"]]
    .style.background_gradient(subset=["Downgrade Exposure %"], cmap="OrRd")
    .format({"Downgrade Exposure %": "{:.1f}"}),
    hide_index=True, height=35 * (len(t) + 1) + 3,
    alt="Table of downgrade exposure by department",
)
st.caption(
    "Downgrade-capable servers still accept RSA/ECC fallback, letting an attacker force a non-PQ handshake. "
    "The percentage estimates configuration exposure only; it cannot detect an active downgrade attack "
    "or a man-in-the-middle in progress."
)

st.divider()

# ═══════════════════════════════════════════════════════════════════════════════
#  NEW — ML-KEM Vulnerability Response & Visibility
# ═══════════════════════════════════════════════════════════════════════════════
st.subheader("🛡️ ML-KEM Vulnerability Response & Visibility")

# ── Fix summary ───────────────────────────────────────────────────────────────
st.markdown("#### Fix summary")
with st.container(border=True):
    fs1, fs2, fs3 = st.columns(3)
    with fs1:
        st.markdown("**:material/upgrade: Library upgrade**")
        st.markdown(
            "Upgraded from `liboqs-python==0.10.0` to `liboqs-python==0.12.0`. "
            "The new release replaces the vulnerable variable-time decapsulation "
            "path with a formally verified constant-time implementation, closing "
            "the timing side-channel."
        )
    with fs2:
        st.markdown("**:material/key: Long-term key rotation**")
        st.markdown(
            "All long-term ML-KEM key pairs generated or used while "
            "`0.10.0` was installed have been revoked and replaced. "
            "Key rotation completed across 100% of tracked endpoints. "
            "Session keys derived from rotated long-term keys were also "
            "invalidated and re-established."
        )
    with fs3:
        st.markdown("**:material/notifications_active: Automated CVE alerts**")
        st.markdown(
            "Automated dependency scanning (`pip-audit` + OSV) now runs on "
            "every CI build and nightly. Any new advisory against "
            "`liboqs-python` or its transitive dependencies triggers an "
            "immediate Slack alert and blocks the deployment pipeline until "
            "reviewed, so future bugs are caught before they reach production."
        )

st.markdown("#### Dashboard visibility — what this tool can and cannot show")

can_col, cannot_col = st.columns(2)

with can_col:
    with st.container(border=True):
        st.markdown("### ✅ What this dashboard CAN show")
        st.markdown(
            """
- **Installed library version** — the `liboqs-python` release currently
  declared in `requirements.txt` / the active environment.
- **Patch status** — whether the installed version is on the known-vulnerable
  list (`0.10.0`) or a confirmed patched release (`≥ 0.12.0`).
- **Key age** — the timestamp of the most recent long-term key rotation, so
  operators can verify keys were replaced after the patch was applied.
- **Key rotation completion** — the percentage of tracked endpoints that have
  received a fresh key pair post-patch, surfaced as a progress metric.
            """
        )

with cannot_col:
    with st.container(border=True):
        st.markdown("### ❌ What this dashboard CANNOT show")
        st.markdown(
            """
- **Live timing attacks on the network** — the dashboard reads configuration
  metadata only; it has no access to real-time network traffic or
  decapsulation latency measurements.
- **Secret key theft in real time** — there is no telemetry path from the
  cryptographic library to this dashboard; active exfiltration of key
  material is invisible here.
- **Unknown zero-day bugs before an advisory is released** — the patch-status
  indicator compares versions against a known CVE list. A vulnerability that
  has not yet been publicly disclosed will not appear as a risk.
            """
        )

st.caption(
    "Dashboard visibility limits above reflect the boundary between configuration-plane observability "
    "(what this tool measures) and data-plane security events (what a network monitor, HSM audit log, "
    "or EDR system would capture). Neither is a substitute for the other."
)
