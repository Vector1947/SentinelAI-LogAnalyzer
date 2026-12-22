import os
import tempfile
import pandas as pd
import streamlit as st

from parsers.ssh_parser import parse_ssh_logs
from analyzers.anomaly_detector import detect_brute_force
from analyzers.ai_advisor import analyze_threats_with_ai
from database.db_manager import init_db, save_alerts, get_all_alerts

# 1. Page Settings and Database Configuration
st.set_page_config(
    page_title="SentinelAI - Security Dashboard",
    page_icon="🛡️",
    layout="wide"
)
init_db()

# Main Control Panel Title
st.title("🛡️ SentinelAI - Log Analyzer Dashboard")
st.caption("Automated SSH Brute-Force Detection & Gemini AI Threat Intelligence")

# 2. Sidebar: Upload a log file and run a live scan
st.sidebar.header("🔍 Live Log Scanner")

uploaded_file = st.sidebar.file_uploader(
    "Upload SSH Auth Log (.log or .txt)",
    type=["log", "txt"]
)

threshold = st.sidebar.slider(
    "Failed Attempts Threshold",
    min_value=1,
    max_value=20,
    value=3
)

use_ai = st.sidebar.checkbox("Enable Gemini AI Analysis", value=True)

if st.sidebar.button("Analyze Uploaded Log"):
    if uploaded_file is None:
        st.sidebar.warning("Please upload a log file first.")
    else:
        # Temporarily save the uploaded file to disk so that parse_ssh_logs can read it via a file path
        with tempfile.NamedTemporaryFile(delete=False, suffix=".log") as tmp_file:
            tmp_file.write(uploaded_file.getvalue())
            tmp_path = tmp_file.name

        try:
            with st.spinner("Parsing logs and detecting anomalies..."):
                failed_attempts = parse_ssh_logs(tmp_path)
                suspicious_ips = detect_brute_force(failed_attempts, threshold=threshold)

            if not suspicious_ips:
                st.sidebar.info(f"No suspicious IPs found (Threshold: >= {threshold}).")
            else:
                ai_report = {}
                if use_ai:
                    with st.spinner("Requesting threat analysis from Gemini AI..."):
                        ai_report = analyze_threats_with_ai(suspicious_ips)

                saved_count = save_alerts(suspicious_ips, ai_report=ai_report)
                st.sidebar.success(f"Done! Saved {saved_count} new alert(s) to database.")
        finally:
            # Always delete the temporary file after completion to avoid leaving any traces on the device
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

# 3. Reading historical data from an SQLite database
alerts = get_all_alerts()

if not alerts:
    st.info("No alerts stored yet. Upload a log file from the left sidebar or run `python main.py`.")
    st.stop()

# Converting a list of dictionaries into a Pandas DataFrame
df = pd.DataFrame(alerts)
df["severity"] = df["severity"].fillna("Unknown")

# 4. KPI Metric Cards
st.subheader("📊 Security Overview")
col1, col2, col3, col4 = st.columns(4)

total_alerts = len(df)
unique_ips = df["ip_address"].nunique()
high_critical = int(df["severity"].isin(["High", "Critical"]).sum())
total_attempts = int(df["attempts"].sum())

col1.metric("Total Alerts", total_alerts)
col2.metric("Unique Attacker IPs", unique_ips)
col3.metric("High / Critical Threats", high_critical)
col4.metric("Total Failed Attempts", total_attempts)

st.divider()

# 5. Search and Filtering Filters
st.subheader("🔎 Filter Historical Alerts")
filter_col1, filter_col2 = st.columns(2)

severity_options = sorted(df["severity"].unique().tolist())
selected_severities = filter_col1.multiselect(
    "Filter by Severity",
    options=severity_options,
    default=severity_options
)

ip_search = filter_col2.text_input("Search by IP Address", placeholder="e.g., 45.33.22.11")

# Applying filters to the table
filtered_df = df[df["severity"].isin(selected_severities)]
if ip_search.strip():
    filtered_df = filtered_df[filtered_df["ip_address"].str.contains(ip_search.strip(), case=False)]

if filtered_df.empty:
    st.warning("No alerts match your current filters.")
    st.stop()

# 6. Visualizations
st.subheader("📈 Threat Analytics")
chart_col1, chart_col2 = st.columns(2)

with chart_col1:
    st.markdown("**Top Attacker IPs (by Failed Attempts)**")
    ip_chart_data = filtered_df.groupby("ip_address")["attempts"].sum()
    st.bar_chart(ip_chart_data)

with chart_col2:
    st.markdown("**Alerts Distribution by Severity**")
    severity_chart_data = filtered_df["severity"].value_counts()
    st.bar_chart(severity_chart_data)

st.divider()

# 7. Interactive Historical Records Table
st.subheader("📋 Historical Alerts Log")
display_columns = [
    "id", "detected_at", "ip_address", "attempts",
    "usernames", "attack_type", "severity"
]
st.dataframe(filtered_df[display_columns], hide_index=True)

st.divider()

# 8. AI Analysis Cards and Ready-to-Copy Firewall Commands
st.subheader("🤖 AI Threat Assessments & Firewall Actions")

for alert in filtered_df.to_dict("records"):
    header = (
        f"[{alert['severity']}] {alert['ip_address']} — "
        f"{alert['attack_type']} ({alert['attempts']} attempts | {alert['detected_at']})"
    )
    with st.expander(header):
        st.write(f"**Targeted Usernames:** `{alert['usernames']}`")
        st.write(f"**Log Timeframe:** `{alert['first_seen']}` → `{alert['last_seen']}`")
        st.write(f"**AI Analysis:** {alert['analysis']}")
        st.write("**Recommended Firewall Command (click top-right icon to copy):**")
        st.code(alert["recommended_command"], language="bash")