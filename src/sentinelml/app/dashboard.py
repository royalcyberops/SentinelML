"""SentinelML investigation dashboard. Run with streamlit run."""

import os
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

import pandas as pd
import plotly.express as px
import streamlit as st

from sentinelml.cli import analyze, demo
from sentinelml.detection.rules import settings
from sentinelml.storage.sqlite import load

st.set_page_config(page_title="SentinelML · Alert desk", layout="wide")
st.title("SentinelML")
st.caption("Alert desk · Synthetic SSH and HTTP telemetry · UTC")
config = settings()
if "workspace" not in st.session_state:
    st.session_state.workspace = TemporaryDirectory(prefix="sentinelml-")
    root = Path(st.session_state.workspace.name)
    seed = Path(os.getenv("SENTINELML_STATE", ".sentinelml"))
    if all(
        (seed / name).exists() for name in ("alerts.sqlite", "baseline.csv", "demo")
    ):
        for name in ("alerts.sqlite", "baseline.csv"):
            shutil.copyfile(seed / name, root / name)
        shutil.copytree(seed / "demo", root / "demo")
    else:
        demo(root, config)
root = Path(st.session_state.workspace.name)
with st.sidebar:
    st.header("Evidence")
    sample = st.selectbox("Demo log", ["auth.log", "access.log"])
    uploaded = st.file_uploader("Upload a synthetic log", type=["log", "txt"])
    if st.button("Analyze log"):
        path = root / "demo" / sample
        if uploaded:
            path = root / "upload.log"
            path.write_bytes(uploaded.getvalue())
        analyze([path], root, config)
    if st.button("Run demo attack", type="primary"):
        demo(root, config)
rows = pd.DataFrame(load(root / "alerts.sqlite"))
if rows.empty:
    st.info("No alerts in this investigation.")
    st.stop()
rows["window"] = pd.to_datetime(rows.window, utc=True)
with st.sidebar:
    st.header("Filter alerts")
    for field, title in [
        ("severity", "Severity"),
        ("technique", "Technique"),
        ("src_ip", "Source IP"),
    ]:
        selected = st.multiselect(title, sorted(rows[field].unique()))
        if selected:
            rows = rows[rows[field].isin(selected)]
    if not rows.empty:
        start, end = (
            rows.window.min().to_pydatetime(),
            rows.window.max().to_pydatetime(),
        )
        if start < end:
            bounds = st.slider(
                "Time range (UTC)", min_value=start, max_value=end, value=(start, end)
            )
            rows = rows[rows.window.between(*bounds)]
if rows.empty:
    st.info("No alerts match these filters.")
    st.stop()
a, b, c = st.columns(3)
a.metric("Alerts", len(rows))
b.metric("Source IPs", rows.src_ip.nunique())
c.metric("High or critical", int(rows.severity.isin(["high", "critical"]).sum()))
timeline = (
    rows.groupby([rows.window.dt.floor("D"), "severity"])
    .size()
    .reset_index(name="Alerts")
)
st.plotly_chart(
    px.bar(
        timeline, x="window", y="Alerts", color="severity", title="Daily alert volume"
    )
)
left, right = st.columns(2)
top = (
    rows.src_ip.value_counts()
    .head(8)
    .rename_axis("Source IP")
    .reset_index(name="Alerts")
)
left.plotly_chart(
    px.bar(
        top, x="Alerts", y="Source IP", orientation="h", title="Most alerted sources"
    )
)
heat = pd.crosstab(rows.technique, rows.severity).reindex(
    columns=["low", "med", "high", "critical"], fill_value=0
)
right.plotly_chart(
    px.imshow(
        heat, text_auto=True, aspect="auto", title="ATT&CK techniques by severity"
    )
)
st.subheader("Alerts")
st.dataframe(
    rows[["window", "severity", "src_ip", "kind", "technique"]], hide_index=True
)
choice = st.selectbox(
    "Inspect an alert",
    rows.index,
    format_func=lambda i: (
        f"{rows.at[i, 'window']} · {rows.at[i, 'src_ip']} · {rows.at[i, 'kind']}"
    ),
)
item = rows.loc[choice]
st.write(item.reason)
st.markdown(f"[{item.technique} · {item.technique_name}]({item.link}) · {item.tactic}")
st.json(item.features)
with st.expander("Raw window evidence"):
    st.code("\n".join(item.raw), language="text")
