"""Step 5: dashboard. Run with: streamlit run app.py"""
import json, os
import pandas as pd
import streamlit as st
import config

st.set_page_config(page_title="AP Log Investigation", layout="wide")
st.title("AP Log Investigation")
win = pd.read_csv(f"{config.OUT_DIR}/windows.csv", parse_dates=["start"])
inc = pd.read_csv(f"{config.OUT_DIR}/incidents.csv", parse_dates=["start", "end"])

a, b, c = st.columns(3)
a.metric("Devices", win["device"].nunique())
b.metric("Unusual windows", int(win["anomaly"].sum()))
c.metric("Incidents", len(inc))

st.subheader("Error and warning lines over time")
st.line_chart(win.pivot_table(index="start", columns="device", values="bad", aggfunc="sum"))

st.subheader("Incidents")
st.dataframe(inc)

path = f"{config.OUT_DIR}/reports.json"
if os.path.exists(path):
    with open(path, encoding="utf-8") as f:
        for r in json.load(f):
            with st.expander(f"Incident {r['incident']} ({r['model']})"):
                st.markdown(r["report"])
                st.code(r["evidence"])
