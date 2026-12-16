from pathlib import Path
from collections import Counter
import csv
import pandas as pd
import plotly.express as px
import streamlit as st

from detector.origin_analyzer import origins
from detector.dataset import profile
from detector.packet_analyzer import traffic
from detector.log_analyzer import authentication
from detector.intrusion_detector import DEFAULTS, detect
from database.db_manager import save, history, load
from utils.theme import apply_theme, style_figure, page_heading, sidebar_brand, COLORS
from utils.brand import TITLE, LOGO, report_csv
from utils.report_generator import csv_report, pdf_report, summary

st.set_page_config(page_title=TITLE, page_icon=str(LOGO), layout="wide")
apply_theme()
DATA = Path(__file__).parent / "data"
state = st.session_state
pages = ["Dashboard", "Traffic Analyzer", "Intrusion Alerts", "Log Analyzer",
         "Scan History", "Reports", "About", "Machine Learning", "Packet Origin"]
nav_icons = dict(zip(pages, ["dashboard", "monitoring", "notifications_active", "article",
                            "history", "summarize", "info", "neurology", "hub"]))
with st.sidebar:
    sidebar_brand()
    page = st.radio("Workspace", pages, label_visibility="collapsed",
                    format_func=lambda name: f":material/{nav_icons[name]}:  {name}")
    st.divider()
    with st.expander("Detection settings"):
        st.caption("Applied on the next analysis")
        config = {}
        for kind, (count, seconds) in DEFAULTS.items():
            st.write(kind)
            left, right = st.columns(2)
            config[kind] = (left.number_input("Count", 1, 50000, count, key=kind),
                            right.number_input("Seconds", 1, 86400, seconds, key=kind+"s"))
    st.toggle("Interface animations", value=True, key="ui_motion",
              help="Turn off entrance effects, hover movement and chart transitions.")
    demo = st.button("Run & save demo", width="stretch")


def analyze(label, packet_input=None, log_input=None, persist=True):
    source = packet_input[0] if packet_input else "Authentication log"
    dataset = None
    if packet_input and packet_input[0].lower().endswith(".csv"):
        dataset = profile(packet_input[1])
        if dataset:
            filename = packet_input[0].lower()
            if dataset[0]["format"] == "UNSW-NB15":
                for split in ("training","testing"):
                    if split in filename:
                        dataset[0]["format"] += " / " + split.title()
                        break
            packet_input = None
    packets, bad = traffic(*packet_input) if packet_input else ([], 0)
    logs, skipped = authentication(log_input) if log_input is not None else ([], 0)
    alerts, flagged = detect(packets, logs, config)
    metrics = {"Total packets": len(packets), "Normal packets": len(packets)-len(flagged),
               "Auth records": len(logs), "Skipped": bad+skipped}
    timeline = Counter(p["timestamp"].floor("s").isoformat() for p in packets)
    meta = dict(metrics=metrics, protocols=dict(Counter(p["protocol"] for p in packets)),
                timeline=dict(sorted(timeline.items())), settings=config)
    if dataset:
        info, preview = dataset
        metrics.pop("Total packets")
        metrics.pop("Normal packets")
        metrics.update(info.pop("metrics"))
        meta.update(info)
        label = meta["format"] + (" + SSH" if logs else "")
    if packets:
        meta["origin"] = origins(packets, alerts, flagged)
    meta["source"] = source
    number = save(label, meta, alerts) if persist else None
    state.latest_report_source = "Traffic scan"
    state.active = (f"Scan #{number} · {label}" if number else "Demo preview", meta, alerts)
    state.rows = (preview if dataset else [dict(p, matched=i in flagged) for i,p in enumerate(packets[:500])]), logs[:500]


if demo or "active" not in state:
    analyze("Synthetic demo", ("sample.csv", (DATA/"sample_traffic.csv").read_bytes()),
            (DATA/"sample_auth.log").read_bytes(), demo)

page_heading(page)
if page in (pages[1], pages[3], "Packet Origin"):
    is_log = page == pages[3]
    capture = None if is_log else st.file_uploader("Traffic · CSV, PCAP or PCAPNG", type=["csv","pcap","pcapng"])
    log = st.file_uploader("SSH authentication log" + ("" if is_log else " (optional)"), type=["log","txt"])
    st.caption("100 MB per file. Upload a UNSW-NB15 or KDD/NSL-KDD split, a packet CSV, or a capture. Other CSVs open in overview mode.")
    if st.button("Analyze & save", type="primary", disabled=(log is None if is_log else capture is None)):
        try:
            with st.spinner("Reading records and saving results..."):
                analyze("Authentication" if is_log else "Combined" if log else "Traffic",
                    (capture.name, capture.getvalue()) if capture else None,
                    log.getvalue() if log else None)
        except (ValueError, csv.Error, OverflowError) as exc:
            st.error(f"Input rejected. Previous results retained. {str(exc)[:160]}")
            st.stop()

if page == "Packet Origin" and st.button("Analyze sample capture"):
    analyze("Synthetic capture demo", ("sample_packets.pcap",(DATA/"sample_packets.pcap").read_bytes()))

if page == pages[4]:
    options = {i:f"#{i}   {stamp}   ·   {label}" for i,stamp,label in history()}
    if options:
        selected = st.selectbox("Saved scans (UTC)", options, format_func=options.get)
        if st.button("Open scan"):
            state.latest_report_source = "Traffic scan"
            state.active = (options[selected], *load(selected))
            state.rows = [], []
    else:
        st.info("Run and save a demo or analyze an upload to start your history.")

label, meta, alerts = state.active
totals = summary(meta, alerts)
st.caption(f"ACTIVE   /   {label}    •    UTC    •    {totals['Skipped']} skipped records")
st.sidebar.caption(f"{label}  ·  {len(alerts)} rule alerts  ·  {meta['metrics'].get('Suspicious labeled flows',0):,} suspicious labeled flows")
st.sidebar.caption("Educational prototype. Rule matches require review.")
colors = COLORS


def chart(fig):
    fig.update_layout(height=265, margin=dict(l=8,r=8,t=10,b=8), colorway=colors,
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
    style_figure(fig)
    st.plotly_chart(fig, width="stretch", theme=None, config={"displayModeBar":"hover","displaylogo":False,"responsive":True})


def table(records):
    if records:
        st.dataframe(pd.DataFrame(records)[["timestamp","severity","attack_type","src_ip","evidence",
                                             "rule","recommendation","confidence","id"]], hide_index=True, width="stretch")
    else:
        st.info("No matching alerts.")


if page == "Packet Origin":
    from utils.origin_page import render
    render(meta, alerts)
    st.stop()

if page == "Machine Learning":
    from utils.ml_page import render
    render()
    st.stop()

if "format" in meta:
    st.info("Suspicious flows below are identified by the dataset's supplied labels. Packet detection rules need source IPs and packet timestamps, which these flow datasets do not contain.")
    if page in (pages[0],pages[1],pages[2],pages[4],pages[5]):
        suspicious = meta.get("suspicious_preview", [])
        st.subheader("Suspicious network flows")
        total = meta["metrics"].get("Suspicious labeled flows",0)
        st.caption(f"Showing the first {len(suspicious):,} of {total:,} suspicious labeled flows, in original file order.")
        if suspicious:
            frame = pd.DataFrame(suspicious)
            preferred = ["CSV row","Evidence source","id","attack_cat","label","proto","service","state","dur","spkts","dpkts","sbytes","dbytes","rate"]
            frame = frame[[c for c in preferred if c in frame] + [c for c in frame if c not in preferred]]
            st.dataframe(frame, hide_index=True, width="stretch")
            st.download_button("Export first 100 suspicious flows", report_csv(frame, "Suspicious flows"),
                               "NetShield_suspicious_flows.csv", "text/csv")
        elif "Suspicious labeled flows" in meta["metrics"]:
            st.info("No suspicious labels were found in this CSV.")
        else:
            st.info("Re-upload older dataset scans to populate this view. CSVs need an attack category or label column to identify suspicious rows.")
    if page in (pages[0],pages[1],pages[4],pages[5]):
        keys = [key for key in ("CSV rows","Columns","Normal flows","Attack-labeled flows") if key in totals]
        for col,key in zip(st.columns(len(keys)),keys):
            col.metric(key, f"{totals[key]:,}")
        if "Flow packets" in totals:
            st.caption(f"{totals['Flow packets']:,} packets reported by the flows (source + destination)")
        for col,key,title in zip(st.columns(2),["protocols","categories"],["Protocols","Dataset labels"]):
            counts = dict(list(meta[key].items())[:15])
            if counts:
                with col.container(border=True):
                    st.subheader(title)
                    chart(px.bar(x=list(counts.values()),y=list(counts),orientation="h",template="plotly_dark",
                                 labels={"x":"Rows","y":""},text_auto=True).update_yaxes(autorange="reversed",type="category"))
                    st.caption("Up to 15 most frequent values")
        if page == pages[0] and alerts:
            table(alerts[::-1][:10])

if page == pages[0] and "format" not in meta:
    for col,key in zip(st.columns(4), ["Total packets","Normal packets","Suspicious events","Critical"]):
        col.metric("Critical alerts" if key=="Critical" else key, f"{totals[key]:,}")
    st.caption("Normal = outside matching packet windows. Suspicious events count alerts, including authentication and correlation.")
    a,b = st.columns(2)
    with a.container(border=True):
        st.subheader("Protocol distribution")
        counts = meta["protocols"]
        if counts:
            chart(px.pie(names=list(counts), values=list(counts.values()), hole=.66, template="plotly_dark"))
        else:
            st.caption("No packet data.")
    with b.container(border=True):
        st.subheader("Attack distribution")
        counts = Counter(a["attack_type"] for a in alerts)
        if counts:
            chart(px.bar(x=list(counts.values()),y=list(counts),orientation="h",template="plotly_dark",
                         labels={"x":"Alerts","y":""},text_auto=True).update_xaxes(dtick=1 if max(counts.values())<8 else None))
        else:
            st.caption("No detections.")
    if meta["timeline"]:
        with st.container(border=True):
            st.subheader("Traffic timeline")
            controls = st.columns(2)
            interval = controls[0].selectbox("Time grouping", ["1 second","10 seconds","1 minute"], key="timeline_bin")
            kind = controls[1].radio("Chart style", ["Area","Bars"], horizontal=True, key="timeline_style")
            frequency = {"1 second":"s","10 seconds":"10s","1 minute":"min"}[interval]
            times = pd.to_datetime(list(meta["timeline"]),utc=True).floor(frequency)
            timeline = pd.Series(list(meta["timeline"].values()),index=times).groupby(level=0).sum()
            plot = px.area if kind=="Area" else px.bar
            chart(plot(x=timeline.index,y=timeline.values,labels={"x":"Time (UTC)","y":f"Packets / {interval}"}))
            st.caption("Hover for counts, drag to zoom, or double-click to reset the view. Use the chart toolbar to download an image.")
    st.subheader("Recent alerts")
    limit = st.select_slider("Recent alerts to show", options=[5,10,25,50,100], value=10)
    table(alerts[::-1][:limit])
elif page == pages[2]:
    st.subheader("Detection rule alerts")
    subset = alerts[::-1]
    for field in ("severity","attack_type","src_ip"):
        chosen = st.multiselect(field.replace("_"," ").title(), sorted({a[field] for a in alerts}))
        if chosen:
            subset = [a for a in subset if a[field] in chosen]
    table(subset)
    if subset:
        st.download_button("Export filtered CSV", report_csv(pd.DataFrame(subset), "Alerts"), "NetShield_alerts.csv","text/csv")
elif page == pages[5]:
    from utils.reports_page import render
    render(label,meta,alerts)
elif page == pages[6]:
    st.subheader(TITLE)
    st.write("Offline M.Tech Information Security prototype. Rule matches indicate suspicious activity and cannot confirm attacks. This application is unsuitable for production monitoring.")
    st.write("Analyze synthetic data with Run & save demo. Use Traffic Analyzer to correlate a capture with SSH logs. History stores aggregated traffic and alert details locally.")
    st.subheader("Active detection settings")
    st.dataframe(pd.DataFrame([(k,*v) for k,v in meta["settings"].items()], columns=["Rule","Threshold","Window (seconds)"]), hide_index=True,width="stretch")
elif page != pages[0]:
    with st.expander("Scan summary", expanded=True):
        st.dataframe(pd.DataFrame(totals.items(), columns=["Measure", "Value"]).astype(str), hide_index=True, width="stretch")
    if page != pages[4]:
        rows = state.rows[int(is_log)]
        if rows:
            st.caption(f"Preview of the first {len(rows):,} records. Totals use the entire input.")
            st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
        else:
            st.caption("No raw records for this view. History retains summaries and alerts only.")
    table(alerts[::-1][:10])
