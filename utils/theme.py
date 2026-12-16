"""Shared dark appearance for Streamlit controls and Plotly figures."""
from base64 import b64encode
from html import escape
from .brand import LOGO, TAGLINE, DASHBOARD, SUBTITLE
import plotly.graph_objects as go
import plotly.io as pio
import streamlit as st

COLORS = ['#25dfff', '#297aff', '#ffba70', '#f27690', '#b797ff']


def apply_theme():
    pio.templates['netshield_dark'] = go.layout.Template(
        layout=dict(template='plotly_dark', paper_bgcolor='#09152a', plot_bgcolor='#09152a',
                    font=dict(color='#e2eaf5',family='Segoe UI, Arial, sans-serif'), colorway=COLORS,
                    xaxis=dict(gridcolor='#1b2e4b', zerolinecolor='#1b2e4b'),
                    yaxis=dict(gridcolor='#1b2e4b', zerolinecolor='#1b2e4b')))
    pio.templates.default = 'netshield_dark'
    st.markdown('''<style>
    :root {color-scheme:dark;}
    .stApp {background:#040813;color:#e2eaf5;}
    [data-testid="stAppViewContainer"] {
        background:radial-gradient(ellipse at 80% 0%,#0d2450 0,transparent 48%),#040813;
    }
    [data-testid="stHeader"] {background:rgba(4,8,19,.96);border-bottom:1px solid #202c3d;}
    [data-testid="stSidebar"] {background:#070f20;border-right:1px solid #243146;}
    [data-testid="stSidebar"] h1 {color:#25dfff;}
    .block-container {padding-top:4.5rem;max-width:1500px;padding-bottom:3rem;}
    h1,h2,h3 {color:#f1f5fc;letter-spacing:-.035em;}
    [data-testid="stCaptionContainer"] {color:#a1b0c5;}
    [data-testid="stMetric"] {
        background:linear-gradient(125deg,#102853,#09152a);
        border:1px solid #2b3c51;border-top:2px solid #25dfff;
        border-radius:14px;padding:18px;box-shadow:0 6px 20px #0002;
    }
    [data-testid="stMetricValue"] {color:#e9f8ff;font-weight:650;}
    [data-testid="stMetricLabel"] {color:#b8c9dd;}
    [data-testid="stVerticalBlockBorderWrapper"] > div {
        border-color:#26354a!important;border-radius:14px;
    }
    [data-testid="stExpander"] {background:#09152a;border-radius:12px;}
    [data-testid="stExpander"] details {border-color:#2b3c51;}
    [data-testid="stFileUploaderDropzone"] {
        background:#0c1930;border:1px dashed #49637d;border-radius:12px;
    }
    [data-testid="stFileUploaderDropzone"]:hover {border-color:#25dfff;}
    [data-baseweb="select"] > div,
    [data-baseweb="input"], [data-baseweb="textarea"] {
        background:#0c1930!important;color:#e2eaf5!important;border-color:#34465e!important;
    }
    [data-baseweb="popover"] {color-scheme:dark;}
    [data-testid="stDataFrame"] {border:1px solid #2b3c51;border-radius:10px;overflow:hidden;}
    .stButton button,.stDownloadButton button {
        border-radius:9px;border:1px solid #3a5068;background:#162538;color:#e6edf7;
        min-height:2.7rem;transition:border-color .15s,background .15s;
    }
    .stButton button:hover,.stDownloadButton button:hover {
        border-color:#25dfff;background:#102f56;color:#7eefff;
    }
    .stButton button[kind="primary"] {background:#25dfff;color:#031127;border-color:#25dfff;font-weight:650;}
    .stButton button:disabled {opacity:.45;}
    button:focus-visible,a:focus-visible {outline:2px solid #7eefff;outline-offset:3px;}
    [data-testid="stAlert"] {border-radius:10px;}
    hr {border-color:#26354a;}
    a {color:#59e8ff;}
    @media(max-width:768px) {.block-container {padding-left:1rem;padding-right:1rem;}}
    /* Short entrance effects and deliberate hover feedback. */
    @keyframes ids-enter {
        from {opacity:0;transform:translateY(8px);}
        to {opacity:1;transform:translateY(0);}
    }
    @keyframes ids-status {
        0%,100% {box-shadow:0 0 0 0 #25dfff00;}
        40% {box-shadow:0 0 0 5px #25dfff22;}
    }
    [data-testid="stMetric"], [data-testid="stPlotlyChart"], .ids-page-heading {
        animation:ids-enter .42s ease-out backwards;
    }
    [data-testid="stHorizontalBlock"] > [data-testid="stColumn"]:nth-child(2) [data-testid="stMetric"] {animation-delay:.06s;}
    [data-testid="stHorizontalBlock"] > [data-testid="stColumn"]:nth-child(3) [data-testid="stMetric"] {animation-delay:.12s;}
    [data-testid="stHorizontalBlock"] > [data-testid="stColumn"]:nth-child(4) [data-testid="stMetric"] {animation-delay:.18s;}
    [data-testid="stMetric"], [data-testid="stDataFrame"],
    [data-testid="stFileUploaderDropzone"], [data-testid="stExpander"] {
        transition:border-color .2s ease,box-shadow .2s ease,transform .2s ease;
    }
    [data-testid="stMetric"]:hover {border-color:#2483ff;box-shadow:0 9px 25px #0004;transform:translateY(-3px);}
    [data-testid="stDataFrame"]:hover {border-color:#41697b;}
    [data-testid="stFileUploaderDropzone"]:hover {box-shadow:0 0 0 3px #25dfff0d;}
    .stButton button,.stDownloadButton button {
        transition:transform .18s ease,background .18s ease,border-color .18s ease,box-shadow .18s ease;
    }
    .stButton button:hover:not(:disabled),.stDownloadButton button:hover:not(:disabled) {
        transform:translateY(-2px);box-shadow:0 5px 16px #0003;
    }
    .stButton button:active:not(:disabled),.stDownloadButton button:active:not(:disabled) {transform:translateY(0);}
    [data-testid="stSidebar"] [role="radiogroup"] label {
        padding:.5rem .7rem;border-radius:8px;border:1px solid transparent;
        transition:background .18s ease,border-color .18s ease;
    }
    [data-testid="stSidebar"] [role="radiogroup"] label:hover {background:#16283a;}
    [data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) {
        background:#102e60;border-color:#245ca3;
    }
    .ids-page-heading {display:flex;justify-content:space-between;align-items:center;gap:1rem;margin-bottom:1.2rem;flex-wrap:wrap;}
    .ids-page-heading h1 {margin:0;padding:.4rem 0;}
    .ids-status {display:flex;align-items:center;gap:.5rem;color:#95ebff;font-size:.72rem;letter-spacing:.08em;
        background:#082040;border:1px solid #16467a;border-radius:99px;padding:.5rem .8rem;}
    .ids-status-dot {width:7px;height:7px;border-radius:50%;background:#25dfff;animation:ids-status 1.6s ease 2;}
    .stApp, .stApp h1, .stApp h2, .stApp h3, .stApp button {
        font-family:"Segoe UI",system-ui,sans-serif;
    }
    .ns-brand {display:flex;align-items:center;gap:11px;padding:0 0 20px;border-bottom:1px solid #1b3050}
    .ns-brand img {width:45px;height:45px;filter:drop-shadow(0 0 12px #1387ff42)}
    .ns-name {font-size:1.14rem;font-weight:800;letter-spacing:.09em;color:white;line-height:1.45}
    .ns-name span {color:#47e6ff}
    .ns-line {font-size:.78rem;font-weight:500;color:#acc5e7}
    .ns-section {font:600 .69rem "Segoe UI",sans-serif;color:#81a4d5;letter-spacing:.14em;margin-top:20px}
    [data-testid="stSidebar"] [role="radiogroup"] {gap:3px;width:100%}
    [data-testid="stSidebar"] [role="radiogroup"] label {width:100%;padding:.44rem .68rem}
    [data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) {
        box-shadow:inset 3px 0 #22deff;background:linear-gradient(95deg,#133770,#0c203e);
    }
    [data-testid="stSidebar"] [role="radiogroup"] label {min-width:100%!important}
    [data-testid="stSidebar"] [role="radiogroup"] label > div:first-child {position:absolute;opacity:0;width:1px}
    [data-testid="stSidebar"] [role="radiogroup"] label:focus-within {outline:2px solid #25dfff}
    [data-testid="stSidebar"] [role="radiogroup"] label p {display:flex;align-items:center;gap:10px}
    [data-testid="stSidebar"] [role="radiogroup"] [data-testid="stIconMaterial"] {color:#73caff}
    [data-testid="stCaptionContainer"] p {color:#9fb4d2}
    .ids-page-heading {position:relative;isolation:isolate;padding:22px 26px;
        border:1px solid #1b3865;border-radius:16px;overflow:hidden;margin-bottom:.25rem;
        background:linear-gradient(106deg,#09152a 20%,#0d2550 95%)}
    .ids-page-heading::before {content:"";position:absolute;inset:0;z-index:-1;opacity:.38;
        background:radial-gradient(circle,#538cfc 1px,transparent 1.2px) 0 0/17px 17px;
        mask-image:linear-gradient(90deg,transparent 45%,black)}
    .ids-page-heading h1 {font-size:clamp(1.55rem,2.6vw,2.35rem);line-height:1.2;font-weight:700}
    .ns-context {color:#4ce5ff;font-size:.7rem;letter-spacing:.14em;font-weight:700}
    .ns-sub {color:#b6cbe8;font-size:.95rem;line-height:1.45}
    .ids-status {font-weight:600;background:#06162e}
    [data-testid="stMetric"] {border-top:1px solid #274675;border-left:3px solid #2082ff;
        background:linear-gradient(125deg,#0d2042,#081327);font-variant-numeric:tabular-nums}
    [data-testid="stMetricValue"] {letter-spacing:-.04em}
    [data-testid="stColumn"]:nth-child(2) [data-testid="stMetric"] {border-left-color:#21dfff}
    [data-testid="stColumn"]:nth-child(3) [data-testid="stMetric"] {border-left-color:#ffba70}
    [data-testid="stColumn"]:nth-child(4) [data-testid="stMetric"] {border-left-color:#f27690}
    [data-testid="stPlotlyChart"] {border-radius:10px;overflow:hidden}
    .stButton button[kind="primary"] {background:linear-gradient(110deg,#0754d7,#0866ed);border-color:#3283ff;color:white}
    .stButton button[kind="primary"]:hover {background:#145ce6;color:white}
    @media(max-width:768px){.ids-page-heading{padding:16px;gap:12px}.ns-sub{font-size:.85rem}}
    @media(prefers-reduced-motion:reduce) {
        *,*::before,*::after {animation:none!important;transition:none!important;scroll-behavior:auto!important;}
        [data-testid="stMetric"]:hover,.stButton button:hover,.stDownloadButton button:hover {transform:none!important;}
    }
    </style>''',unsafe_allow_html=True)
    if not st.session_state.get('ui_motion',True):
        st.markdown('''<style>
        *,*::before,*::after {animation:none!important;transition:none!important;}
        [data-testid="stMetric"]:hover,.stButton button:hover,.stDownloadButton button:hover {transform:none!important;}
        </style>''',unsafe_allow_html=True)


def sidebar_brand():
    logo = b64encode(LOGO.read_bytes()).decode("ascii")
    st.markdown(f'''<div class="ns-brand"><img src="data:image/png;base64,{logo}" alt="">
    <div><div class="ns-name">NET<span>SHIELD</span></div><div class="ns-line">{TAGLINE}</div></div></div>
    <div class="ns-section">WORKSPACE</div>''', unsafe_allow_html=True)


def page_heading(title):
    dashboard = title == "Dashboard"
    heading = DASHBOARD if dashboard else title
    subtitle = f'<div class="ns-sub">{SUBTITLE}</div>' if dashboard else ''
    st.markdown(f'''<div class="ids-page-heading"><div>
    <div class="ns-context">NETSHIELD &nbsp; / &nbsp; {"OVERVIEW" if dashboard else "WORKSPACE"}</div>
    <h1>{escape(heading)}</h1>{subtitle}</div>
    <span class="ids-status"><span class="ids-status-dot"></span>OFFLINE ANALYSIS</span></div>''',unsafe_allow_html=True)


def style_figure(figure):
    figure.update_layout(template='netshield_dark',paper_bgcolor='#09152a',plot_bgcolor='#09152a',
                         font=dict(color='#e2eaf5',family='Segoe UI, Arial, sans-serif'),colorway=COLORS,
                         legend=dict(bgcolor='rgba(0,0,0,0)'),
                         transition=dict(duration=300 if st.session_state.get('ui_motion',True) else 0))
    figure.update_traces(marker_color=COLORS[1], selector=dict(type="bar"))
    figure.update_traces(line_color=COLORS[0], selector=dict(type="scatter"))
    figure.update_xaxes(gridcolor='#1b2e4b',zerolinecolor='#1b2e4b',automargin=True)
    figure.update_yaxes(gridcolor='#1b2e4b',zerolinecolor='#1b2e4b',automargin=True)
    return figure
