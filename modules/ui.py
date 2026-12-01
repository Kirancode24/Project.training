"""Look & feel for NetGuard: CSS, cards, badges and chart styling."""
import html

import plotly.graph_objects as go
import streamlit as st

COLORS = {"cyan": "#38bdf8", "green": "#34d399", "amber": "#fbbf24", "red": "#f87171",
          "violet": "#a78bfa", "pink": "#f472b6", "slate": "#94a3b8"}
PALETTE = [COLORS["cyan"], COLORS["violet"], COLORS["green"], COLORS["amber"],
           COLORS["pink"], COLORS["red"], "#2dd4bf", "#fb923c"]
SEV_COLOR = {"High": COLORS["red"], "Medium": COLORS["amber"], "Low": COLORS["cyan"]}

CSS = """
<style>
#MainMenu, footer {visibility: hidden;}
.block-container {padding-top: 3.6rem; padding-bottom: 3rem; max-width: 1400px;}
.stApp {background: radial-gradient(1200px 600px at 85% -10%, #12315a55 0%, transparent 60%), #0b1120;}
[data-testid="stSidebar"] {background: linear-gradient(180deg,#0f1a30 0%,#0b1120 100%);
    border-right: 1px solid #1e2b45;}
h1,h2,h3 {letter-spacing: -0.01em;}

.ng-hero {background: linear-gradient(120deg,#0ea5e922,#6366f122 55%,#a78bfa1a);
    border: 1px solid #25406a; border-radius: 18px; padding: 22px 26px; margin-bottom: 18px;}
.ng-hero h1 {margin: 0; font-size: 1.9rem; padding: 0;}
.ng-hero p {margin: 4px 0 0 0; color: #9fb3d1; font-size: .98rem;}

.ng-card {color:#e2e8f0; background: linear-gradient(160deg,#16233b 0%,#111b2e 100%); border: 1px solid #22344f;
    border-radius: 16px; padding: 16px 18px; margin-bottom: 12px; position: relative; overflow: hidden;
    transition: transform .15s ease, border-color .15s ease;}
.ng-card:hover {transform: translateY(-2px); border-color: #38bdf8aa;}
.ng-card:before {content:""; position:absolute; left:0; top:0; bottom:0; width:4px; background: var(--accent,#38bdf8);}
.ng-label {color:#8ea3c2; font-size:.78rem; text-transform:uppercase; letter-spacing:.07em;}
.ng-value {color:#f1f5f9; font-size:1.65rem; font-weight:700; margin-top:2px; line-height:1.2;}
.ng-sub {color:#7c90ad; font-size:.78rem; margin-top:2px;}
.ng-icon {position:absolute; right:14px; top:12px; font-size:1.5rem; opacity:.85;}

.ng-pill {display:inline-block; padding:3px 11px; border-radius:999px; font-size:.78rem; font-weight:600;
    border:1px solid; margin-right:6px;}
.ng-pill.ok {color:#34d399; background:#34d3991a; border-color:#34d39955;}
.ng-pill.warn {color:#fbbf24; background:#fbbf241a; border-color:#fbbf2455;}
.ng-pill.bad {color:#f87171; background:#f871711a; border-color:#f8717155;}
.ng-pill.info {color:#38bdf8; background:#38bdf81a; border-color:#38bdf855;}
.ng-dot {display:inline-block; width:8px; height:8px; border-radius:50%; background:currentColor;
    margin-right:6px; animation: ngpulse 1.6s infinite;}
@keyframes ngpulse {0%{opacity:1}50%{opacity:.3}100%{opacity:1}}

.ng-alert {color:#e2e8f0; border:1px solid #22344f; border-left:4px solid var(--c); background:#111b2e;
    border-radius:12px; padding:10px 14px; margin-bottom:8px;}
.ng-alert b {color:var(--c);}
.ng-alert .meta {color:#7c90ad; font-size:.78rem;}
.ng-alert .msg {color:#cbd5e1; font-size:.9rem; margin-top:2px;}

.ng-section {font-size:1.05rem; font-weight:700; color:#e2e8f0; margin:18px 0 8px 0;}
.ng-note {color:#7c90ad; font-size:.82rem;}

div.stButton > button, div.stDownloadButton > button {border-radius:10px; font-weight:600;
    border:1px solid #2b4a7a; transition: all .15s;}
div.stButton > button[kind="primary"] {background: linear-gradient(90deg,#0ea5e9,#6366f1); border:0; color:#fff;}
div.stButton > button:hover {border-color:#38bdf8; transform: translateY(-1px);}
button[data-baseweb="tab"] {font-weight:600;}
[data-testid="stDataFrame"] {border:1px solid #22344f; border-radius:12px; overflow:hidden;}
/* ---------- force a readable dark theme (works even if the browser/OS is in light mode) ---------- */
:root {color-scheme: dark;}
[data-testid="stHeader"] {background: rgba(11,17,32,0.85) !important;}
[data-testid="stHeader"] *, [data-testid="stToolbar"] * {color: #cbd5e1 !important;}
.stApp h1, .stApp h2, .stApp h3, .stApp h4 {color: #f1f5f9 !important;}
.stApp p, .stApp li, .stApp label, .stApp legend,
[data-testid="stWidgetLabel"] p, [data-testid="stCaptionContainer"] p,
[data-testid="stSidebar"] p, [data-testid="stSidebar"] label,
[data-testid="stSidebar"] [data-testid="stCaptionContainer"] {color: #e2e8f0 !important;}
.stApp [data-testid="stCaptionContainer"] p, .stApp small {color: #94a3b8 !important;}
.ng-hero h1 {color: #f8fafc !important;}
.ng-hero p {color: #a8bcd8 !important;}
[data-testid="stSidebar"] [data-testid="stSidebarHeader"] * {color: #e2e8f0 !important;}
[data-testid="stSidebar"] [role="radiogroup"] label p {color: #e2e8f0 !important;}
[data-testid="stSidebar"] hr, .stApp hr {border-color: #22344f !important;}

/* buttons */
div.stButton > button, div.stDownloadButton > button {background: #16233b !important; border-color: #2b4a7a !important;}
div.stButton > button p, div.stDownloadButton > button p {color: #e2e8f0 !important;}
div.stButton > button[kind="primary"] {background: linear-gradient(90deg,#0ea5e9,#6366f1) !important;}
div.stButton > button[kind="primary"] p {color: #ffffff !important;}
div.stButton > button:disabled {opacity: .45;}

/* file uploader */
[data-testid="stFileUploaderDropzone"] {background: #111b2e !important; border: 1px dashed #2b4a7a !important;}
[data-testid="stFileUploaderDropzone"] *, [data-testid="stFileUploader"] small {color: #cbd5e1 !important;}
[data-testid="stFileUploaderDropzone"] button {background: #16233b !important; border: 1px solid #2b4a7a !important;}
[data-testid="stFileUploaderFile"] * {color: #e2e8f0 !important;}

/* inputs, dropdowns */
[data-baseweb="select"] > div, [data-baseweb="input"] > div, textarea, input {
    background-color: #111b2e !important; color: #e2e8f0 !important; border-color: #2b4a7a !important;}
[data-baseweb="select"] *, [data-baseweb="tag"] * {color: #e2e8f0 !important;}
[data-baseweb="popover"] [role="listbox"], [data-baseweb="popover"] ul, [data-baseweb="menu"] {background: #111b2e !important;}
[data-baseweb="popover"] li, [data-baseweb="popover"] li * {color: #e2e8f0 !important; background: transparent !important;}
[data-baseweb="popover"] li:hover {background: #1e2b45 !important;}

/* tabs */
button[data-baseweb="tab"] p {color: #9fb3d1 !important;}
button[data-baseweb="tab"][aria-selected="true"] p {color: #38bdf8 !important;}
[data-baseweb="tab-border"] {background-color: #22344f !important;}

/* info / success / warning / error boxes */
[data-testid="stAlert"], [data-testid="stAlertContainer"] {border-radius: 12px !important;}
[data-testid="stAlertContainer"] {background: #111b2e !important; border: 1px solid #25406a !important;}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentInfo"]) {background: rgba(56,189,248,.12) !important; border-color: #38bdf877 !important;}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentSuccess"]) {background: rgba(52,211,153,.12) !important; border-color: #34d39977 !important;}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentWarning"]) {background: rgba(251,191,36,.12) !important; border-color: #fbbf2477 !important;}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentError"]) {background: rgba(248,113,113,.12) !important; border-color: #f8717177 !important;}
[data-testid="stAlert"] p, [data-testid="stAlert"] li, [data-testid="stAlert"] span, [data-testid="stAlert"] div {color: #e8f0fb !important;}

/* expander, code, slider values */
[data-testid="stExpander"] {background: #111b2e !important; border: 1px solid #22344f !important; border-radius: 12px;}
[data-testid="stExpander"] summary, [data-testid="stExpander"] summary * {color: #e2e8f0 !important;}
[data-testid="stCode"], pre, code {background: #0e1627 !important; color: #cbd5e1 !important;}
[data-testid="stSlider"] [data-testid="stTickBarMin"], [data-testid="stSlider"] [data-testid="stTickBarMax"],
[data-testid="stSliderThumbValue"] {color: #94a3b8 !important;}
[data-testid="stSlider"] [role="slider"] {background-color: #38bdf8 !important;}
[data-testid="stToggle"] label p {color: #e2e8f0 !important;}
</style>
"""


def inject_css():
    st.markdown(CSS, unsafe_allow_html=True)


def hero(title, subtitle):
    st.markdown(f'<div class="ng-hero"><h1>{html.escape(title)}</h1>'
                f'<p>{html.escape(subtitle)}</p></div>', unsafe_allow_html=True)


def section(text):
    st.markdown(f'<div class="ng-section">{html.escape(text)}</div>', unsafe_allow_html=True)


def kpi(label, value, icon="", accent="#38bdf8", sub=""):
    sub_html = f'<div class="ng-sub">{html.escape(str(sub))}</div>' if sub else ""
    st.markdown(
        f'<div class="ng-card" style="--accent:{accent}"><div class="ng-icon">{icon}</div>'
        f'<div class="ng-label">{html.escape(str(label))}</div>'
        f'<div class="ng-value">{html.escape(str(value))}</div>{sub_html}</div>',
        unsafe_allow_html=True)


def pill(text, kind="info", pulse=False):
    dot = '<span class="ng-dot"></span>' if pulse else ""
    return f'<span class="ng-pill {kind}">{dot}{html.escape(text)}</span>'


def pills(*items):
    st.markdown("".join(items), unsafe_allow_html=True)


def alert_cards(alerts, limit=100):
    for a in alerts[:limit]:
        c = SEV_COLOR.get(a["severity"], COLORS["slate"])
        st.markdown(
            f'<div class="ng-alert" style="--c:{c}"><b>{html.escape(a["severity"].upper())}</b> '
            f'&nbsp;{html.escape(a["type"])}'
            f'<div class="meta">{html.escape(a["time"])} &middot; source {html.escape(a["source"])}</div>'
            f'<div class="msg">{html.escape(a["message"])}</div></div>', unsafe_allow_html=True)
    if len(alerts) > limit:
        st.caption(f"Showing {limit} of {len(alerts)} alerts. Download the CSV for the full list.")


# ----------------------------------------------------------------------
# formatting helpers
# ----------------------------------------------------------------------
def format_bytes(value):
    value = float(value or 0)
    for unit, size in (("GB", 1024 ** 3), ("MB", 1024 ** 2), ("KB", 1024)):
        if value >= size:
            return f"{value / size:.2f} {unit}"
    return f"{int(value)} B"


def format_rate(bytes_per_sec):
    bits = float(bytes_per_sec or 0) * 8
    if bits >= 1e9:
        return f"{bits / 1e9:.2f} Gbps"
    if bits >= 1e6:
        return f"{bits / 1e6:.2f} Mbps"
    return f"{bits / 1e3:.1f} Kbps"


# ----------------------------------------------------------------------
# charts
# ----------------------------------------------------------------------
def style_fig(fig, height=320, legend=True):
    fig.update_layout(
        template="plotly_dark", height=height, paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(17,27,46,0.55)", margin=dict(l=10, r=10, t=56, b=10),
        font=dict(color="#cbd5e1"), showlegend=legend,
        legend=dict(orientation="h", yanchor="bottom", y=1.0, xanchor="right", x=1, bgcolor="rgba(0,0,0,0)",
                    font=dict(color="#e2e8f0", size=12)),
        title=dict(font=dict(size=14, color="#e2e8f0"), y=0.96, yanchor="top"),
        colorway=PALETTE)
    fig.update_xaxes(gridcolor="#1e2b45", zeroline=False)
    fig.update_yaxes(gridcolor="#1e2b45", zeroline=False)
    return fig


def area_chart(x, series, title, unit="", height=300):
    """series: {name: (values, color)}"""
    fig = go.Figure()
    for name, (values, color) in series.items():
        fig.add_trace(go.Scatter(x=x, y=values, name=name, mode="lines", line=dict(color=color, width=2),
                                 fill="tozeroy", fillcolor=color + "22"))
    fig.update_layout(title=title, yaxis_title=unit)
    return style_fig(fig, height)


def donut(labels, values, title, height=300):
    fig = go.Figure(go.Pie(labels=labels, values=values, hole=0.62, sort=True,
                           marker=dict(colors=PALETTE, line=dict(color="#0b1120", width=2)),
                           textinfo="percent", textfont=dict(size=12)))
    fig.update_layout(title=title)
    return style_fig(fig, height)


def gauge(value, title, max_value, color):
    fig = go.Figure(go.Indicator(
        mode="gauge+number", value=value, number=dict(suffix=" Mbps", font=dict(size=30)),
        title=dict(text=title, font=dict(size=15)),
        gauge=dict(axis=dict(range=[0, max_value], tickcolor="#475569"),
                   bar=dict(color=color, thickness=0.28), bgcolor="#111b2e",
                   borderwidth=0, steps=[dict(range=[0, max_value], color="#16233b")])))
    return style_fig(fig, 250, legend=False)
