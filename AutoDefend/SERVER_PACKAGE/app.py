"""
AutoDefend SIEM v11.2 — Streamlit Entry Point
Run:  streamlit run app.py
"""

import streamlit as st

st.set_page_config(
    page_title="AutoDefend SIEM",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

import dashboard
dashboard.init_state()

# ============================================================
# THEME & DYNAMIC SIDEBAR VISIBILITY
# ============================================================
if st.session_state.get("logged_in", False):
    st.markdown("""
    <style>
    /* ---------- LOCK SIDEBAR WHEN AUTHENTICATED ---------- */
    [data-testid="stSidebarCollapseButton"],
    [data-testid="collapsedControl"],
    [aria-label="Close sidebar"],
    [aria-label="Open sidebar"],
    button[title="Close sidebar"],
    button[title="Open sidebar"],
    button[kind="header"] {
        display: none !important;
        visibility: hidden !important;
    }
    section[data-testid="stSidebar"],
    [data-testid="stSidebar"] {
        display: flex !important;
        visibility: visible !important;
        transform: none !important;
        margin-left: 0 !important;
        position: relative !important;
        opacity: 1 !important;
        background: #0d1521 !important;
        border-right: 1px solid #1c2637 !important;
        min-width: 240px !important;
        max-width: 240px !important;
        width: 240px !important;
    }
    [data-testid="stSidebar"] > div:first-child {
        display: block !important;
        opacity: 1 !important;
        padding-top: 0 !important;
    }
    [data-testid="stSidebar"] * { color: #c9d3e0 !important; }
    </style>
    """, unsafe_allow_html=True)
else:
    st.markdown("""
    <style>
    /* ---------- HIDE SIDEBAR ON LANDING AND LOGIN PAGES ---------- */
    [data-testid="stSidebar"],
    section[data-testid="stSidebar"] {
        display: none !important;
        visibility: hidden !important;
    }
    </style>
    """, unsafe_allow_html=True)

st.markdown("""
<style>

/* ---------- GLOBAL ---------- */
.stApp, [data-testid="stAppViewContainer"], [data-testid="stHeader"] {
    background: #0b1119 !important;
    color: #cdd6e3 !important;
}
#MainMenu, footer, header { visibility: hidden; }

/* ---------- FULL WIDTH ---------- */
.block-container {
    max-width: 100% !important;
    padding-left: 1.5rem !important;
    padding-right: 1.5rem !important;
    padding-top: 0.5rem !important;
    padding-bottom: 1rem !important;
}

/* ---------- SIDEBAR NAV BUTTONS ---------- */
[data-testid="stSidebar"] .stButton > button {
    background: transparent !important;
    color: #8b9bb0 !important;
    border: none !important;
    border-left: 3px solid transparent !important;
    border-radius: 0 !important;
    text-align: left !important;
    padding: 10px 14px !important;
    font-size: 0.85rem !important;
    font-weight: 600 !important;
    width: 100% !important;
    justify-content: flex-start !important;
    white-space: nowrap !important;
}
[data-testid="stSidebar"] .stButton > button:hover {
    background: rgba(88,166,255,0.08) !important;
    color: #58a6ff !important;
    border-left-color: #58a6ff !important;
}

/* ---------- MAIN BUTTONS ---------- */
.stButton > button {
    background: #0d1521 !important;
    color: #c9d3e0 !important;
    border: 1px solid #1c2637 !important;
    border-radius: 4px !important;
    font-weight: 600 !important;
    font-size: 0.78rem !important;
    padding: 6px 12px !important;
}
.stButton > button:hover {
    background: rgba(88,166,255,0.12) !important;
    color: #58a6ff !important;
    border-color: #58a6ff !important;
}

/* ---------- METRICS ---------- */
[data-testid="stMetric"] {
    background: linear-gradient(180deg, #121b29 0%, #0f1623 100%) !important;
    border: 1px solid #1c2637 !important;
    border-radius: 4px !important;
    padding: 12px 16px !important;
    box-shadow: 0 2px 8px rgba(0,0,0,0.3) !important;
}
[data-testid="stMetricLabel"] {
    color: #7d8ea6 !important;
    font-size: 0.66rem !important;
    text-transform: uppercase !important;
    letter-spacing: 0.1em !important;
    font-weight: 600 !important;
}
[data-testid="stMetricValue"] {
    color: #e8eef6 !important;
    font-size: 1.45rem !important;
    font-weight: 700 !important;
}

/* ---------- TABS ---------- */
.stTabs [data-baseweb="tab-list"] {
    background: transparent !important;
    border-bottom: 1px solid #1c2637 !important;
    border-radius: 0 !important;
    padding: 0 !important;
    gap: 0 !important;
}
.stTabs [data-baseweb="tab"] {
    background: transparent !important;
    color: #7d8ea6 !important;
    border-radius: 0 !important;
    font-weight: 600 !important;
    font-size: 0.82rem !important;
    padding: 10px 16px !important;
    border-bottom: 2px solid transparent !important;
}
.stTabs [aria-selected="true"] {
    background: transparent !important;
    color: #58a6ff !important;
    border-bottom-color: #58a6ff !important;
}

/* ---------- DATAFRAME ---------- */
[data-testid="stDataFrame"] {
    background: #0f1623 !important;
    border: 1px solid #1c2637 !important;
    border-radius: 4px !important;
}

/* ---------- INPUTS ---------- */
input, textarea, select {
    background: #0f1623 !important;
    color: #e8eef6 !important;
    border: 1px solid #1c2637 !important;
    border-radius: 3px !important;
    font-size: 0.82rem !important;
}

/* ---------- SCROLLBAR ---------- */
::-webkit-scrollbar { width: 8px; height: 8px; }
::-webkit-scrollbar-track { background: #0b1119; }
::-webkit-scrollbar-thumb { background: #1c2637; border-radius: 4px; }
::-webkit-scrollbar-thumb:hover { background: #2c3a52; }

/* ============================================================
   CUSTOM COMPONENTS
   ============================================================ */

.top-bar {
    background: linear-gradient(90deg, #0a1520, #101a28);
    border-bottom: 1px solid #1c2637;
    padding: 10px 20px;
    margin: -8px -8px 0 -8px;
    display: flex;
    justify-content: space-between;
    align-items: center;
}
.brand { display: flex; align-items: center; gap: 12px; }
.brand-logo { font-size: 1.6rem; filter: drop-shadow(0 0 8px #58a6ff); }
.brand-title { font-size: 1rem; font-weight: 800; color: #58a6ff; letter-spacing: -0.02em; }
.brand-sub { font-size: 0.6rem; color: #556b88; letter-spacing: 0.15em; text-transform: uppercase; margin-top: 1px; }
.top-actions { display: flex; gap: 8px; align-items: center; }
.top-icon {
    padding: 6px 10px;
    border-radius: 4px;
    background: #0a1520;
    border: 1px solid #1c2637;
    color: #8b9bb0;
    font-size: 0.75rem;
    font-weight: 600;
}
.live-pill {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    background: rgba(34,197,94,0.1);
    border: 1px solid rgba(34,197,94,0.35);
    border-radius: 999px;
    padding: 6px 14px;
    color: #4ade80;
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.05em;
}
.dot {
    width: 7px; height: 7px;
    background: #22c55e;
    border-radius: 50%;
    box-shadow: 0 0 8px #22c55e;
    animation: pd 2s infinite;
}
@keyframes pd {
    0%,100% { opacity: 1; }
    50% { opacity: 0.35; }
}

.crumb {
    background: #0d1521;
    border-bottom: 1px solid #1c2637;
    padding: 12px 20px;
    margin: 0 -8px 16px -8px;
}
.crumb-title { font-size: 1.1rem; font-weight: 700; color: #e8eef6; }
.crumb-path { font-size: 0.72rem; color: #556b88; margin-top: 2px; }

.sec {
    color: #58a6ff;
    font-size: 0.7rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.18em;
    margin: 18px 0 10px 0;
    padding-bottom: 6px;
    border-bottom: 1px solid #1c2637;
}

.alert-critical {
    background: linear-gradient(90deg, #3d0f0f, #5a1515);
    border-left: 4px solid #ef4444;
    padding: 10px 14px;
    border-radius: 4px;
    color: #fecaca;
    font-size: 0.82rem;
    margin-bottom: 6px;
    line-height: 1.5;
}
.alert-high {
    background: linear-gradient(90deg, #3d1e08, #52290e);
    border-left: 4px solid #f97316;
    padding: 10px 14px;
    border-radius: 4px;
    color: #fed7aa;
    font-size: 0.82rem;
    margin-bottom: 6px;
    line-height: 1.5;
}
.alert-medium {
    background: linear-gradient(90deg, #3d2f08, #523f0c);
    border-left: 4px solid #eab308;
    padding: 10px 14px;
    border-radius: 4px;
    color: #fef08a;
    font-size: 0.82rem;
    margin-bottom: 6px;
    line-height: 1.5;
}
.alert-low {
    background: linear-gradient(90deg, #082a44, #0b3756);
    border-left: 4px solid #38bdf8;
    padding: 10px 14px;
    border-radius: 4px;
    color: #bae6fd;
    font-size: 0.82rem;
    margin-bottom: 6px;
    line-height: 1.5;
}

.mtag {
    display: inline-block;
    background: rgba(88,166,255,0.15);
    border: 1px solid rgba(88,166,255,0.4);
    color: #58a6ff;
    padding: 1px 7px;
    border-radius: 3px;
    font-size: 0.66rem;
    font-weight: 700;
    margin-left: 6px;
}
.rk-h { background: rgba(239,68,68,0.2); color: #fca5a5; padding: 1px 8px; border-radius: 10px; font-size: 0.68rem; font-weight: 700; }
.rk-m { background: rgba(234,179,8,0.2); color: #fde047; padding: 1px 8px; border-radius: 10px; font-size: 0.68rem; font-weight: 700; }
.rk-l { background: rgba(56,189,248,0.2); color: #7dd3fc; padding: 1px 8px; border-radius: 10px; font-size: 0.68rem; font-weight: 700; }

.livelog {
    background: #0a1520;
    border: 1px solid #1c2637;
    border-radius: 4px;
    padding: 10px 14px;
    font-family: Consolas, Monaco, monospace;
    font-size: 0.76rem;
    max-height: 300px;
    overflow-y: auto;
    line-height: 1.7;
    color: #c9d3e0;
}
.ll-row {
    display: flex;
    gap: 12px;
    padding: 2px 0;
    border-bottom: 1px solid rgba(28,38,55,0.5);
}
.ll-t { color: #556b88; min-width: 70px; }
.ll-s { font-weight: 700; min-width: 60px; }
.s-CRITICAL { color: #ef4444; }
.s-HIGH { color: #f97316; }
.s-MEDIUM { color: #eab308; }
.s-LOW { color: #58a6ff; }
.ll-m { color: #c9d3e0; flex: 1; }
</style>
""", unsafe_allow_html=True)

import dashboard
dashboard.render()