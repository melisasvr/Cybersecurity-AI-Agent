"""
CAI — Cybersecurity AI Agent
Main Streamlit Application
"""

import os
import json
import time
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime

# ── project imports ────────────────────────────────────────────────────────────
import sys
sys.path.insert(0, os.path.dirname(__file__))

from db.database import (
    init_db, create_session, get_all_sessions,
    add_chat_message, get_chat_history,
    add_finding, get_findings,
    add_scan_result, get_scan_results,
)
from agents.cai_agent import build_agent, format_chat_history, run_agent, summarize_findings
from tools.security_tools import TOOL_DESCRIPTIONS

# ── page config ────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="CAI — Cybersecurity AI Agent",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── DB init ────────────────────────────────────────────────────────────────────
init_db()

# ── custom CSS ─────────────────────────────────────────────────────────────────
st.markdown("""
<style>
/* ── global ────────────────────────────────────────────────────────────────── */
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Inter:wght@300;400;500;600;700&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
    background-color: #0a0e1a;
    color: #c8d3e8;
}

/* ── sidebar ─────────────────────────────────────────────────────────────── */
[data-testid="stSidebar"] {
    background: #0d1120;
    border-right: 1px solid #1e2a42;
}
[data-testid="stSidebar"] .block-container { padding: 1rem; }

/* ── header ───────────────────────────────────────────────────────────────── */
.cai-header {
    background: linear-gradient(135deg, #0d1120 0%, #0a1628 50%, #0d1120 100%);
    border: 1px solid #1e3a5f;
    border-radius: 12px;
    padding: 1.5rem 2rem;
    margin-bottom: 1.5rem;
    position: relative;
    overflow: hidden;
}
.cai-header::before {
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 2px;
    background: linear-gradient(90deg, #00d4ff, #0080ff, #7000ff, #00d4ff);
    animation: scanline 3s linear infinite;
}
@keyframes scanline {
    0% { background-position: 0% 0%; }
    100% { background-position: 200% 0%; }
}
.cai-logo {
    font-family: 'JetBrains Mono', monospace;
    font-size: 2rem;
    font-weight: 600;
    letter-spacing: 0.15em;
    color: #00d4ff;
    text-shadow: 0 0 20px rgba(0, 212, 255, 0.4);
}
.cai-tagline {
    font-size: 0.8rem;
    color: #4a6080;
    font-family: 'JetBrains Mono', monospace;
    letter-spacing: 0.2em;
    text-transform: uppercase;
    margin-top: 0.25rem;
}

/* ── mode badges ─────────────────────────────────────────────────────────── */
.mode-badge {
    display: inline-block;
    padding: 0.25rem 0.75rem;
    border-radius: 4px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.7rem;
    font-weight: 600;
    letter-spacing: 0.1em;
    text-transform: uppercase;
}
.mode-recon    { background: #0a2a3a; color: #00d4ff; border: 1px solid #00d4ff40; }
.mode-offensive { background: #2a0a0a; color: #ff4444; border: 1px solid #ff444440; }
.mode-defensive { background: #0a2a0a; color: #00ff88; border: 1px solid #00ff8840; }

/* ── metric cards ─────────────────────────────────────────────────────────── */
.metric-card {
    background: #0d1120;
    border: 1px solid #1e2a42;
    border-radius: 8px;
    padding: 1rem 1.25rem;
    margin-bottom: 0.75rem;
}
.metric-value {
    font-family: 'JetBrains Mono', monospace;
    font-size: 1.8rem;
    font-weight: 600;
    line-height: 1;
}
.metric-label {
    font-size: 0.72rem;
    color: #4a6080;
    text-transform: uppercase;
    letter-spacing: 0.1em;
    margin-top: 0.25rem;
}

/* ── severity pills ─────────────────────────────────────────────────────── */
.sev-critical { color: #ff2222; font-weight: 700; }
.sev-high     { color: #ff6600; font-weight: 600; }
.sev-medium   { color: #ffaa00; font-weight: 600; }
.sev-low      { color: #00aaff; font-weight: 500; }
.sev-info     { color: #888; }

/* ── chat bubbles ─────────────────────────────────────────────────────────── */
.chat-user {
    background: #0d2040;
    border: 1px solid #1e3a5f;
    border-radius: 12px 12px 4px 12px;
    padding: 0.75rem 1rem;
    margin: 0.5rem 0 0.5rem 2rem;
    font-size: 0.9rem;
}
.chat-assistant {
    background: #0d1a0d;
    border: 1px solid #1e3a2a;
    border-radius: 12px 12px 12px 4px;
    padding: 0.75rem 1rem;
    margin: 0.5rem 2rem 0.5rem 0;
    font-size: 0.9rem;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.82rem;
    line-height: 1.6;
}
.chat-label {
    font-size: 0.65rem;
    text-transform: uppercase;
    letter-spacing: 0.12em;
    color: #4a6080;
    margin-bottom: 0.3rem;
    font-family: 'JetBrains Mono', monospace;
}

/* ── tool card ───────────────────────────────────────────────────────────── */
.tool-used {
    background: #0a1a2a;
    border-left: 3px solid #00d4ff;
    border-radius: 0 6px 6px 0;
    padding: 0.5rem 0.75rem;
    margin: 0.4rem 0;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.75rem;
    color: #6090b0;
}

/* ── finding card ─────────────────────────────────────────────────────────── */
.finding-card {
    background: #0d1120;
    border: 1px solid #1e2a42;
    border-radius: 8px;
    padding: 1rem;
    margin-bottom: 0.75rem;
}
.finding-card.critical { border-left: 4px solid #ff2222; }
.finding-card.high     { border-left: 4px solid #ff6600; }
.finding-card.medium   { border-left: 4px solid #ffaa00; }
.finding-card.low      { border-left: 4px solid #00aaff; }
.finding-card.info     { border-left: 4px solid #444; }

/* ── input styling ─────────────────────────────────────────────────────────── */
.stTextInput > div > div > input,
.stTextArea > div > div > textarea {
    background: #0d1120 !important;
    border: 1px solid #1e2a42 !important;
    color: #c8d3e8 !important;
    font-family: 'JetBrains Mono', monospace !important;
    border-radius: 6px !important;
}

/* ── buttons ──────────────────────────────────────────────────────────────── */
.stButton > button {
    background: linear-gradient(135deg, #0040a0, #0060c0) !important;
    color: #fff !important;
    border: 1px solid #0080ff40 !important;
    border-radius: 6px !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.8rem !important;
    letter-spacing: 0.05em !important;
    transition: all 0.2s;
}
.stButton > button:hover {
    background: linear-gradient(135deg, #0060c0, #0080e0) !important;
    box-shadow: 0 0 12px rgba(0, 128, 255, 0.3) !important;
}

/* ── tabs ──────────────────────────────────────────────────────────────────── */
.stTabs [data-baseweb="tab-list"] { background: #0d1120; border-bottom: 1px solid #1e2a42; }
.stTabs [data-baseweb="tab"] { color: #4a6080 !important; font-family: 'JetBrains Mono', monospace; }
.stTabs [aria-selected="true"] { color: #00d4ff !important; border-bottom: 2px solid #00d4ff !important; }

/* ── divider ─────────────────────────────────────────────────────────────── */
hr { border-color: #1e2a42 !important; }

/* ── selectbox ─────────────────────────────────────────────────────────────── */
.stSelectbox > div > div {
    background: #0d1120 !important;
    border: 1px solid #1e2a42 !important;
    color: #c8d3e8 !important;
}
</style>
""", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
# SESSION STATE
# ══════════════════════════════════════════════════════════════════════════════

def _init_state():
    defaults = {
        "api_key": "",
        "current_session_id": None,
        "current_session_name": "",
        "current_mode": "recon",
        "agent_executor": None,
        "messages": [],      # UI messages [{role, content, tools_used}]
        "page": "chat",
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v

_init_state()


# ══════════════════════════════════════════════════════════════════════════════
# SIDEBAR
# ══════════════════════════════════════════════════════════════════════════════

with st.sidebar:
    # Logo
    st.markdown("""
    <div style="text-align:center; padding: 1rem 0 1.5rem;">
        <div style="font-family:'JetBrains Mono',monospace; font-size:1.5rem; font-weight:700;
                    color:#00d4ff; text-shadow: 0 0 15px rgba(0,212,255,0.4); letter-spacing:0.2em;">
            🛡️ CAI
        </div>
        <div style="font-size:0.65rem; color:#2a4060; letter-spacing:0.2em; margin-top:4px;">
            CYBERSECURITY AI AGENT
        </div>
    </div>
    """, unsafe_allow_html=True)

    # ── API Key ────────────────────────────────────────────────────────────────
    st.markdown("**⚡ Groq API Key**")
    api_key_input = st.text_input(
        "API Key", type="password", value=st.session_state.api_key,
        placeholder="gsk_...", label_visibility="collapsed"
    )
    if api_key_input != st.session_state.api_key:
        st.session_state.api_key = api_key_input
        st.session_state.agent_executor = None  # reset agent

    if st.session_state.api_key:
        st.success("✓ API key set", icon="🔑")
    else:
        st.warning("Enter your Groq API key to start")
        st.markdown("[Get free key →](https://console.groq.com)", unsafe_allow_html=True)

    st.divider()

    # ── New Session ────────────────────────────────────────────────────────────
    st.markdown("**📁 New Session**")
    session_name = st.text_input("Session name", placeholder="pentest-acme-2024",
                                  key="new_session_name")
    session_mode = st.selectbox(
        "Mode",
        options=["recon", "offensive", "defensive"],
        format_func=lambda x: {"recon": "🔍 Reconnaissance", "offensive": "⚔️ Offensive", "defensive": "🛡️ Defensive"}[x],
        key="new_session_mode"
    )
    target_input = st.text_input("Target (optional)", placeholder="example.com / 192.168.1.1",
                                  key="new_session_target")

    if st.button("🚀 Create Session", use_container_width=True):
        if not st.session_state.api_key:
            st.error("Please enter your Groq API key first")
        elif not session_name.strip():
            st.error("Please enter a session name")
        else:
            sid = create_session(session_name.strip(), session_mode, target_input.strip())
            st.session_state.current_session_id = sid
            st.session_state.current_session_name = session_name.strip()
            st.session_state.current_mode = session_mode
            st.session_state.messages = []
            # Build agent
            try:
                st.session_state.agent_executor = build_agent(st.session_state.api_key, session_mode)
                st.session_state.page = "chat"
                st.rerun()
            except Exception as e:
                st.error(f"Failed to create agent: {e}")

    st.divider()

    # ── Session History ────────────────────────────────────────────────────────
    st.markdown("**📂 Sessions**")
    sessions = get_all_sessions()
    if sessions:
        for s in sessions[:8]:
            mode_icon = {"recon": "🔍", "offensive": "⚔️", "defensive": "🛡️"}.get(s.mode, "❓")
            is_active = s.id == st.session_state.current_session_id
            btn_label = f"{'▶ ' if is_active else ''}{mode_icon} {s.name}"
            if st.button(btn_label, key=f"sess_{s.id}", use_container_width=True):
                st.session_state.current_session_id = s.id
                st.session_state.current_session_name = s.name
                st.session_state.current_mode = s.mode
                # Reload history
                history_rows = get_chat_history(s.id)
                st.session_state.messages = [
                    {"role": r.role, "content": r.content, "tools_used": []}
                    for r in history_rows if r.role in ("user", "assistant")
                ]
                if st.session_state.api_key:
                    try:
                        st.session_state.agent_executor = build_agent(st.session_state.api_key, s.mode)
                    except Exception:
                        pass
                st.session_state.page = "chat"
                st.rerun()
    else:
        st.caption("No sessions yet")

    st.divider()

    # ── Nav ────────────────────────────────────────────────────────────────────
    st.markdown("**🗺️ Navigation**")
    if st.button("💬 Chat", use_container_width=True):
        st.session_state.page = "chat"
        st.rerun()
    if st.button("📊 Dashboard", use_container_width=True):
        st.session_state.page = "dashboard"
        st.rerun()
    if st.button("🔎 Findings", use_container_width=True):
        st.session_state.page = "findings"
        st.rerun()
    if st.button("⚙️ Tools", use_container_width=True):
        st.session_state.page = "tools"
        st.rerun()


# ══════════════════════════════════════════════════════════════════════════════
# HEADER
# ══════════════════════════════════════════════════════════════════════════════

mode_colors = {"recon": "#00d4ff", "offensive": "#ff4444", "defensive": "#00ff88"}
mode_labels = {"recon": "RECON MODE", "offensive": "OFFENSIVE MODE", "defensive": "DEFENSIVE MODE"}
mode_icons  = {"recon": "🔍", "offensive": "⚔️", "defensive": "🛡️"}

current_mode  = st.session_state.current_mode
current_color = mode_colors.get(current_mode, "#00d4ff")
mode_label    = mode_labels.get(current_mode, "")

st.markdown(f"""
<div class="cai-header">
    <div style="display:flex; justify-content:space-between; align-items:center;">
        <div>
            <div class="cai-logo">[ CAI ]</div>
            <div class="cai-tagline">Cybersecurity AI Agent Framework</div>
        </div>
        <div style="text-align:right;">
            <div style="font-family:'JetBrains Mono',monospace; font-size:0.7rem;
                        color:{current_color}; letter-spacing:0.15em;">
                {mode_icons.get(current_mode,'')} {mode_label}
            </div>
            <div style="font-size:0.65rem; color:#2a4060; margin-top:4px;">
                {f"SESSION: {st.session_state.current_session_name}" if st.session_state.current_session_name else "NO ACTIVE SESSION"}
            </div>
        </div>
    </div>
</div>
""", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: CHAT
# ══════════════════════════════════════════════════════════════════════════════

def render_chat():
    if not st.session_state.current_session_id:
        st.markdown("""
        <div style="text-align:center; padding: 4rem 2rem; color:#2a4060;">
            <div style="font-size:3rem; margin-bottom:1rem;">🛡️</div>
            <div style="font-family:'JetBrains Mono',monospace; font-size:1rem; color:#4a6080;">
                Create a session in the sidebar to begin
            </div>
            <div style="font-size:0.8rem; margin-top:0.5rem; color:#2a4060;">
                Select a mode: Recon / Offensive / Defensive
            </div>
        </div>
        """, unsafe_allow_html=True)
        return

    # ── Quick actions ──────────────────────────────────────────────────────────
    mode = st.session_state.current_mode
    quick_actions = {
        "recon": [
            "Perform a full reconnaissance on example.com",
            "Check DNS records and WHOIS for github.com",
            "Scan open ports on scanme.nmap.org",
            "Enumerate subdomains for tesla.com",
        ],
        "offensive": [
            "Search CVEs for Apache 2.4.49",
            "Find vulnerabilities in WordPress 5.8",
            "Look up CVE-2021-44228 (Log4Shell)",
            "Identify attack surface for example.com",
        ],
        "defensive": [
            "Analyze HTTP security headers for example.com",
            "Generate strict security headers policy",
            "Check SSL certificate for google.com",
            "Provide hardening checklist for web server",
        ],
    }

    st.markdown("**⚡ Quick Actions**")
    qa_cols = st.columns(4)
    for i, action in enumerate(quick_actions.get(mode, [])):
        with qa_cols[i]:
            if st.button(action[:35] + ("…" if len(action) > 35 else ""),
                         key=f"qa_{i}", use_container_width=True):
                st.session_state["pending_input"] = action

    st.divider()

    # ── Chat history ───────────────────────────────────────────────────────────
    chat_container = st.container()
    with chat_container:
        if not st.session_state.messages:
            welcome = {
                "recon": "🔍 **Recon Mode Active** — Ready to map the attack surface. Provide a target domain or IP to begin reconnaissance.",
                "offensive": "⚔️ **Offensive Mode Active** — Ethical hacking assistant online. All testing must be on authorized systems only.",
                "defensive": "🛡️ **Defensive Mode Active** — Security hardening advisor ready. Ask about configurations, headers, or CVE mitigations.",
            }
            st.markdown(f"""
            <div class="chat-assistant">
                <div class="chat-label">CAI AGENT</div>
                {welcome.get(mode, "CAI Agent ready.")}
            </div>
            """, unsafe_allow_html=True)

        for msg in st.session_state.messages:
            if msg["role"] == "user":
                st.markdown(f"""
                <div class="chat-user">
                    <div class="chat-label">OPERATOR</div>
                    {msg['content']}
                </div>
                """, unsafe_allow_html=True)
            elif msg["role"] == "assistant":
                st.markdown(f"""
                <div class="chat-assistant">
                    <div class="chat-label">CAI AGENT</div>
                    {msg['content'].replace(chr(10), '<br>')}
                </div>
                """, unsafe_allow_html=True)
                if msg.get("tools_used"):
                    with st.expander(f"🔧 Tools used ({len(msg['tools_used'])})", expanded=False):
                        for t in msg["tools_used"]:
                            st.markdown(f"""
                            <div class="tool-used">
                                <b>{t['tool']}</b> ← {t['input'][:120]}
                            </div>
                            """, unsafe_allow_html=True)

    # ── Input ──────────────────────────────────────────────────────────────────
    st.markdown("")
    col1, col2 = st.columns([6, 1])
    with col1:
        pending = st.session_state.pop("pending_input", "")
        user_input = st.text_input(
            "Command",
            value=pending,
            placeholder="Enter your security query or command…",
            label_visibility="collapsed",
            key="chat_input",
        )
    with col2:
        send = st.button("Send ›", use_container_width=True, key="send_btn")

    if (send or pending) and user_input.strip():
        if not st.session_state.api_key:
            st.error("⚠️ Enter your Groq API key in the sidebar")
            return
        if not st.session_state.agent_executor:
            st.error("⚠️ No active session. Create one in the sidebar.")
            return

        # Add user message
        st.session_state.messages.append({"role": "user", "content": user_input, "tools_used": []})
        add_chat_message(st.session_state.current_session_id, "user", user_input)

        with st.spinner("🤖 CAI Agent thinking…"):
            # Prepare history
            db_history = get_chat_history(st.session_state.current_session_id)
            lc_history = format_chat_history(db_history[:-1])  # exclude just-added user msg

            result = run_agent(st.session_state.agent_executor, user_input, lc_history)

        response = result["output"]
        tools_used = result["tools_used"]

        st.session_state.messages.append({
            "role": "assistant",
            "content": response,
            "tools_used": tools_used,
        })
        add_chat_message(st.session_state.current_session_id, "assistant", response)

        # Auto-extract findings from response
        _auto_extract_findings(st.session_state.current_session_id, response)

        st.rerun()


def _auto_extract_findings(session_id, response_text):
    """Heuristically extract and store findings from agent responses."""
    severity_map = {
        "critical": ("critical", 9.0),
        "high": ("high", 7.5),
        "medium": ("medium", 5.0),
        "low": ("low", 3.0),
        "info": ("info", 0.0),
    }
    lines = response_text.split("\n")
    for line in lines:
        line_lower = line.lower()
        for sev, (sev_val, cvss) in severity_map.items():
            if f"[{sev}]" in line_lower or f"**{sev}**" in line_lower:
                title = line.strip()[:120]
                if len(title) > 10:
                    add_finding(
                        session_id=session_id,
                        severity=sev_val,
                        category="AI-Detected",
                        title=title,
                        description=line.strip(),
                        recommendation="Review CAI agent output for full context.",
                        cvss_score=cvss,
                    )
                break


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: DASHBOARD
# ══════════════════════════════════════════════════════════════════════════════

def render_dashboard():
    if not st.session_state.current_session_id:
        st.info("Create or select a session to view the dashboard.")
        return

    sid = st.session_state.current_session_id
    findings = get_findings(sid)
    scan_results = get_scan_results(sid)
    messages = get_chat_history(sid)

    # ── KPI row ────────────────────────────────────────────────────────────────
    st.markdown("### 📊 Session Overview")
    k1, k2, k3, k4, k5 = st.columns(5)

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    metrics = [
        (k1, str(len(findings)), "Total Findings", "#00d4ff"),
        (k2, str(sev_counts["critical"]), "Critical", "#ff2222"),
        (k3, str(sev_counts["high"]), "High", "#ff6600"),
        (k4, str(len(scan_results)), "Scans Run", "#7000ff"),
        (k5, str(len([m for m in messages if m.role == "user"])), "Queries", "#00ff88"),
    ]
    for col, val, label, color in metrics:
        with col:
            st.markdown(f"""
            <div class="metric-card">
                <div class="metric-value" style="color:{color}">{val}</div>
                <div class="metric-label">{label}</div>
            </div>
            """, unsafe_allow_html=True)

    # ── Charts row ─────────────────────────────────────────────────────────────
    if findings:
        col_left, col_right = st.columns(2)

        with col_left:
            st.markdown("#### Findings by Severity")
            sev_data = {k: v for k, v in sev_counts.items() if v > 0}
            colors_map = {
                "critical": "#ff2222", "high": "#ff6600",
                "medium": "#ffaa00", "low": "#00aaff", "info": "#555"
            }
            fig = go.Figure(data=[go.Pie(
                labels=list(sev_data.keys()),
                values=list(sev_data.values()),
                hole=0.5,
                marker_colors=[colors_map.get(k, "#888") for k in sev_data.keys()],
                textinfo="label+value",
                textfont_color="#c8d3e8",
            )])
            fig.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font_color="#c8d3e8",
                showlegend=False,
                margin=dict(l=0, r=0, t=10, b=0),
                height=280,
            )
            st.plotly_chart(fig, use_container_width=True)

        with col_right:
            st.markdown("#### Findings Over Time")
            if len(findings) > 1:
                df = pd.DataFrame([{
                    "time": f.created_at, "severity": f.severity
                } for f in findings])
                df["time"] = pd.to_datetime(df["time"])
                df = df.sort_values("time")
                df["count"] = range(1, len(df)+1)

                fig2 = go.Figure()
                fig2.add_trace(go.Scatter(
                    x=df["time"], y=df["count"],
                    mode="lines+markers",
                    line=dict(color="#00d4ff", width=2),
                    marker=dict(size=6, color="#00d4ff"),
                    fill="tozeroy",
                    fillcolor="rgba(0,212,255,0.05)",
                ))
                fig2.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font_color="#c8d3e8",
                    margin=dict(l=0, r=0, t=10, b=0),
                    height=280,
                    xaxis=dict(gridcolor="#1e2a42", zerolinecolor="#1e2a42"),
                    yaxis=dict(gridcolor="#1e2a42", zerolinecolor="#1e2a42"),
                )
                st.plotly_chart(fig2, use_container_width=True)

    # ── AI Executive Summary ───────────────────────────────────────────────────
    if findings and st.session_state.api_key:
        st.divider()
        st.markdown("#### 📝 AI Executive Summary")
        if st.button("Generate Executive Summary", key="gen_summary"):
            findings_text = "\n".join([
                f"[{f.severity.upper()}] {f.title}: {f.description}" for f in findings
            ])
            with st.spinner("Generating summary…"):
                summary = summarize_findings(st.session_state.api_key, findings_text)
            st.markdown(f"""
            <div class="chat-assistant">
                <div class="chat-label">EXECUTIVE SUMMARY</div>
                {summary.replace(chr(10), '<br>')}
            </div>
            """, unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: FINDINGS
# ══════════════════════════════════════════════════════════════════════════════

def render_findings():
    if not st.session_state.current_session_id:
        st.info("Create or select a session to view findings.")
        return

    findings = get_findings(st.session_state.current_session_id)

    st.markdown(f"### 🔎 Findings — {st.session_state.current_session_name}")

    # ── Manual finding ─────────────────────────────────────────────────────────
    with st.expander("➕ Add Manual Finding", expanded=False):
        fc1, fc2 = st.columns(2)
        with fc1:
            f_title = st.text_input("Title", key="f_title")
            f_severity = st.selectbox("Severity", ["critical","high","medium","low","info"], key="f_sev")
            f_category = st.text_input("Category", placeholder="e.g. SQLi, XSS, Misconfiguration", key="f_cat")
        with fc2:
            f_desc = st.text_area("Description", height=100, key="f_desc")
            f_rec = st.text_area("Recommendation", height=100, key="f_rec")
        f_cvss = st.slider("CVSS Score", 0.0, 10.0, 5.0, 0.1, key="f_cvss")
        if st.button("Add Finding", key="add_finding_btn"):
            if f_title and f_desc:
                add_finding(
                    st.session_state.current_session_id,
                    f_severity, f_category, f_title, f_desc, f_rec, f_cvss
                )
                st.success("Finding added!")
                st.rerun()

    st.divider()

    if not findings:
        st.info("No findings yet. Run scans in Chat mode or add manually above.")
        return

    # ── Filter ─────────────────────────────────────────────────────────────────
    filter_sev = st.multiselect(
        "Filter by severity",
        options=["critical", "high", "medium", "low", "info"],
        default=["critical", "high", "medium", "low", "info"],
        key="finding_filter"
    )

    sev_icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚫"}
    filtered = [f for f in findings if f.severity in filter_sev]

    # Sort by severity
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    filtered.sort(key=lambda x: sev_order.get(x.severity, 99))

    st.markdown(f"**{len(filtered)} findings** (filtered from {len(findings)} total)")

    for f in filtered:
        icon = sev_icon.get(f.severity, "⚫")
        cvss_str = f"CVSS: {f.cvss_score:.1f}" if f.cvss_score else ""
        with st.expander(f"{icon} [{f.severity.upper()}] {f.title}  {cvss_str}"):
            st.markdown(f"**Category:** {f.category}")
            st.markdown(f"**Description:** {f.description}")
            if f.recommendation:
                st.markdown(f"**Recommendation:** {f.recommendation}")
            st.caption(f"Logged: {f.created_at.strftime('%Y-%m-%d %H:%M UTC')}")


# ══════════════════════════════════════════════════════════════════════════════
# PAGE: TOOLS
# ══════════════════════════════════════════════════════════════════════════════

def render_tools():
    st.markdown("### ⚙️ Security Tools Reference")
    st.markdown("These tools are available to the CAI Agent and can also be invoked via natural language in the Chat.")

    cols = st.columns(2)
    for i, (name, desc) in enumerate(TOOL_DESCRIPTIONS.items()):
        with cols[i % 2]:
            st.markdown(f"""
            <div class="finding-card medium">
                <b style="color:#00d4ff; font-family:'JetBrains Mono',monospace;">{desc.split('—')[0].strip()}</b><br>
                <span style="font-size:0.82rem; color:#8090a0;">{desc.split('—')[-1].strip() if '—' in desc else desc}</span>
            </div>
            """, unsafe_allow_html=True)

    st.divider()
    st.markdown("### 🧪 Direct Tool Tester")
    st.markdown("Test any tool directly without the AI agent.")

    tool_choice = st.selectbox(
        "Select tool",
        options=list(TOOL_DESCRIPTIONS.keys()),
        format_func=lambda x: TOOL_DESCRIPTIONS[x].split("—")[0].strip(),
    )
    tool_input = st.text_input("Tool input", placeholder="e.g. example.com")

    if st.button("▶ Run Tool", key="run_tool_btn"):
        if not tool_input.strip():
            st.warning("Please enter an input value")
        else:
            from tools.security_tools import ALL_TOOLS
            tool_map = {t.name: t for t in ALL_TOOLS}
            selected_tool = tool_map.get(tool_choice)
            if selected_tool:
                with st.spinner(f"Running {tool_choice}…"):
                    try:
                        result = selected_tool.invoke(tool_input.strip())
                        parsed = json.loads(result)
                        st.json(parsed)

                        # Save to DB if session active
                        if st.session_state.current_session_id:
                            add_scan_result(
                                st.session_state.current_session_id,
                                tool_choice, tool_input.strip(), parsed
                            )
                            st.caption("✓ Result saved to session")
                    except json.JSONDecodeError:
                        st.code(result, language="text")
                    except Exception as e:
                        st.error(f"Tool error: {e}")


# ══════════════════════════════════════════════════════════════════════════════
# ROUTER
# ══════════════════════════════════════════════════════════════════════════════

page = st.session_state.get("page", "chat")

if page == "chat":
    render_chat()
elif page == "dashboard":
    render_dashboard()
elif page == "findings":
    render_findings()
elif page == "tools":
    render_tools()