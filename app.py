import os
import tempfile
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from modules import ui
from modules.diagnostics import run_diagnostics
from modules.live_monitor import LiveNetworkMonitor, capture_permission_hint
from modules.pcap_analysis import analyze_pcap
from modules.report_generator import generate_pdf_report
from modules.security_monitor import SecurityMonitor
from modules.speed_test import run_speed_test
from modules.system_monitor import (BandwidthMonitor, LatencyMonitor, get_connections,
                                    get_interface_table)

SAMPLE_PCAP = Path(__file__).parent / "sample_data" / "netguard_test.pcapng"
ON_CLOUD = Path("/mount/src").exists()   # Streamlit Community Cloud

st.set_page_config(page_title="NetGuard | Network Security", page_icon="🛡️",
                   layout="wide", initial_sidebar_state="expanded")
ui.inject_css()


# ----------------------------------------------------------------------
# Shared background services (one instance for the whole app process)
# ----------------------------------------------------------------------
@st.cache_resource
def get_services():
    security = SecurityMonitor()
    live = LiveNetworkMonitor(packet_callback=security.analyze_packet)
    bandwidth = BandwidthMonitor()
    bandwidth.sample()          # prime counters so the first tick has a rate
    return security, live, bandwidth, LatencyMonitor()


security_monitor, live_monitor, bandwidth_monitor, latency_monitor = get_services()

for key, default in {"speed_results": None, "speed_history": [], "diagnostics_results": None,
                     "pcap_results": None, "pcap_name": None}.items():
    st.session_state.setdefault(key, default)


@st.cache_data(show_spinner=False)
def analyze_cached(path, max_packets, mtime):
    return analyze_pcap(path, max_packets=max_packets)


# ----------------------------------------------------------------------
# Sidebar
# ----------------------------------------------------------------------
st.sidebar.markdown("## 🛡️ NetGuard")
st.sidebar.caption("Network monitoring & security")

PAGES = {
    "📊  Dashboard": "Dashboard",
    "📡  Live Monitor": "Live Monitor",
    "🚀  Speed Test": "Speed Test",
    "🔍  Packet Analyzer": "Packet Analyzer",
    "🚨  Security Alerts": "Security Alerts",
    "🧰  Diagnostics": "Diagnostics",
    "📄  Reports": "Reports",
}
page = PAGES[st.sidebar.radio("Navigation", list(PAGES), label_visibility="collapsed")]

st.sidebar.markdown("---")
auto_refresh = st.sidebar.toggle("Live auto-refresh", value=True,
                                 help="Updates live panels automatically.")
refresh_s = st.sidebar.select_slider("Refresh every (seconds)", [2, 3, 5, 10], value=3)

st.sidebar.markdown("---")
_stats = live_monitor.get_statistics()
st.sidebar.markdown(
    ui.pill("Capture ON", "ok", pulse=True) if _stats["running"] else ui.pill("Capture OFF", "warn"),
    unsafe_allow_html=True)
st.sidebar.caption(f"Packets: {_stats['total_packets']:,} · {ui.format_bytes(_stats['total_bytes'])}")
if ON_CLOUD:
    st.sidebar.info("Running on Streamlit Cloud: live data describes the cloud server, "
                    "not your computer. Run locally for real monitoring.")
st.sidebar.caption("NetGuard 3.0")


def live_panel(fn):
    """Decorator: re-run this block automatically while auto-refresh is on."""
    return st.fragment(run_every=refresh_s if auto_refresh else None)(fn)


# ======================================================================
# DASHBOARD
# ======================================================================
if page == "Dashboard":
    ui.hero("🛡️ NetGuard Dashboard",
            "Real-time view of your connection health, bandwidth, traffic and security alerts.")

    @live_panel
    def dashboard():
        bandwidth_monitor.sample()
        latency_monitor.probe()
        bw, lat = bandwidth_monitor.latest(), latency_monitor.summary()
        sec, stats = security_monitor.get_summary(), live_monitor.get_statistics()

        status = (ui.pill("Online", "ok", pulse=True) if lat["online"] else ui.pill("Offline", "bad", pulse=True))
        mode = ui.pill("Live capture running", "ok") if stats["running"] else ui.pill("Packet capture off", "warn")
        ui.pills(status, mode, ui.pill("Cloud server view", "info") if ON_CLOUD else ui.pill("Local machine", "info"))

        c = st.columns(5)
        with c[0]:
            ui.kpi("Download", ui.format_rate(bw["down_bps"]) if bw else "...", "⬇️", ui.COLORS["cyan"], "current rate")
        with c[1]:
            ui.kpi("Upload", ui.format_rate(bw["up_bps"]) if bw else "...", "⬆️", ui.COLORS["violet"], "current rate")
        with c[2]:
            ui.kpi("Latency", f'{lat["current_ms"]} ms' if lat["current_ms"] is not None else "n/a", "⏱️",
                   ui.COLORS["green"], f'avg {lat["avg_ms"]} ms' if lat["avg_ms"] else "")
        with c[3]:
            ui.kpi("Probe failures", f'{lat["loss_pct"]}%' if lat["loss_pct"] is not None else "n/a", "📉",
                   ui.COLORS["amber"], f'{lat["samples"]} probes')
        with c[4]:
            ui.kpi("Security alerts", sec["total_alerts"], "🚨",
                   ui.COLORS["red"] if sec["high"] else ui.COLORS["slate"], f'{sec["high"]} high severity')

        left, right = st.columns(2)
        hist = bandwidth_monitor.get_history()
        with left:
            if len(hist) > 1:
                fig = ui.area_chart([h["time"] for h in hist],
                                    {"Download": ([h["down_kbps"] / 1000 for h in hist], ui.COLORS["cyan"]),
                                     "Upload": ([h["up_kbps"] / 1000 for h in hist], ui.COLORS["violet"])},
                                    "Bandwidth (live)", "Mbps")
                st.plotly_chart(fig, width="stretch")
            else:
                st.info("Collecting bandwidth samples...")
        with right:
            lh = latency_monitor.get_history()
            if len(lh) > 1:
                fig = go.Figure()
                for i, name in enumerate(k for k in lh[0] if k != "time"):
                    fig.add_trace(go.Scatter(x=[p["time"] for p in lh], y=[p.get(name) for p in lh],
                                             name=name, mode="lines+markers", marker=dict(size=4),
                                             line=dict(color=ui.PALETTE[i], width=2), connectgaps=False))
                fig.update_layout(title="Latency (live)", yaxis_title="ms")
                st.plotly_chart(ui.style_fig(fig), width="stretch")
            else:
                st.info("Collecting latency samples...")

        left, right = st.columns([1, 1])
        with left:
            protos = stats["protocols"] or (st.session_state.pcap_results or {}).get("protocol_count") or {}
            source = "live capture" if stats["protocols"] else "last analysed PCAP"
            if protos:
                st.plotly_chart(ui.donut(list(protos), list(protos.values()), f"Protocols ({source})"),
                                width="stretch")
            else:
                ui.section("Protocols")
                st.info("No packet data yet. Start a capture in Live Monitor, or analyse a PCAP file.")
        with right:
            ui.section("Recent security alerts")
            alerts = security_monitor.get_alerts()
            if alerts:
                ui.alert_cards(alerts, limit=5)
            else:
                st.success("No security alerts so far.")

    dashboard()


# ======================================================================
# LIVE MONITOR
# ======================================================================
elif page == "Live Monitor":
    ui.hero("📡 Live Network Monitor", "Watch bandwidth, latency, connections and raw packets in real time.")
    tab_bw, tab_lat, tab_pkt = st.tabs(["📶 Bandwidth & Connections", "⏱️ Latency", "🧲 Packet Capture"])

    with tab_bw:
        st.caption("Works without admin rights. Reads your operating system's network counters.")

        @live_panel
        def bandwidth_panel():
            bandwidth_monitor.sample()
            bw, hist = bandwidth_monitor.latest(), bandwidth_monitor.get_history()
            tot = bandwidth_monitor.session_totals()
            c = st.columns(4)
            with c[0]:
                ui.kpi("Download now", ui.format_rate(bw["down_bps"]) if bw else "...", "⬇️", ui.COLORS["cyan"])
            with c[1]:
                ui.kpi("Upload now", ui.format_rate(bw["up_bps"]) if bw else "...", "⬆️", ui.COLORS["violet"])
            with c[2]:
                ui.kpi("Received (session)", ui.format_bytes(tot["received"]), "📥", ui.COLORS["green"])
            with c[3]:
                ui.kpi("Sent (session)", ui.format_bytes(tot["sent"]), "📤", ui.COLORS["amber"],
                       f'{tot["errors"]} errors · {tot["drops"]} drops')
            if len(hist) > 1:
                fig = ui.area_chart([h["time"] for h in hist],
                                    {"Download": ([h["down_kbps"] / 1000 for h in hist], ui.COLORS["cyan"]),
                                     "Upload": ([h["up_kbps"] / 1000 for h in hist], ui.COLORS["violet"])},
                                    "Throughput", "Mbps", height=320)
                st.plotly_chart(fig, width="stretch")
            else:
                st.info("Collecting samples...")
            states, rows, err = get_connections()
            left, right = st.columns([1, 2])
            with left:
                ui.section("Connection states")
                if states:
                    st.dataframe(pd.DataFrame(states.items(), columns=["State", "Count"]),
                                 hide_index=True, width="stretch")
                else:
                    st.caption(err or "No connection data.")
            with right:
                ui.section("Active connections (established)")
                if rows:
                    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch", height=240)
                else:
                    st.caption(err or "No established connections.")

        bandwidth_panel()
        ui.section("Network interfaces")
        st.dataframe(pd.DataFrame(get_interface_table()), hide_index=True, width="stretch")

    with tab_lat:
        st.caption("TCP connection time to public servers. Works even where ping (ICMP) is blocked.")

        @live_panel
        def latency_panel():
            latency_monitor.probe()
            s, hist = latency_monitor.summary(), latency_monitor.get_history()
            c = st.columns(4)
            with c[0]:
                ui.kpi("Current", f'{s["current_ms"]} ms' if s["current_ms"] is not None else "Offline", "⏱️",
                       ui.COLORS["green"] if s["online"] else ui.COLORS["red"])
            with c[1]:
                ui.kpi("Average", f'{s["avg_ms"]} ms' if s["avg_ms"] else "n/a", "📏", ui.COLORS["cyan"])
            with c[2]:
                ui.kpi("Jitter (range)", f'{s["jitter_ms"]} ms' if s["jitter_ms"] is not None else "n/a", "〰️",
                       ui.COLORS["violet"])
            with c[3]:
                ui.kpi("Failed probes", f'{s["loss_pct"]}%' if s["loss_pct"] is not None else "n/a", "📉",
                       ui.COLORS["amber"])
            if len(hist) > 1:
                fig = go.Figure()
                for i, name in enumerate(k for k in hist[0] if k != "time"):
                    fig.add_trace(go.Scatter(x=[p["time"] for p in hist], y=[p.get(name) for p in hist],
                                             name=name, mode="lines+markers", marker=dict(size=5),
                                             line=dict(color=ui.PALETTE[i], width=2)))
                fig.update_layout(title="Latency per target", yaxis_title="ms")
                st.plotly_chart(ui.style_fig(fig, 340), width="stretch")
            else:
                st.info("Collecting samples...")

        latency_panel()

    with tab_pkt:
        if ON_CLOUD:
            st.warning("Packet capture is not possible on Streamlit Cloud (no network access to your device and "
                       "no capture permission). Run NetGuard on your own computer for this tab.")
        ok, hint = capture_permission_hint()
        if not ok:
            st.warning("Packet capture needs elevated rights on this system.")
            st.code(hint, language="bash")
        elif hint and not ON_CLOUD:
            st.caption(hint)

        interfaces = live_monitor.get_interfaces()
        if interfaces:
            default = next((i for i, n in enumerate(interfaces) if n != "lo"), 0)
            iface = st.selectbox("Network interface", interfaces, index=default)
            b1, b2, b3 = st.columns(3)
            if b1.button("▶ Start capture", type="primary", width="stretch",
                         disabled=live_monitor.running):
                if live_monitor.start_monitoring(iface):
                    st.success(f"Capturing on {iface}")
                    st.rerun()
                else:
                    st.error(live_monitor.error or "Capture could not be started.")
            if b2.button("⏹ Stop capture", width="stretch", disabled=not live_monitor.running):
                live_monitor.stop_monitoring()
                st.rerun()
            if b3.button("🧹 Reset counters", width="stretch", disabled=live_monitor.running):
                live_monitor.start_time = None
                with live_monitor.lock:
                    live_monitor._reset()
                st.rerun()
        else:
            st.error(live_monitor.error or "No network interfaces found.")

        @live_panel
        def packet_panel():
            s = live_monitor.get_statistics()
            if s["error"]:
                st.error(s["error"])
            c = st.columns(4)
            with c[0]:
                ui.kpi("Packets", f'{s["total_packets"]:,}', "📦", ui.COLORS["cyan"],
                       f'on {s["interface"]}' if s["interface"] else "")
            with c[1]:
                ui.kpi("Data", ui.format_bytes(s["total_bytes"]), "💾", ui.COLORS["violet"])
            with c[2]:
                ui.kpi("Protocols", len(s["protocols"]), "🧬", ui.COLORS["green"])
            with c[3]:
                ui.kpi("Status", "Running" if s["running"] else "Stopped", "🟢" if s["running"] else "⏸️",
                       ui.COLORS["green"] if s["running"] else ui.COLORS["slate"], s["start_time"] or "")
            hist = s["traffic_history"]
            left, right = st.columns([2, 1])
            with left:
                if len(hist) > 1:
                    fig = ui.area_chart([h["time"] for h in hist], {"Bytes/sec": ([h["bytes"] for h in hist], ui.COLORS["cyan"])},
                                        "Captured traffic per second", "bytes")
                    st.plotly_chart(fig, width="stretch")
                else:
                    st.info("Start a capture to see traffic here.")
            with right:
                if s["protocols"]:
                    st.plotly_chart(ui.donut(list(s["protocols"]), list(s["protocols"].values()), "Protocols"),
                                    width="stretch")
            if s["source_ips"]:
                a, b = st.columns(2)
                a.markdown("**Top sources**")
                a.dataframe(pd.DataFrame(s["source_ips"].items(), columns=["IP", "Packets"]),
                            hide_index=True, width="stretch")
                b.markdown("**Top destinations**")
                b.dataframe(pd.DataFrame(s["destination_ips"].items(), columns=["IP", "Packets"]),
                            hide_index=True, width="stretch")
            if s["recent_packets"]:
                ui.section("Latest packets")
                st.dataframe(pd.DataFrame(s["recent_packets"]), hide_index=True,
                             width="stretch", height=300)

        packet_panel()


# ======================================================================
# SPEED TEST
# ======================================================================
elif page == "Speed Test":
    ui.hero("🚀 Internet Speed Test", "Measure download, upload and ping of this machine's connection.")
    if ON_CLOUD:
        st.warning("On Streamlit Cloud this measures the cloud server, not your laptop.")

    if st.button("▶ Run speed test", type="primary"):
        with st.spinner("Testing... this takes 20-40 seconds."):
            result = run_speed_test()
        st.session_state.speed_results = result
        if result["success"]:
            st.session_state.speed_history.append(result)

    r = st.session_state.speed_results
    if r and r["success"]:
        top = max(100, 100 * int(max(r["download"], r["upload"]) / 100 + 1))
        g1, g2, g3 = st.columns(3)
        g1.plotly_chart(ui.gauge(r["download"], "Download", top, ui.COLORS["cyan"]), width="stretch")
        g2.plotly_chart(ui.gauge(r["upload"], "Upload", top, ui.COLORS["violet"]), width="stretch")
        with g3:
            ui.kpi("Ping", f'{r["ping"]} ms', "⏱️", ui.COLORS["green"])
            ui.kpi("Server", r["server"], "🌍", ui.COLORS["amber"], f'{r["sponsor"]} · {r["method"]}')
        st.caption(f'Tested at {r["timestamp"]}')
        hist = st.session_state.speed_history
        if len(hist) > 1:
            fig = ui.area_chart([h["timestamp"] for h in hist],
                                {"Download": ([h["download"] for h in hist], ui.COLORS["cyan"]),
                                 "Upload": ([h["upload"] for h in hist], ui.COLORS["violet"])},
                                "Speed history (this session)", "Mbps")
            st.plotly_chart(fig, width="stretch")
    elif r:
        st.error("Speed test could not be completed.")
        st.code(r["error"] or "Unknown error")
    else:
        st.info("Press the button to measure your connection.")


# ======================================================================
# PACKET ANALYZER
# ======================================================================
elif page == "Packet Analyzer":
    ui.hero("🔍 Packet Analyzer", "Upload a .pcap / .pcapng capture and explore protocols, talkers and threats.")

    max_packets = st.select_slider("Maximum packets to analyse", [10_000, 25_000, 50_000, 100_000, 250_000, 500_000],
                                   value=100_000, help="Larger limits take longer.")
    up = st.file_uploader("Upload capture file", type=["pcap", "pcapng", "cap"])
    c1, c2 = st.columns([1, 1])
    run_upload = c1.button("Analyse uploaded file", type="primary", disabled=up is None, width="stretch")
    run_sample = c2.button("Try the included sample capture", disabled=not SAMPLE_PCAP.exists(),
                           width="stretch")

    if run_upload and up:
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(delete=False, suffix=Path(up.name).suffix or ".pcap") as f:
                f.write(up.getvalue())
                tmp = f.name
            with st.spinner("Analysing packets..."):
                res = analyze_pcap(tmp, max_packets=max_packets)
        finally:
            if tmp and os.path.exists(tmp):
                os.remove(tmp)
        st.session_state.pcap_results, st.session_state.pcap_name = res, up.name
    elif run_sample:
        with st.spinner("Analysing sample capture..."):
            res = analyze_cached(str(SAMPLE_PCAP), max_packets, SAMPLE_PCAP.stat().st_mtime)
        st.session_state.pcap_results, st.session_state.pcap_name = res, SAMPLE_PCAP.name

    res = st.session_state.pcap_results
    if res and not res["success"]:
        st.error("Analysis failed.")
        st.code(res["error"])
    elif res:
        st.success(f'Analysed **{st.session_state.pcap_name}**')
        if res["truncated"]:
            st.warning(f"Only the first {res['total_packets']:,} packets were analysed. Raise the limit to read more.")
        c = st.columns(4)
        with c[0]:
            ui.kpi("Packets", f'{res["total_packets"]:,}', "📦", ui.COLORS["cyan"])
        with c[1]:
            ui.kpi("Data", ui.format_bytes(res["total_bytes"]), "💾", ui.COLORS["violet"])
        with c[2]:
            ui.kpi("Duration", f'{res["duration"] / 60:.1f} min' if res["duration"] >= 120 else f'{res["duration"]:.0f} s',
                   "⏳", ui.COLORS["green"])
        with c[3]:
            ui.kpi("Alerts found", len(res["alerts"]), "🚨", ui.COLORS["red"] if res["alerts"] else ui.COLORS["slate"])

        t1, t2, t3, t4 = st.tabs(["📈 Overview", "🌐 Talkers & ports", "🚨 Security findings", "📋 Packets"])
        with t1:
            tl = res["traffic_timeline"]
            if not tl.empty:
                fig = ui.area_chart(tl["Time"], {"Bytes": (tl["Bytes"], ui.COLORS["cyan"])},
                                    f'Traffic over time ({res["bucket"]} buckets)', "bytes", height=300)
                st.plotly_chart(fig, width="stretch")
            a, b = st.columns(2)
            tp = res["top_protocols"]
            a.plotly_chart(ui.donut(tp["Protocol"], tp["Packets"], "Protocol share"), width="stretch")
            fig = go.Figure(go.Bar(x=tp["Protocol"], y=tp["Packets"], marker_color=ui.COLORS["violet"]))
            fig.update_layout(title="Packets by protocol")
            b.plotly_chart(ui.style_fig(fig, legend=False), width="stretch")
        with t2:
            a, b, c3 = st.columns(3)
            a.markdown("**Top sources**")
            a.dataframe(res["top_sources"], hide_index=True, width="stretch")
            b.markdown("**Top destinations**")
            b.dataframe(res["top_destinations"], hide_index=True, width="stretch")
            c3.markdown("**Top destination ports**")
            c3.dataframe(res["top_ports"], hide_index=True, width="stretch")
        with t3:
            if res["alerts"]:
                ui.alert_cards(res["alerts"], limit=50)
            else:
                st.success("No suspicious patterns found in this capture.")
            st.caption("Rule-based indicators only. An alert does not prove an attack.")
        with t4:
            df = res["dataframe"]
            choices = st.multiselect("Filter by protocol", sorted(df["Protocol"].unique()))
            view = df[df["Protocol"].isin(choices)] if choices else df
            st.dataframe(view.head(2000), hide_index=True, width="stretch", height=380)
            st.caption(f"Showing first {min(len(view), 2000):,} of {len(view):,} rows. The CSV contains all rows.")
            st.download_button("⬇️ Download packets as CSV", view.to_csv(index=False).encode(),
                               "netguard_packets.csv", "text/csv")
    else:
        st.info("Upload a capture file or try the included sample to see results.")


# ======================================================================
# SECURITY ALERTS
# ======================================================================
elif page == "Security Alerts":
    ui.hero("🚨 Security Alerts", "Suspicious patterns found in live traffic and in analysed capture files.")

    @live_panel
    def alerts_panel():
        live_alerts = security_monitor.get_alerts()
        pcap = st.session_state.pcap_results
        pcap_alerts = pcap["alerts"] if pcap and pcap["success"] else []
        all_alerts = live_alerts + pcap_alerts
        counts = {s: sum(a["severity"] == s for a in all_alerts) for s in ("High", "Medium", "Low")}
        c = st.columns(4)
        with c[0]:
            ui.kpi("Total", len(all_alerts), "🧾", ui.COLORS["cyan"])
        with c[1]:
            ui.kpi("High", counts["High"], "🔴", ui.COLORS["red"])
        with c[2]:
            ui.kpi("Medium", counts["Medium"], "🟠", ui.COLORS["amber"])
        with c[3]:
            ui.kpi("Low", counts["Low"], "🔵", ui.COLORS["cyan"])

        tab_live, tab_pcap = st.tabs([f"Live capture ({len(live_alerts)})", f"Last PCAP ({len(pcap_alerts)})"])
        for tab, items, empty in ((tab_live, live_alerts, "No live alerts. Start a packet capture to monitor traffic."),
                                  (tab_pcap, pcap_alerts, "No PCAP alerts. Analyse a capture file first.")):
            with tab:
                if items:
                    ui.alert_cards(items, limit=60)
                    st.download_button("⬇️ Download CSV", pd.DataFrame(items).to_csv(index=False).encode(),
                                       "netguard_alerts.csv", "text/csv", key=f"dl_{empty[:6]}")
                else:
                    st.success(empty)

    alerts_panel()
    with st.expander("How detection works"):
        st.markdown(
            "- **Possible Port Scan** (High): one source sends SYN/UDP packets to 15+ different ports on the same host within 60 s.\n"
            "- **Repeated Network Activity** (Medium): 1,500+ packets from one source within 60 s.\n"
            "- **High Traffic Volume** (Medium): 20 MB+ from one source within 60 s.\n"
            "- **Cleartext Protocol** (Low): unencrypted HTTP / FTP / Telnet / POP3 observed.\n\n"
            "These are simple heuristics. Normal downloads and streaming can trigger them.")
    if st.button("🧹 Clear live alerts"):
        security_monitor.clear_alerts()
        st.rerun()


# ======================================================================
# DIAGNOSTICS
# ======================================================================
elif page == "Diagnostics":
    ui.hero("🧰 Network Diagnostics", "Check connectivity, latency, packet loss, DNS and web access.")
    if st.button("▶ Run diagnostics", type="primary"):
        with st.spinner("Running checks..."):
            st.session_state.diagnostics_results = run_diagnostics()

    d = st.session_state.diagnostics_results
    if d:
        net, ping, dns, web = d["internet"], d["ping"], d["dns"], d["https"]
        ui.pills(*(ui.pill(label + (" OK" if ok else " FAILED"), "ok" if ok else "bad")
                   for label, ok in (("Internet", net["success"]), ("Ping", ping["success"]),
                                     ("DNS", dns["success"]), ("HTTPS", web["success"]))))
        c = st.columns(4)
        with c[0]:
            ui.kpi("Avg latency", f'{ping["average_latency"]} ms' if ping["average_latency"] is not None else "n/a",
                   "⏱️", ui.COLORS["cyan"], ping["method"])
        with c[1]:
            ui.kpi("Packet loss", f'{ping["packet_loss"]}%' if ping["packet_loss"] is not None else "n/a",
                   "📉", ui.COLORS["amber"], f'{ping["packets_received"]}/{ping["packets_sent"]} replies')
        with c[2]:
            ui.kpi("DNS time", f'{dns["response_time_ms"]} ms' if dns["response_time_ms"] is not None else "n/a",
                   "🔎", ui.COLORS["violet"], "average")
        with c[3]:
            ui.kpi("HTTPS", f'{web["response_time_ms"]} ms' if web["response_time_ms"] is not None else "n/a",
                   "🔒", ui.COLORS["green"], f'status {web["status"]}' if web["status"] else "")
        left, right = st.columns(2)
        with left:
            ui.section("DNS lookups")
            st.dataframe(pd.DataFrame(dns["lookups"]).rename(columns={"domain": "Domain", "ip": "IP", "ms": "Time (ms)"}),
                         hide_index=True, width="stretch")
        with right:
            ui.section("Recommendations")
            for tip in d["recommendations"]:
                st.markdown(f"- {tip}")
        st.caption("Last checked: " + d["timestamp"])
    else:
        st.info("Run diagnostics to see results.")


# ======================================================================
# REPORTS
# ======================================================================
elif page == "Reports":
    ui.hero("📄 Reports", "Export a PDF summary of everything measured in this session.")
    stats = live_monitor.get_statistics()
    alerts = security_monitor.get_alerts()
    pcap = st.session_state.pcap_results
    pcap_ok = bool(pcap and pcap["success"])
    all_alerts = alerts + (pcap["alerts"] if pcap_ok else [])

    c = st.columns(4)
    with c[0]:
        ui.kpi("Live packets", f'{stats["total_packets"]:,}', "📡", ui.COLORS["cyan"])
    with c[1]:
        ui.kpi("PCAP packets", f'{pcap["total_packets"]:,}' if pcap_ok else "Not analysed", "🔍", ui.COLORS["violet"])
    with c[2]:
        ui.kpi("Speed test", "Done" if st.session_state.speed_results else "Not run", "🚀", ui.COLORS["green"])
    with c[3]:
        ui.kpi("Alerts", len(all_alerts), "🚨", ui.COLORS["red"])

    if st.button("Generate PDF report", type="primary"):
        try:
            buf = generate_pdf_report(network_stats=stats, security_alerts=all_alerts,
                                      performance=st.session_state.speed_results,
                                      diagnostics=st.session_state.diagnostics_results,
                                      pcap=pcap if pcap_ok else None)
            st.session_state.report_bytes = buf.getvalue()
            st.success("Report ready.")
        except Exception as exc:
            st.error("Could not generate the PDF report.")
            st.code(str(exc))
    if st.session_state.get("report_bytes"):
        st.download_button("⬇️ Download PDF report", st.session_state.report_bytes,
                           "NetGuard_Report.pdf", "application/pdf")
    st.caption("Only data measured in this session is included; nothing is filled in with sample values.")

st.markdown("---")
st.markdown('<div style="text-align:center;color:#64748b;font-size:.85rem">NetGuard 3.0 · '
            'Built with Python &amp; Streamlit</div>', unsafe_allow_html=True)
