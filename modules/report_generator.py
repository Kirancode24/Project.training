"""PDF report generation (reportlab)."""
from datetime import datetime
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

BLUE = colors.HexColor("#0ea5e9")
DARK = colors.HexColor("#0f172a")
SEV = {"High": "#fee2e2", "Medium": "#fef3c7", "Low": "#dbeafe"}


def _fmt_bytes(v):
    v = float(v or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if v < 1024 or unit == "GB":
            return f"{v:.2f} {unit}" if unit != "B" else f"{int(v)} B"
        v /= 1024


def generate_pdf_report(network_stats=None, security_alerts=None, performance=None,
                        diagnostics=None, pcap=None):
    network_stats = network_stats or {}
    security_alerts = security_alerts or []
    performance = performance or {}
    diagnostics = diagnostics or {}

    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.6 * cm, rightMargin=1.6 * cm,
                            topMargin=1.5 * cm, bottomMargin=1.5 * cm,
                            title="NetGuard Report")
    ss = getSampleStyleSheet()
    title = ParagraphStyle("T", parent=ss["Title"], fontSize=26, leading=32, textColor=DARK,
                           alignment=TA_CENTER, spaceAfter=8)
    sub = ParagraphStyle("S", parent=ss["Normal"], fontSize=10, textColor=colors.grey,
                         alignment=TA_CENTER, spaceAfter=14)
    h = ParagraphStyle("H", parent=ss["Heading2"], textColor=BLUE, spaceBefore=14, spaceAfter=6,
                       keepWithNext=1)
    cell = ParagraphStyle("C", parent=ss["Normal"], fontSize=8.5, leading=11)
    note = ParagraphStyle("N", parent=ss["Italic"], fontSize=8, textColor=colors.grey)

    def table(rows, widths, header=True, extra=None):
        data = [[Paragraph(str(c), cell) for c in r] for r in rows]
        t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
        style = [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                 ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("PADDING", (0, 0), (-1, -1), 5),
                 ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")])]
        if header:
            style += [("BACKGROUND", (0, 0), (-1, 0), DARK)]
            data[0] = [Paragraph(f'<font color="white"><b>{c}</b></font>', cell) for c in rows[0]]
            t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle(style + (extra or [])))
        return t

    s = []
    s += [Paragraph("NetGuard", title),
          Paragraph("Network Monitoring &amp; Security Report", sub),
          Paragraph("Generated: " + datetime.now().strftime("%d %b %Y, %H:%M:%S"), ss["Normal"]),
          Spacer(1, 8)]

    # 1 live capture
    s.append(Paragraph("1. Live Capture Summary", h))
    if network_stats.get("total_packets"):
        s.append(table([["Metric", "Value"],
                        ["Packets captured", network_stats["total_packets"]],
                        ["Data captured", _fmt_bytes(network_stats.get("total_bytes"))],
                        ["Interface", network_stats.get("interface") or "-"],
                        ["Started", network_stats.get("start_time") or "-"]], [7 * cm, 10.8 * cm]))
        protos = network_stats.get("protocols", {})
        if protos:
            s.append(Spacer(1, 6))
            s.append(table([["Protocol", "Packets"]] +
                           [[k, v] for k, v in sorted(protos.items(), key=lambda x: -x[1])[:10]],
                           [7 * cm, 10.8 * cm]))
    else:
        s.append(Paragraph("No live packet capture data in this session.", ss["Normal"]))

    # 2 pcap
    s.append(Paragraph("2. Packet Capture File Analysis", h))
    if pcap and pcap.get("success"):
        s.append(table([["Metric", "Value"],
                        ["Packets analysed", pcap["total_packets"]],
                        ["Total data", _fmt_bytes(pcap["total_bytes"])],
                        ["Capture duration", f'{pcap.get("duration", 0):.0f} seconds'],
                        ["Protocols found", len(pcap["protocol_count"])]], [7 * cm, 10.8 * cm]))
        if not pcap["top_protocols"].empty:
            s.append(Spacer(1, 6))
            s.append(table([["Protocol", "Packets"]] +
                           pcap["top_protocols"].head(10).values.tolist(), [7 * cm, 10.8 * cm]))
        if not pcap["top_sources"].empty:
            s.append(Spacer(1, 6))
            s.append(table([["Top Source IP", "Packets"]] +
                           pcap["top_sources"].head(5).values.tolist(), [10 * cm, 7.8 * cm]))
    else:
        s.append(Paragraph("No capture file was analysed in this session.", ss["Normal"]))

    # 3 speed
    s.append(Paragraph("3. Internet Speed", h))
    if performance.get("success"):
        s.append(table([["Metric", "Value"],
                        ["Download", f'{performance["download"]} Mbps'],
                        ["Upload", f'{performance["upload"]} Mbps'],
                        ["Ping", f'{performance["ping"]} ms'],
                        ["Server", performance.get("server")],
                        ["Method", performance.get("method")],
                        ["Tested at", performance.get("timestamp")]], [7 * cm, 10.8 * cm]))
    else:
        s.append(Paragraph("Speed test was not run in this session.", ss["Normal"]))

    # 4 diagnostics
    s.append(Paragraph("4. Network Diagnostics", h))
    if diagnostics:
        ping, dns = diagnostics["ping"], diagnostics["dns"]
        rows = [["Check", "Result"],
                ["Internet", "Connected" if diagnostics["internet"]["success"] else "Failed"],
                ["Latency (" + ping.get("method", "ping") + ")",
                 f'{ping["average_latency"]} ms' if ping["average_latency"] is not None else "Not measured"],
                ["Packet loss", f'{ping["packet_loss"]}%' if ping["packet_loss"] is not None else "-"],
                ["DNS", f'OK ({dns["response_time_ms"]} ms avg)' if dns["success"] else "Failed"],
                ["HTTPS", "OK" if diagnostics.get("https", {}).get("success") else "Failed"]]
        s.append(table(rows, [7 * cm, 10.8 * cm]))
        s.append(Spacer(1, 6))
        for tip in diagnostics["recommendations"]:
            s.append(Paragraph("&bull; " + tip, ss["Normal"]))
    else:
        s.append(Paragraph("Diagnostics were not run in this session.", ss["Normal"]))

    # 5 alerts
    s.append(Paragraph("5. Security Alerts", h))
    if security_alerts:
        rows = [["Time", "Severity", "Type", "Source", "Details"]]
        extra = []
        for i, a in enumerate(security_alerts[:60], start=1):
            rows.append([a["time"], a["severity"], a["type"], a["source"], a["message"]])
            extra.append(("BACKGROUND", (1, i), (1, i), colors.HexColor(SEV.get(a["severity"], "#ffffff"))))
        s.append(table(rows, [3 * cm, 1.8 * cm, 3.6 * cm, 3.2 * cm, 6.2 * cm], extra=extra))
        if len(security_alerts) > 60:
            s.append(Paragraph(f"Showing 60 of {len(security_alerts)} alerts.", note))
    else:
        s.append(Paragraph("No security alerts were recorded.", ss["Normal"]))

    s += [Spacer(1, 16),
          Paragraph("This report only contains measurements taken during the session. "
                    "Alerts are rule-based indicators and do not prove an attack.", note)]
    doc.build(s)
    buf.seek(0)
    return buf
