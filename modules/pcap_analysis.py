"""Offline PCAP / PCAPNG analysis using scapy (no tshark needed)."""
from collections import Counter

import pandas as pd
from scapy.utils import PcapReader

from modules.packet_utils import parse_packet
from modules.security_monitor import SecurityMonitor


def _empty(error):
    e = pd.DataFrame
    return {"success": False, "error": error, "total_packets": 0, "total_bytes": 0,
            "protocol_count": {}, "top_protocols": e(), "top_sources": e(),
            "top_destinations": e(), "top_ports": e(), "traffic_timeline": e(),
            "dataframe": e(), "alerts": [], "duration": 0, "truncated": False}


def analyze_pcap(file_path, max_packets=100_000):
    protocols, sources, dests, ports = Counter(), Counter(), Counter(), Counter()
    rows, total_bytes = [], 0
    sec = SecurityMonitor()
    truncated = False
    try:
        with PcapReader(file_path) as reader:
            for n, pkt in enumerate(reader, start=1):
                if n > max_packets:
                    truncated = True
                    break
                try:
                    p = parse_packet(pkt)
                except Exception:
                    continue
                total_bytes += p["size"]
                protocols[p["protocol"]] += 1
                if p["source"] != "Unknown":
                    sources[p["source"]] += 1
                    dests[p["destination"]] += 1
                if p["destination_port"] is not None:
                    ports[p["destination_port"]] += 1
                sec.analyze_packet(p)
                rows.append((n, p["ts"], p["protocol"], p["source"], p["destination"],
                             p["source_port"], p["destination_port"], p["size"]))
    except Exception as exc:
        return _empty(f"Could not read capture file: {exc}")

    if not rows:
        return _empty("No readable packets were found in this file.")

    df = pd.DataFrame(rows, columns=["No", "ts", "Protocol", "Source IP", "Destination IP",
                                     "Source Port", "Destination Port", "Size (Bytes)"])
    df["Time"] = pd.to_datetime(df["ts"], unit="s")
    duration = float(df["ts"].max() - df["ts"].min())

    # adaptive bucket so the timeline always has a sensible number of points
    bucket = "1s" if duration <= 300 else "10s" if duration <= 3600 else "1min"
    timeline = (df.set_index("Time").resample(bucket)
                  .agg(Packets=("No", "count"), Bytes=("Size (Bytes)", "sum"))
                  .reset_index())

    return {
        "success": True, "error": None,
        "total_packets": len(df), "total_bytes": int(total_bytes),
        "protocol_count": dict(protocols),
        "top_protocols": pd.DataFrame(protocols.most_common(), columns=["Protocol", "Packets"]),
        "top_sources": pd.DataFrame(sources.most_common(10), columns=["Source IP", "Packets"]),
        "top_destinations": pd.DataFrame(dests.most_common(10), columns=["Destination IP", "Packets"]),
        "top_ports": pd.DataFrame([(str(k), v) for k, v in ports.most_common(10)],
                                  columns=["Destination Port", "Packets"]),
        "traffic_timeline": timeline,
        "dataframe": df.drop(columns=["ts"]),
        "alerts": sec.get_alerts(), "duration": duration,
        "bucket": bucket, "truncated": truncated,
    }
