"""Shared packet parsing helpers (used by live capture and PCAP analysis)."""
import time

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP

TCP_PORTS = {
    80: "HTTP", 443: "HTTPS", 22: "SSH", 21: "FTP", 23: "Telnet",
    25: "SMTP", 587: "SMTP", 110: "POP3", 143: "IMAP", 53: "DNS",
    445: "SMB", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL",
}
UDP_PORTS = {
    53: "DNS", 123: "NTP", 67: "DHCP", 68: "DHCP", 5353: "mDNS",
    1900: "SSDP", 443: "QUIC", 137: "NetBIOS", 5355: "LLMNR",
}
CLEARTEXT = {"HTTP", "FTP", "Telnet", "POP3"}


def _name_by_port(table, sport, dport, default):
    return table.get(dport) or table.get(sport) or default


def parse_packet(pkt, ts=None):
    """Convert a scapy packet into a flat dict. Never raises for odd packets."""
    info = {
        "ts": float(ts if ts is not None else getattr(pkt, "time", time.time())),
        "protocol": "Other", "source": "Unknown", "destination": "Unknown",
        "source_port": None, "destination_port": None,
        "size": len(pkt), "flags": None,
    }
    if pkt.haslayer(IP):
        info["source"], info["destination"] = pkt[IP].src, pkt[IP].dst
    elif pkt.haslayer(IPv6):
        info["source"], info["destination"] = pkt[IPv6].src, pkt[IPv6].dst
    elif pkt.haslayer(ARP):
        info["source"], info["destination"] = pkt[ARP].psrc, pkt[ARP].pdst

    if pkt.haslayer(TCP):
        t = pkt[TCP]
        info.update(source_port=int(t.sport), destination_port=int(t.dport),
                    flags=int(t.flags))
        info["protocol"] = _name_by_port(TCP_PORTS, t.sport, t.dport, "TCP")
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        info.update(source_port=int(u.sport), destination_port=int(u.dport))
        info["protocol"] = _name_by_port(UDP_PORTS, u.sport, u.dport, "UDP")
        if pkt.haslayer(DNS):
            info["protocol"] = "DNS"
    elif pkt.haslayer(ICMP):
        info["protocol"] = "ICMP"
    elif pkt.haslayer(ARP):
        info["protocol"] = "ARP"
    elif pkt.haslayer(IPv6):
        info["protocol"] = "IPv6"
    return info
