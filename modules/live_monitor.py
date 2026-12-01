"""Live packet capture with scapy.

Why scapy instead of pyshark: pyshark's LiveCapture fails when started from a
background thread on Python 3.10+ ("no current event loop"), and it needs
tshark installed. scapy's AsyncSniffer manages its own thread and needs no
external binaries (Windows needs Npcap; Linux/macOS need root/capabilities).
"""
import os
import platform
import threading
import time
from collections import Counter, deque
from datetime import datetime

from modules.packet_utils import parse_packet


def capture_permission_hint():
    """Return (ok, message) describing whether packet capture is likely allowed."""
    system = platform.system()
    if system in ("Linux", "Darwin"):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return True, "Running as root - packet capture is allowed."
        return False, (
            "Packet capture needs elevated rights. Restart the app with:\n"
            "  sudo $(which python3) -m streamlit run app.py\n"
            "or grant capture rights once:\n"
            "  sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))")
    if system == "Windows":
        return True, ("Windows: install Npcap (https://npcap.com, tick 'WinPcap API-compatible mode') "
                      "and run the terminal as Administrator.")
    return True, ""


class LiveNetworkMonitor:
    def __init__(self, packet_callback=None):
        self.packet_callback = packet_callback
        self.lock = threading.Lock()
        self.sniffer = None
        self.running = False
        self.error = None
        self.interface = None
        self.start_time = None
        self._reset()

    def _reset(self):
        self.total_packets = 0
        self.total_bytes = 0
        self.protocols = Counter()
        self.source_ips = Counter()
        self.destination_ips = Counter()
        self.packet_history = deque(maxlen=200)
        self.traffic_history = deque(maxlen=300)   # per-second buckets
        self._bucket_sec = None
        self._bucket_bytes = 0
        self._bucket_packets = 0

    # ------------------------------------------------------------------
    def get_interfaces(self):
        try:
            from scapy.all import get_if_list
            return [i for i in get_if_list() if i]
        except Exception as exc:
            self.error = f"Could not list interfaces: {exc}"
            return []

    def _handle(self, pkt):
        try:
            p = parse_packet(pkt, ts=time.time())
        except Exception:
            return
        sec = int(p["ts"])
        with self.lock:
            self.total_packets += 1
            self.total_bytes += p["size"]
            self.protocols[p["protocol"]] += 1
            if p["source"] != "Unknown":
                self.source_ips[p["source"]] += 1
                self.destination_ips[p["destination"]] += 1
            self.packet_history.append({
                "time": datetime.fromtimestamp(p["ts"]).strftime("%H:%M:%S"),
                "protocol": p["protocol"], "source": p["source"],
                "destination": p["destination"], "src_port": p["source_port"],
                "dst_port": p["destination_port"], "size": p["size"],
            })
            # aggregate into 1-second buckets for the traffic chart
            if self._bucket_sec is None:
                self._bucket_sec = sec
            if sec != self._bucket_sec:
                self.traffic_history.append({
                    "time": datetime.fromtimestamp(self._bucket_sec).strftime("%H:%M:%S"),
                    "bytes": self._bucket_bytes, "packets": self._bucket_packets})
                self._bucket_sec, self._bucket_bytes, self._bucket_packets = sec, 0, 0
            self._bucket_bytes += p["size"]
            self._bucket_packets += 1
        if self.packet_callback:
            try:
                self.packet_callback(p)
            except Exception:
                pass

    def start_monitoring(self, interface):
        if self.running:
            return False
        if not interface:
            self.error = "Please select a network interface."
            return False
        ok, hint = capture_permission_hint()
        with self.lock:
            self._reset()
        self.error = None
        try:
            from scapy.all import AsyncSniffer
            self.sniffer = AsyncSniffer(iface=interface, prn=self._handle, store=False)
            self.sniffer.start()
            time.sleep(0.6)  # give the capture thread time to fail fast if not permitted
            exc = getattr(self.sniffer, "exception", None)
            if exc is not None or not getattr(self.sniffer, "running", False):
                raise PermissionError(str(exc) if exc else "capture thread did not start")
        except Exception as exc:
            self.sniffer = None
            self.running = False
            self.error = f"Could not start capture: {exc}" + (f"\n\n{hint}" if not ok else "")
            return False
        self.interface = interface
        self.start_time = datetime.now()
        self.running = True
        return True

    def stop_monitoring(self):
        if self.sniffer is not None:
            try:
                if getattr(self.sniffer, "running", False):
                    self.sniffer.stop()
            except Exception:
                pass
        self.sniffer = None
        self.running = False
        return True

    def _history_with_partial(self):
        """Closed 1-second buckets plus the bucket still being filled."""
        hist = list(self.traffic_history)
        if self._bucket_sec is not None:
            hist.append({
                "time": datetime.fromtimestamp(self._bucket_sec).strftime("%H:%M:%S"),
                "bytes": self._bucket_bytes, "packets": self._bucket_packets})
        return hist

    def get_statistics(self):
        # detect a capture thread that died after start (e.g. interface went down)
        if self.running and self.sniffer is not None:
            exc = getattr(self.sniffer, "exception", None)
            if exc is not None:
                self.error = f"Capture stopped: {exc}"
                self.running = False
        with self.lock:
            return {
                "running": self.running,
                "interface": self.interface,
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "protocols": dict(self.protocols),
                "source_ips": dict(self.source_ips.most_common(10)),
                "destination_ips": dict(self.destination_ips.most_common(10)),
                "recent_packets": list(self.packet_history)[::-1][:100],
                "traffic_history": self._history_with_partial(),
                "start_time": self.start_time.strftime("%Y-%m-%d %H:%M:%S") if self.start_time else None,
                "error": self.error,
            }
