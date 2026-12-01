"""Rule-based traffic indicators. Works for live packets and offline PCAPs."""
import threading
import time
from collections import defaultdict, deque
from datetime import datetime

from modules.packet_utils import CLEARTEXT

SYN_ONLY = 0x02


class SecurityMonitor:
    def __init__(self, port_scan_threshold=15, rate_threshold=1500,
                 volume_threshold=20 * 1024 * 1024, window=60):
        self.port_scan_threshold = port_scan_threshold
        self.rate_threshold = rate_threshold          # packets / window / source
        self.volume_threshold = volume_threshold      # bytes / window / source
        self.window = window
        self.lock = threading.Lock()
        self._reset()

    def _reset(self):
        self.alerts = deque(maxlen=500)
        self._last_alert = {}
        self._ports = defaultdict(deque)     # (src, dst) -> (ts, port)
        self._events = defaultdict(deque)    # src -> (ts, size)
        self._cleartext_seen = set()

    # ------------------------------------------------------------------
    def _add(self, ts, severity, kind, source, message):
        key = (kind, source)
        if ts - self._last_alert.get(key, 0) < self.window:
            return
        self._last_alert[key] = ts
        self.alerts.append({
            "time": datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S"),
            "severity": severity, "type": kind,
            "source": source, "message": message,
        })

    def analyze_packet(self, p):
        src, dst = p.get("source"), p.get("destination")
        if not src or not dst or src == "Unknown":
            return
        ts = float(p.get("ts") or time.time())
        size = int(p.get("size") or 0)

        with self.lock:
            # 1. packet rate + volume per source in a sliding window
            ev = self._events[src]
            ev.append((ts, size))
            while ev and ts - ev[0][0] > self.window:
                ev.popleft()
            if len(ev) >= self.rate_threshold:
                self._add(ts, "Medium", "Repeated Network Activity", src,
                          f"{len(ev)} packets from this source in {self.window}s.")
            total = sum(s for _, s in ev)
            if total >= self.volume_threshold:
                self._add(ts, "Medium", "High Traffic Volume", src,
                          f"{total / 1024 / 1024:.1f} MB sent in {self.window}s.")

            # 2. port scan: many distinct ports on ONE destination
            dport = p.get("destination_port")
            if dport is not None:
                flags = p.get("flags")
                # TCP: only bare SYN packets count. UDP: only packets coming from an
                # ephemeral port (>=1024) count, so server replies (DNS, QUIC...) are ignored.
                sport = p.get("source_port") or 0
                if flags == SYN_ONLY or (flags is None and sport >= 1024):
                    q = self._ports[(src, dst)]
                    q.append((ts, int(dport)))
                    while q and ts - q[0][0] > self.window:
                        q.popleft()
                    distinct = len({port for _, port in q})
                    if distinct >= self.port_scan_threshold:
                        self._add(ts, "High", "Possible Port Scan", src,
                                  f"Probed {distinct} different ports on {dst} in {self.window}s.")

            # 3. cleartext protocols (reported once per source + protocol)
            proto = p.get("protocol")
            if proto in CLEARTEXT and (src, proto) not in self._cleartext_seen:
                self._cleartext_seen.add((src, proto))
                self._add(ts, "Low", "Cleartext Protocol", src,
                          f"{proto} is unencrypted; data can be read on the network.")

    # ------------------------------------------------------------------
    def get_alerts(self):
        with self.lock:
            return list(reversed(self.alerts))

    def get_summary(self):
        with self.lock:
            a = list(self.alerts)
        return {
            "total_alerts": len(a),
            "high": sum(x["severity"] == "High" for x in a),
            "medium": sum(x["severity"] == "Medium" for x in a),
            "low": sum(x["severity"] == "Low" for x in a),
        }

    def clear_alerts(self):
        with self.lock:
            self._reset()
