"""Live monitoring that works WITHOUT root: bandwidth, connections, latency.

These read OS counters (psutil) and do small TCP probes, so they work on any
laptop. On a cloud host (e.g. Streamlit Cloud) they describe the *server*,
not the visitor's computer.
"""
import socket
import threading
import time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import psutil

DEFAULT_TARGETS = [
    ("Cloudflare DNS", "1.1.1.1", 443),
    ("Google DNS", "8.8.8.8", 53),
    ("Google", "www.google.com", 443),
]


class BandwidthMonitor:
    """Samples psutil counters; each call to sample() adds one history point."""

    def __init__(self, maxlen=300):
        self.lock = threading.Lock()
        self.history = deque(maxlen=maxlen)
        self._last = None
        self.session_start = time.time()
        self._base = psutil.net_io_counters()

    def sample(self):
        now = time.time()
        c = psutil.net_io_counters()
        with self.lock:
            if self._last is not None:
                dt = max(now - self._last[0], 0.001)
                down = max(c.bytes_recv - self._last[1].bytes_recv, 0) / dt
                up = max(c.bytes_sent - self._last[1].bytes_sent, 0) / dt
                self.history.append({
                    "time": datetime.fromtimestamp(now).strftime("%H:%M:%S"),
                    "down_kbps": down * 8 / 1000, "up_kbps": up * 8 / 1000,
                    "down_bps": down, "up_bps": up})
            self._last = (now, c)

    def latest(self):
        with self.lock:
            return dict(self.history[-1]) if self.history else None

    def get_history(self):
        with self.lock:
            return list(self.history)

    def session_totals(self):
        c = psutil.net_io_counters()
        return {"received": c.bytes_recv - self._base.bytes_recv,
                "sent": c.bytes_sent - self._base.bytes_sent,
                "errors": (c.errin + c.errout) - (self._base.errin + self._base.errout),
                "drops": (c.dropin + c.dropout) - (self._base.dropin + self._base.dropout)}


def get_interface_table():
    rows = []
    try:
        stats, addrs = psutil.net_if_stats(), psutil.net_if_addrs()
        io = psutil.net_io_counters(pernic=True)
        for name, st in stats.items():
            ipv4 = next((a.address for a in addrs.get(name, []) if a.family == socket.AF_INET), "-")
            c = io.get(name)
            rows.append({"Interface": name, "Status": "Up" if st.isup else "Down",
                         "IPv4": ipv4, "Speed (Mbps)": st.speed or "-",
                         "Received (MB)": round(c.bytes_recv / 1e6, 1) if c else 0,
                         "Sent (MB)": round(c.bytes_sent / 1e6, 1) if c else 0})
    except Exception:
        pass
    return rows


def get_connections(limit=40):
    """Return (state_counts, established_rows, error)."""
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return {}, [], "Permission denied reading connections (try running with sudo)."
    except Exception as exc:
        return {}, [], str(exc)
    states = Counter(c.status for c in conns if c.status)
    rows = []
    for c in conns:
        if c.status != "ESTABLISHED" or not c.raddr:
            continue
        proc = "-"
        if c.pid:
            try:
                proc = psutil.Process(c.pid).name()
            except Exception:
                pass
        rows.append({"Process": proc, "Local": f"{c.laddr.ip}:{c.laddr.port}",
                     "Remote": f"{c.raddr.ip}:{c.raddr.port}"})
    return dict(states), rows[:limit], None


def _probe(target):
    name, host, port = target
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=2):
            pass
        return name, (time.perf_counter() - start) * 1000
    except Exception:
        return name, None


class LatencyMonitor:
    """TCP-connect latency to several targets (works where ICMP ping is blocked)."""

    def __init__(self, targets=None, maxlen=300):
        self.targets = targets or DEFAULT_TARGETS
        self.lock = threading.Lock()
        self.history = deque(maxlen=maxlen)
        self.sent = 0
        self.failed = 0

    def probe(self):
        with ThreadPoolExecutor(max_workers=len(self.targets)) as pool:
            results = list(pool.map(_probe, self.targets))
        point = {"time": datetime.now().strftime("%H:%M:%S")}
        with self.lock:
            for name, ms in results:
                point[name] = ms
                self.sent += 1
                self.failed += ms is None
            self.history.append(point)
        return point

    def get_history(self):
        with self.lock:
            return list(self.history)

    def summary(self):
        with self.lock:
            hist = list(self.history)
            sent, failed = self.sent, self.failed
        values = [v for h in hist for k, v in h.items() if k != "time" and v is not None]
        latest = [v for k, v in (hist[-1].items() if hist else []) if k != "time" and v is not None]
        return {
            "online": bool(latest),
            "current_ms": round(sum(latest) / len(latest), 1) if latest else None,
            "avg_ms": round(sum(values) / len(values), 1) if values else None,
            "jitter_ms": round(max(values) - min(values), 1) if len(values) > 1 else None,
            "loss_pct": round(failed / sent * 100, 1) if sent else None,
            "samples": len(hist),
        }
