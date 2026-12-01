"""Basic connectivity diagnostics: internet, ping (with TCP fallback), DNS, HTTPS."""
import platform
import re
import socket
import subprocess
import time
from datetime import datetime

import requests


def _tcp_latencies(host="1.1.1.1", port=443, count=4, timeout=2):
    values, ok = [], 0
    for _ in range(count):
        s = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                values.append((time.perf_counter() - s) * 1000)
                ok += 1
        except Exception:
            pass
        time.sleep(0.15)
    return ok, values


def check_ping(host="8.8.8.8", count=4, timeout=2):
    result = {"success": False, "host": host, "method": "ICMP ping",
              "packets_sent": count, "packets_received": 0, "packet_loss": None,
              "average_latency": None, "min_latency": None, "max_latency": None,
              "error": None}
    windows = platform.system().lower() == "windows"
    cmd = (["ping", "-n", str(count), "-w", str(timeout * 1000), host] if windows
           else ["ping", "-c", str(count), "-W", str(timeout), host])
    received, values = 0, []
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=count * (timeout + 2) + 5)
        text = out.stdout + out.stderr
        values = [float(v) for v in re.findall(r"time[=<]([\d.]+)\s*ms", text)]
        received = len(values)   # one latency line per reply: works on every OS/locale
    except FileNotFoundError:
        result["error"] = "ping command not found - used TCP latency instead."
    except subprocess.TimeoutExpired:
        result["error"] = "Ping command timed out."
    except Exception as exc:
        result["error"] = str(exc)

    # Fallback: ICMP unavailable or blocked -> measure TCP connect time instead
    if received == 0:
        received, values = _tcp_latencies(count=count, timeout=timeout)
        result["method"] = "TCP connect (ICMP unavailable)"
        result["host"] = "1.1.1.1:443"
        result["error"] = None if received else "No replies received (network may be offline)."

    result["packets_received"] = received
    result["packet_loss"] = round((count - received) / count * 100, 1)
    if values:
        result.update(average_latency=round(sum(values) / len(values), 2),
                      min_latency=round(min(values), 2), max_latency=round(max(values), 2))
    result["success"] = received > 0
    return result


def check_dns(domains=("google.com", "cloudflare.com", "wikipedia.org")):
    result = {"success": False, "domain": None, "ip_address": None,
              "response_time_ms": None, "lookups": [], "error": None}
    for d in domains:
        s = time.perf_counter()
        try:
            ip = socket.gethostbyname(d)
            ms = round((time.perf_counter() - s) * 1000, 2)
            result["lookups"].append({"domain": d, "ip": ip, "ms": ms})
        except Exception as exc:
            result["lookups"].append({"domain": d, "ip": None, "ms": None})
            result["error"] = str(exc)
    ok = [x for x in result["lookups"] if x["ip"]]
    if ok:
        result.update(success=True, domain=ok[0]["domain"], ip_address=ok[0]["ip"],
                      response_time_ms=round(sum(x["ms"] for x in ok) / len(ok), 2),
                      error=None if len(ok) == len(result["lookups"]) else result["error"])
    return result


def check_internet():
    result = {"success": False, "host": "1.1.1.1:443", "response_time_ms": None, "error": None}
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53)):
        s = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=5):
                pass
            result.update(success=True, host=f"{host}:{port}",
                          response_time_ms=round((time.perf_counter() - s) * 1000, 2), error=None)
            return result
        except Exception as exc:
            result["error"] = str(exc)
    return result


def check_https(url="https://www.google.com/generate_204"):
    result = {"success": False, "url": url, "status": None, "response_time_ms": None, "error": None}
    try:
        s = time.perf_counter()
        r = requests.get(url, timeout=8)
        result.update(success=r.status_code < 400, status=r.status_code,
                      response_time_ms=round((time.perf_counter() - s) * 1000, 2))
    except Exception as exc:
        result["error"] = str(exc)
    return result


def run_diagnostics():
    internet, ping, dns, https = check_internet(), check_ping(), check_dns(), check_https()
    tips = []
    if not internet["success"]:
        tips.append("No internet connection. Check your cable/Wi-Fi, router and ISP.")
    if internet["success"] and not dns["success"]:
        tips.append("Internet works but DNS fails. Try DNS 1.1.1.1 or 8.8.8.8 in your network settings.")
    if internet["success"] and not https["success"]:
        tips.append("Web (HTTPS) request failed. A firewall, proxy or captive portal may be blocking it.")
    if ping["success"] and ping["packet_loss"] and ping["packet_loss"] > 0:
        tips.append(f"{ping['packet_loss']}% packet loss. Check Wi-Fi signal, cables and congestion.")
    if ping["average_latency"] and ping["average_latency"] > 150:
        tips.append("High latency (>150 ms). Close heavy downloads or move closer to the router.")
    if dns["success"] and dns["response_time_ms"] and dns["response_time_ms"] > 200:
        tips.append("DNS lookups are slow (>200 ms). A faster DNS server may speed up browsing.")
    if not tips:
        tips.append("No problems detected by these basic checks.")
    return {"timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "internet": internet, "ping": ping, "dns": dns, "https": https,
            "recommendations": tips}
