"""Internet speed test.

Primary: speedtest-cli (Ookla servers).
Fallback: HTTP download/upload against Cloudflare's public speed endpoints.
speedtest-cli frequently fails with "HTTP Error 403: Forbidden", so the
fallback keeps the feature working.
"""
import time
from datetime import datetime

import requests

CF_DOWN = "https://speed.cloudflare.com/__down?bytes={}"
CF_UP = "https://speed.cloudflare.com/__up"


def _blank():
    return {"success": False, "download": None, "upload": None, "ping": None,
            "server": None, "location": None, "sponsor": None, "method": None,
            "timestamp": None, "error": None}


def _ookla():
    import speedtest
    t = speedtest.Speedtest(secure=True, timeout=20)
    t.get_best_server()
    server = t.results.server
    down = t.download()
    up = t.upload()
    r = t.results.dict()
    return {"download": round(down / 1e6, 2), "upload": round(up / 1e6, 2),
            "ping": round(r.get("ping", 0), 2), "server": server.get("name", "Unknown"),
            "location": server.get("country", "Unknown"),
            "sponsor": server.get("sponsor", "Unknown"), "method": "Ookla speedtest-cli"}


def _cloudflare():
    # latency: average of 4 tiny requests
    pings = []
    for _ in range(4):
        s = time.perf_counter()
        requests.get(CF_DOWN.format(0), timeout=10)
        pings.append((time.perf_counter() - s) * 1000)
    # download: 25 MB
    size = 25_000_000
    s = time.perf_counter()
    got = 0
    with requests.get(CF_DOWN.format(size), stream=True, timeout=30) as resp:
        resp.raise_for_status()
        for chunk in resp.iter_content(chunk_size=65536):
            got += len(chunk)
    down = got * 8 / (time.perf_counter() - s) / 1e6
    # upload: 8 MB
    payload = b"0" * 8_000_000
    s = time.perf_counter()
    requests.post(CF_UP, data=payload, timeout=30).raise_for_status()
    up = len(payload) * 8 / (time.perf_counter() - s) / 1e6
    return {"download": round(down, 2), "upload": round(up, 2),
            "ping": round(min(pings), 2), "server": "Cloudflare Edge",
            "location": "Nearest edge", "sponsor": "Cloudflare", "method": "Cloudflare HTTP test"}


def run_speed_test():
    result = _blank()
    errors = []
    for runner in (_ookla, _cloudflare):
        try:
            result.update(runner())
            result["success"] = True
            result["timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            result["error"] = None
            return result
        except Exception as exc:
            errors.append(f"{runner.__name__.strip('_')}: {exc}")
    result["error"] = " | ".join(errors)
    return result


def get_speed_summary(result):
    if not result or not result.get("success"):
        return {"status": "Not measured"}
    return {"status": "Measured", "download": f'{result["download"]} Mbps',
            "upload": f'{result["upload"]} Mbps', "ping": f'{result["ping"]} ms',
            "server": result["server"], "method": result["method"],
            "timestamp": result["timestamp"]}
