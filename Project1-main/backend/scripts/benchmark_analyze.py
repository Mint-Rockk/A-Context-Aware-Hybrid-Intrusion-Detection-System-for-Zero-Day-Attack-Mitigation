from __future__ import annotations

import statistics
import time

import requests

URL = "http://localhost:8000/analyze"
ITERATIONS = 30

payload = {
    "flow_duration": 250,
    "total_fwd_packets": 1200,
    "total_backward_packets": 700,
    "flow_bytes_per_s": 200000,
    "flow_packets_per_s": 2300,
    "protocol": "TCP",
    "port": 443,
    "destination_port": 443,
    "ip_address": "10.8.9.100",
    "asset_value": 3.0,
    "traffic_spike": True,
}


def main() -> None:
    samples_ms = []

    for _ in range(ITERATIONS):
        start = time.perf_counter()
        res = requests.post(URL, json=payload, timeout=5)
        end = time.perf_counter()
        res.raise_for_status()
        samples_ms.append((end - start) * 1000)

    print({
        "iterations": ITERATIONS,
        "min_ms": round(min(samples_ms), 2),
        "avg_ms": round(statistics.mean(samples_ms), 2),
        "p95_ms": round(sorted(samples_ms)[int(0.95 * (ITERATIONS - 1))], 2),
        "max_ms": round(max(samples_ms), 2),
    })


if __name__ == "__main__":
    main()
