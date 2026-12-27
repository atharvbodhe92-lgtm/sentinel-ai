import argparse
import json
import random
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

INGEST_URL = "http://localhost:8000/ingest"

NORMAL_IPS = [f"192.168.1.{i}" for i in range(10, 60)]
BRUTEFORCE_IP = "185.220.101.42"
DDOS_BOTNET_IPS = ["45.155.205.11", "45.155.205.12", "45.155.205.13"]

NORMAL_ENDPOINTS = ["/api/v1/products", "/api/v1/orders", "/api/v1/profile", "/login", "/search"]
BRUTE_USERS = ["root", "admin", "ubuntu", "postgres", "ec2-user"]


def make_normal_event() -> dict:
    endpoint = random.choice(NORMAL_ENDPOINTS)
    return {
        "source_ip": random.choice(NORMAL_IPS),
        "service": "api-gateway",
        "endpoint": endpoint,
        "status_code": random.choices([200, 201, 404], weights=[90, 7, 3])[0],
        "severity": "INFO",
        "message": f"Handled request for {endpoint}",
    }


def make_bruteforce_event() -> dict:
    user = random.choice(BRUTE_USERS)
    return {
        "source_ip": BRUTEFORCE_IP,
        "service": "sshd",
        "endpoint": "/ssh",
        "status_code": 401,
        "severity": "ERROR",
        "message": f"Failed password for invalid user {user} from {BRUTEFORCE_IP} port {random.randint(40000, 65000)}",
    }


def make_ddos_event() -> dict:
    return {
        "source_ip": random.choice(DDOS_BOTNET_IPS),
        "service": "api-gateway",
        "endpoint": "/api/v1/checkout",
        "status_code": random.choice([429, 500, 503]),
        "severity": "CRITICAL",
        "message": "Rate limit exceeded — sudden request flood detected",
    }


def send_event(payload: dict) -> tuple[bool, float]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        INGEST_URL,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            ok = resp.status == 202
    except urllib.error.URLError:
        ok = False
    latency_ms = (time.perf_counter() - t0) * 1000
    return ok, latency_ms


def run_simulation(mode: str, total_events: int, workers: int) -> None:
    events = []
    for i in range(total_events):
        if mode == "normal":
            events.append(make_normal_event())
        elif mode == "bruteforce":
            events.append(make_bruteforce_event())
        elif mode == "ddos":
            events.append(make_ddos_event())
        else:
            # mixed: 65% normal, 20% SSH brute-force burst, 15% DDoS flood
            r = random.random()
            if r < 0.65:
                events.append(make_normal_event())
            elif r < 0.85:
                events.append(make_bruteforce_event())
            else:
                events.append(make_ddos_event())

    print(f"\n[SentinelAI Simulator] Mode={mode.upper()} | Events={total_events} | Workers={workers}")
    t_start = time.perf_counter()

    latencies = []
    success = 0
    failed = 0

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for ok, lat in pool.map(send_event, events):
            if ok:
                success += 1
                latencies.append(lat)
            else:
                failed += 1

    elapsed = time.perf_counter() - t_start
    throughput = success / elapsed if elapsed > 0 else 0
    latencies.sort()
    p50 = latencies[int(len(latencies) * 0.50)] if latencies else 0
    p95 = latencies[int(len(latencies) * 0.95)] if latencies else 0

    print(f"Completed in {elapsed:.2f}s")
    print(f"Accepted: {success} | Failed: {failed}")
    print(f"Throughput: {throughput:.1f} events/sec | p50: {p50:.2f} ms | p95: {p95:.2f} ms\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SentinelAI Cyber Traffic Simulator")
    parser.add_argument("--mode", choices=["normal", "bruteforce", "ddos", "mixed"], default="mixed")
    parser.add_argument("--events", type=int, default=300)
    parser.add_argument("--workers", type=int, default=15)
    args = parser.parse_args()
    run_simulation(args.mode, args.events, args.workers)