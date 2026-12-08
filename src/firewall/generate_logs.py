
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

# Reproducible simulation
random.seed(42)

OUTPUT = Path("data/synthetic/firewall_logs.csv")
OUTPUT.parent.mkdir(parents=True, exist_ok=True)

internal_ips = [
    "192.168.1.10",
    "192.168.1.20",
    "192.168.1.30",
    "192.168.1.40",
    "192.168.1.50",
]

external_ips = [
    "8.8.8.8",
    "1.1.1.1",
    "45.33.32.156",
    "103.10.10.20",
    "185.220.101.1",
]

ports = [22, 53, 80, 443, 3389, 8080, 4444]

start_time = datetime(2026, 12, 7, 9, 0, 0)

rows = []

# Generate 1000 simulated firewall events
for i in range(1000):

    is_suspicious = random.random() < 0.08

    timestamp = start_time + timedelta(
        seconds=i * 5
    )

    src_ip = random.choice(
        internal_ips if not is_suspicious
        else external_ips
    )

    dst_ip = random.choice(
        external_ips if not is_suspicious
        else internal_ips
    )

    dst_port = (
        random.choice([22, 3389, 4444, 8080])
        if is_suspicious
        else random.choice([53, 80, 443])
    )

    protocol = random.choice(["TCP", "UDP", "ICMP"])

    action = (
        random.choice(["DENY", "ALLOW"])
        if is_suspicious
        else "ALLOW"
    )

    packets = (
        random.randint(100, 1000)
        if is_suspicious
        else random.randint(1, 50)
    )

    bytes_count = packets * random.randint(64, 1500)

    rows.append({
        "timestamp": timestamp.isoformat(),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": random.randint(1024, 65535),
        "dst_port": dst_port,
        "protocol": protocol,
        "action": action,
        "bytes": bytes_count,
        "packets": packets,
        "simulated_label": (
            "suspicious" if is_suspicious else "normal"
        )
    })

with OUTPUT.open("w", newline="", encoding="utf-8") as file:

    writer = csv.DictWriter(
        file,
        fieldnames=rows[0].keys()
    )

    writer.writeheader()
    writer.writerows(rows)

print(f"Generated {len(rows)} firewall events")
print(f"Saved to: {OUTPUT}")
