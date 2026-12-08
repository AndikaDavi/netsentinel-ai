
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)

OUTPUT = Path("data/synthetic/infrastructure_metrics.csv")
OUTPUT.parent.mkdir(parents=True, exist_ok=True)

devices = [
    "Router-JKT",
    "Firewall-JKT",
    "Core-Switch",
    "Server-Monitoring",
    "Access-Switch-01",
]

start_time = datetime(2026, 12, 7, 9, 0, 0)

rows = []

for device in devices:

    for minute in range(240):

        timestamp = start_time + timedelta(minutes=minute)

        # Normal baseline
        latency = random.uniform(5, 30)
        packet_loss = random.uniform(0, 0.5)
        cpu = random.uniform(15, 60)
        bandwidth = random.uniform(20, 300)

        # Simulated abnormal event
        if 100 <= minute <= 115:
            latency = random.uniform(100, 250)
            packet_loss = random.uniform(5, 15)
            cpu = random.uniform(80, 98)
            bandwidth = random.uniform(400, 900)

        rows.append({
            "timestamp": timestamp.isoformat(),
            "device": device,
            "latency_ms": round(latency, 2),
            "packet_loss_pct": round(packet_loss, 2),
            "cpu_usage_pct": round(cpu, 2),
            "bandwidth_mbps": round(bandwidth, 2),
        })

with OUTPUT.open("w", newline="", encoding="utf-8") as file:

    writer = csv.DictWriter(
        file,
        fieldnames=rows[0].keys()
    )

    writer.writeheader()
    writer.writerows(rows)

print(f"Generated {len(rows)} infrastructure records")
print(f"Saved to: {OUTPUT}")
