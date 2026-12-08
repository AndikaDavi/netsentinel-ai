
import pandas as pd

# Read firewall logs
firewall = pd.read_csv(
    "data/synthetic/firewall_logs.csv"
)

# Read infrastructure metrics
metrics = pd.read_csv(
    "data/synthetic/infrastructure_metrics.csv"
)

print("=== FIREWALL LOGS ===")

print("\nFirst 5 records:")
print(firewall.head())

print("\nDataset information:")
firewall.info()

print("\nAction distribution:")
print(firewall["action"].value_counts())

print("\nLabel distribution:")
print(firewall["simulated_label"].value_counts())


print("\n=== INFRASTRUCTURE METRICS ===")

print(metrics.head())

print("\nAverage metrics per device:")
print(
    metrics.groupby("device")[
        ["latency_ms", "packet_loss_pct",
         "cpu_usage_pct", "bandwidth_mbps"]
    ].mean().round(2)
)

print("\nInfrastructure records:")
print(metrics.shape)
